package control

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"
)

type RouteCandidate struct {
	Instance        string `json:"instance"`
	Address         string `json:"address"`
	Standby         bool   `json:"standby,omitempty"`
	StandbyDisabled bool   `json:"standby_disabled,omitempty"`
}

const maxPathsPerTier = 8

type RouteSpec struct {
	ID                   string           `json:"id"`
	Node                 string           `json:"node"`
	Listen               string           `json:"listen"`
	Protocol             string           `json:"protocol,omitempty"`
	Candidates           []RouteCandidate `json:"candidates"`
	Policy               Policy           `json:"policy"`
	Optimize             bool             `json:"optimize"`
	IntervalSeconds      int              `json:"interval_seconds"`
	EntryStandbyDisabled bool             `json:"entry_standby_disabled,omitempty"`
}
type RouteStatus struct {
	ID              string          `json:"id"`
	Active          string          `json:"active,omitempty"`
	Previous        string          `json:"previous,omitempty"`
	Reason          string          `json:"reason"`
	Measurements    []Measurement   `json:"measurements,omitempty"`
	Health          map[string]bool `json:"health,omitempty"`
	HealthCheckedAt time.Time       `json:"health_checked_at,omitempty"`
	Ready           bool            `json:"ready"`
	VirtualIP       string          `json:"virtual_ip,omitempty"`
	OwnsVirtualIP   bool            `json:"owns_virtual_ip,omitempty"`
	Spec            *RouteSpec      `json:"spec,omitempty"`
}
type routeRuntime struct {
	spec           RouteSpec
	probes         map[string]ProbeConfig
	mu             sync.RWMutex
	status         RouteStatus
	trials         map[string][]Trial
	failures       map[string]int
	healthFailures map[string]int
	verified       map[string]Measurement
	probeFailures  map[string]string
	qualityReasons map[string]string
	tcpFailure     string
	udpFailure     string
	relayFailure   string
	checkHealth    chan struct{}
	checkQuality   chan struct{}
	lastSwitch     time.Time
	revision       uint64
	listener       net.Listener
	tcpReady       atomic.Bool
	udp            *net.UDPConn
	udp4           *ipv4.PacketConn
	udpReady       atomic.Bool
	udpMu          sync.Mutex
	udpFlows       map[udpFlowKey]*udpFlow
	cancel         context.CancelFunc
}

func (s RouteSpec) Validate() error {
	if !validID(s.ID) || !validID(s.Node) || len(s.Candidates) < 1 || len(s.Candidates) > 2*maxPathsPerTier || s.IntervalSeconds < 15 || s.IntervalSeconds > 3600 {
		return fmt.Errorf("invalid route configuration")
	}
	if s.Policy != Balanced && s.Policy != Latency && s.Policy != Throughput {
		return fmt.Errorf("invalid route policy")
	}
	if s.Protocol != "" && s.Protocol != "tcp" && s.Protocol != "udp" && s.Protocol != "both" {
		return fmt.Errorf("invalid route protocol")
	}
	if host, _, err := splitEndpoint(s.Listen); err != nil || net.ParseIP(host) == nil {
		return fmt.Errorf("route requires IP listen endpoint")
	}
	seen := make(map[string]bool)
	addresses := make(map[string]bool)
	standbys := 0
	for _, c := range s.Candidates {
		if c.StandbyDisabled && !c.Standby {
			return fmt.Errorf("only standby candidates can have automatic failover disabled")
		}
		if c.Standby {
			standbys++
		}
		host, _, err := splitEndpoint(c.Address)
		if !validID(c.Instance) || seen[c.Instance] || addresses[c.Address] || err != nil || !net.ParseIP(host).IsLoopback() {
			return fmt.Errorf("route candidates must be distinct local forwarding endpoints")
		}
		seen[c.Instance] = true
		addresses[c.Address] = true
	}
	if standbys > maxPathsPerTier || len(s.Candidates)-standbys > maxPathsPerTier {
		return fmt.Errorf("a route supports up to eight primary and eight standby paths")
	}
	return nil
}

func (s RouteSpec) isStandby(id string) bool {
	for _, candidate := range s.Candidates {
		if candidate.Instance == id {
			return candidate.Standby
		}
	}
	return false
}

func (s RouteSpec) automaticCandidate(id string) bool {
	for _, candidate := range s.Candidates {
		if candidate.Instance == id {
			return !candidate.StandbyDisabled
		}
	}
	return false
}

func startRoute(ctx context.Context, spec RouteSpec, probes map[string]ProbeConfig, client *http.Client) (*routeRuntime, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	for _, c := range spec.Candidates {
		if _, ok := probes[c.Instance]; !ok {
			return nil, fmt.Errorf("route candidate has no authenticated probe")
		}
	}
	var listener net.Listener
	var datagrams *net.UDPConn
	var udp4 *ipv4.PacketConn
	var err error
	if spec.Protocol != "udp" {
		listener, err = net.Listen("tcp", spec.Listen)
		if err != nil {
			return nil, err
		}
	}
	if spec.Protocol == "udp" || spec.Protocol == "both" {
		addr, err := net.ResolveUDPAddr("udp", spec.Listen)
		if err == nil {
			network := "udp"
			if addr.IP.To4() != nil {
				network = "udp4"
			}
			datagrams, err = net.ListenUDP(network, addr)
			if err == nil && runtime.GOOS == "linux" && addr.IP.To4() != nil && addr.IP.IsUnspecified() {
				udp4 = ipv4.NewPacketConn(datagrams)
				err = udp4.SetControlMessage(ipv4.FlagDst, true)
			}
		}
		if err != nil {
			if datagrams != nil {
				datagrams.Close()
			}
			if listener != nil {
				listener.Close()
			}
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	r := &routeRuntime{
		spec: spec, probes: probes, status: RouteStatus{ID: spec.ID, Reason: "awaiting verified measurements"},
		trials: make(map[string][]Trial), failures: make(map[string]int), healthFailures: make(map[string]int),
		verified: make(map[string]Measurement), checkHealth: make(chan struct{}, 1), checkQuality: make(chan struct{}, 1),
		listener: listener, udp: datagrams, udp4: udp4, udpFlows: make(map[udpFlowKey]*udpFlow), cancel: cancel,
	}
	if listener != nil {
		r.tcpReady.Store(true)
		go r.accept(ctx)
	}
	if datagrams != nil {
		r.udpReady.Store(true)
		go r.serveDatagrams(ctx)
	}
	go r.monitor(ctx, client)
	go r.healthMonitor(ctx, client)
	return r, nil
}

func (r *routeRuntime) snapshot() RouteStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s := r.status
	now := time.Now()
	s.Ready = r.readyLocked(now)
	if !s.Ready {
		s.Reason = r.readinessDiagnostic(now)
	} else if r.relayFailure != "" {
		s.Reason = routeTrafficFailurePrefix + r.relayFailure
	}
	spec := r.spec
	s.Spec = &spec
	s.Measurements = append([]Measurement(nil), s.Measurements...)
	s.Health = make(map[string]bool, len(r.status.Health))
	for k, v := range r.status.Health {
		s.Health[k] = v
	}
	return s
}

const routeTrafficFailurePrefix = "TCP forwarding failed: "

// Called with r.mu held. Start with the readiness gate and then include the
// latest observed failure for each candidate in configuration order.
func (r *routeRuntime) readinessDiagnostic(now time.Time) string {
	details := []string{r.status.Reason}
	if r.spec.Protocol != "udp" && !r.tcpReady.Load() {
		details = append(details, listenerDiagnostic("TCP", r.tcpFailure))
	}
	if (r.spec.Protocol == "udp" || r.spec.Protocol == "both") && !r.udpReady.Load() {
		details = append(details, listenerDiagnostic("UDP", r.udpFailure))
	}
	if r.status.Active != "" {
		switch {
		case r.status.HealthCheckedAt.IsZero():
			details = append(details, "waiting for the active candidate's first health check")
		case now.Sub(r.status.HealthCheckedAt) > routeHealthMaxAge:
			details = append(details, "active candidate health check expired")
		case !r.status.Health[r.status.Active]:
			details = append(details, "active candidate failed its authenticated health check")
		case !r.hasFreshVerified(r.status.Active, now):
			details = append(details, "active candidate has no fresh verified measurement")
		}
	}
	for _, candidate := range r.spec.Candidates {
		reason := r.probeFailures[candidate.Instance]
		if reason == "" {
			reason = r.qualityReasons[candidate.Instance]
		}
		if reason != "" {
			details = append(details, candidate.Instance+": "+reason)
		}
	}
	return boundedDiagnostic(strings.Join(details, "; "), 2048)
}

func listenerDiagnostic(protocol, failure string) string {
	if failure == "" {
		return protocol + " public listener is not running"
	}
	return protocol + " public listener stopped: " + failure
}
func (r *routeRuntime) stop() {
	r.tcpReady.Store(false)
	r.udpReady.Store(false)
	r.cancel()
	if r.listener != nil {
		_ = r.listener.Close()
	}
	if r.udp != nil {
		_ = r.udp.Close()
	}
	r.udpMu.Lock()
	defer r.udpMu.Unlock()
	for _, flow := range r.udpFlows {
		_ = flow.conn.Close()
	}
}

func (r *routeRuntime) settings() (RouteSpec, map[string]ProbeConfig, uint64) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.spec, r.probes, r.revision
}
func (r *routeRuntime) replace(spec RouteSpec, probes map[string]ProbeConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()
	unchanged := make(map[string]bool)
	for _, candidate := range spec.Candidates {
		for _, old := range r.spec.Candidates {
			if candidate == old && probes[candidate.Instance] == r.probes[candidate.Instance] {
				unchanged[candidate.Instance] = true
				break
			}
		}
	}
	health := make(map[string]bool)
	for id, healthy := range r.status.Health {
		if unchanged[id] {
			health[id] = healthy
		}
	}
	measurements := make([]Measurement, 0, len(r.status.Measurements))
	for _, measurement := range r.status.Measurements {
		if unchanged[measurement.CandidateID] {
			measurements = append(measurements, measurement)
		}
	}
	r.spec, r.probes = spec, probes
	r.revision++
	clear(r.trials)
	clear(r.failures)
	clear(r.healthFailures)
	for id := range r.verified {
		if !unchanged[id] {
			delete(r.verified, id)
		}
	}
	r.status.Health, r.status.Measurements = health, measurements
	clear(r.probeFailures)
	clear(r.qualityReasons)
	r.relayFailure = ""
	if !unchanged[r.status.Active] {
		r.status.Previous = r.status.Active
		r.status.Active = ""
		if spec.isStandby(r.status.Previous) && !spec.automaticCandidate(r.status.Previous) {
			r.status.Active = r.bestHealthyVerified(time.Now())
		}
		if r.status.Active == "" {
			r.status.HealthCheckedAt = time.Time{}
		}
	}
	r.status.Reason = "route configuration updated; verifying candidates"
	r.requestCheck()
}

// A native configuration edit preserves the listener and candidate identity,
// but measurements from the former configuration must not guide optimization.
func (r *routeRuntime) editedCandidate(id string, fresh *Measurement) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.probes[id]; !exists {
		return
	}
	r.revision++
	clear(r.trials)
	delete(r.failures, id)
	delete(r.healthFailures, id)
	delete(r.verified, id)
	delete(r.probeFailures, id)
	delete(r.qualityReasons, id)
	r.relayFailure = ""
	health := maps.Clone(r.status.Health)
	delete(health, id)
	r.status.Health = health
	measurements := make([]Measurement, 0, len(r.status.Measurements)+1)
	for _, m := range r.status.Measurements {
		if m.CandidateID != id {
			measurements = append(measurements, m)
		}
	}
	r.status.Measurements = measurements
	now := time.Now()
	if fresh == nil || fresh.Received != fresh.Sent {
		r.status.Reason = "native configuration changed; awaiting fresh measurement"
		return
	}
	ranked, err := Rank([]Measurement{*fresh}, r.spec.Policy, routeTargets(r.spec.IntervalSeconds), now)
	if err != nil || !ranked[0].Eligible {
		r.status.Reason = "native configuration changed; awaiting fresh measurement"
		return
	}
	r.status.Measurements = append(r.status.Measurements, *fresh)
	if r.verified == nil {
		r.verified = make(map[string]Measurement)
	}
	r.verified[id] = *fresh
	if r.status.Health == nil {
		r.status.Health = make(map[string]bool)
	}
	r.status.Health[id] = true
	r.status.HealthCheckedAt = now
	if r.status.Active == "" && r.spec.automaticCandidate(id) {
		r.status.Active = id
	}
	r.status.Reason = "edited path verified"
}

func wakeRouteCheck(signal chan struct{}) {
	select {
	case signal <- struct{}{}:
	default:
	}
}

func (r *routeRuntime) requestCheck() {
	wakeRouteCheck(r.checkHealth)
	wakeRouteCheck(r.checkQuality)
}

func (r *routeRuntime) accept(ctx context.Context) {
	defer r.tcpReady.Store(false)
	defer r.listener.Close()
	context.AfterFunc(ctx, func() { _ = r.listener.Close() })
	slots := make(chan struct{}, 512)
	for {
		conn, err := r.listener.Accept()
		if err != nil {
			if ctx.Err() == nil {
				r.mu.Lock()
				r.tcpFailure = probeTransportError(err).Error()
				r.mu.Unlock()
			}
			return
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); r.relay(ctx, conn) }()
		default:
			_ = conn.Close()
		}
	}
}

func (r *routeRuntime) relay(ctx context.Context, local net.Conn) {
	defer local.Close()
	r.mu.RLock()
	status, spec, revision := r.status, r.spec, r.revision
	r.mu.RUnlock()
	if status.Active == "" {
		return
	}
	var remote net.Conn
	var lastFailure string
	// Retry only a failed connection setup. Established streams remain on their
	// original candidate and application bytes are never replayed.
	order := []string{status.Active}
	for _, m := range status.Measurements {
		up, observed := status.Health[m.CandidateID]
		if m.CandidateID != status.Active && (!observed || up) && m.Verified && m.Received == m.Sent && time.Since(m.MeasuredAt) < time.Duration(spec.IntervalSeconds*3)*time.Second {
			order = append(order, m.CandidateID)
		}
	}
	for _, id := range order {
		for _, c := range spec.Candidates {
			if c.Instance == id && !c.StandbyDisabled {
				dialer := net.Dialer{Timeout: 3 * time.Second}
				candidate, err := dialer.DialContext(ctx, "tcp", c.Address)
				if err == nil {
					remote = candidate
				} else {
					lastFailure = id + " (" + c.Address + "): " + probeTransportError(err).Error()
				}
				break
			}
		}
		if remote != nil {
			break
		}
	}
	if ctx.Err() == nil {
		r.mu.Lock()
		if r.revision == revision {
			if remote != nil {
				r.relayFailure = ""
			} else if lastFailure != "" {
				r.relayFailure = lastFailure
			}
		}
		r.mu.Unlock()
	}
	if remote == nil {
		return
	}
	defer remote.Close()
	stop := context.AfterFunc(ctx, func() { _ = local.Close(); _ = remote.Close() })
	defer stop()
	done := make(chan struct{}, 2)
	copyHalf := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if half, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyHalf(local, remote)
	go copyHalf(remote, local)
	<-done
	<-done
}

func (r *routeRuntime) monitor(ctx context.Context, client *http.Client) {
	for {
		spec, probes, revision := r.settings()
		var measurements []Measurement
		failures := make(map[string]string)
		// Run bulk measurements sequentially to avoid competing synthetic
		// transfers on shared server interfaces. Health probes run separately.
		for _, c := range spec.Candidates {
			cfg := probes[c.Instance]
			var m Measurement
			if err := checkProbeError(ctx, client, cfg); err == nil {
				var measureErr error
				m, measureErr = Measure(ctx, client, cfg)
				if measureErr != nil {
					failures[c.Instance] = measureErr.Error()
				}
			} else {
				m = Measurement{CandidateID: cfg.CandidateID, Source: cfg.Source, Destination: cfg.Destination, Workload: ProbeWorkload, MeasuredAt: time.Now(), Sent: 1}
				failures[c.Instance] = err.Error()
			}
			measurements = append(measurements, m)
		}
		if ctx.Err() != nil {
			return
		}
		r.evaluate(ctx, client, measurements, time.Now(), revision, failures)
		timer := time.NewTimer(time.Duration(spec.IntervalSeconds) * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-r.checkQuality:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (r *routeRuntime) healthMonitor(ctx context.Context, client *http.Client) {
	for {
		spec, probes, revision := r.settings()
		health := make(map[string]bool)
		failures := make(map[string]string)
		var mu sync.Mutex
		var wg sync.WaitGroup
		limit := make(chan struct{}, 3)
		for _, candidate := range spec.Candidates {
			cfg := probes[candidate.Instance]
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case limit <- struct{}{}:
				case <-ctx.Done():
					return
				}
				err := checkProbeError(ctx, client, cfg)
				<-limit
				mu.Lock()
				health[cfg.CandidateID] = err == nil
				if err != nil {
					failures[cfg.CandidateID] = err.Error()
				}
				mu.Unlock()
			}()
		}
		wg.Wait()
		if ctx.Err() != nil {
			return
		}
		r.applyHealth(health, revision, time.Now(), failures)
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-r.checkHealth:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (r *routeRuntime) applyHealth(health map[string]bool, revision uint64, now time.Time, failures map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.revision != revision {
		return
	}
	previous := r.status.Health
	effective := make(map[string]bool, len(health))
	recovered := false
	for id, ok := range health {
		if ok {
			r.healthFailures[id] = 0
			wasHealthy, observed := previous[id]
			recovered = recovered || (observed && !wasHealthy)
		} else {
			r.healthFailures[id]++
		}
		effective[id] = ok || (previous[id] && r.healthFailures[id] < 2)
	}
	r.status.Health, r.status.HealthCheckedAt = effective, now
	r.probeFailures = failures
	active := r.status.Active
	if active != "" && r.spec.automaticCandidate(active) && r.healthFailures[active] < 2 {
		return
	}
	next := r.bestHealthyVerified(now)
	if active == "" && next == "" {
		if recovered {
			r.status.Reason = "path responding; awaiting verified measurement"
			wakeRouteCheck(r.checkQuality)
		}
		return
	}
	if active != "" {
		r.status.Previous = active
	}
	r.status.Active = next
	switch {
	case next == "":
		r.status.Reason = "active health check failed; no verified backup"
	case active == "":
		r.status.Reason = "verified path recovered"
	default:
		r.status.Reason = "health-check failover"
	}
	r.lastSwitch = now
	clear(r.trials)
}

func (r *routeRuntime) hasFreshVerified(id string, now time.Time) bool {
	last, ok := r.verified[id]
	return ok && !last.MeasuredAt.After(now) && now.Sub(last.MeasuredAt) <= routeTargets(r.spec.IntervalSeconds).MaxAge
}

// Called with r.mu held. A fast authenticated check can restore a previously
// verified path within its measurement lifetime, even if a bulk test failed.
func (r *routeRuntime) bestHealthyVerified(now time.Time) string {
	if r.status.HealthCheckedAt.IsZero() || now.Sub(r.status.HealthCheckedAt) > routeHealthMaxAge {
		return ""
	}
	var measurements []Measurement
	for id, m := range r.verified {
		if r.status.Health[id] && r.spec.automaticCandidate(id) {
			m.Destination = "route-" + r.spec.ID
			measurements = append(measurements, m)
		}
	}
	ranked, err := Rank(measurements, r.spec.Policy, routeTargets(r.spec.IntervalSeconds), now)
	if err != nil {
		return ""
	}
	backup := ""
	for _, candidate := range ranked {
		if candidate.Eligible {
			if !r.spec.isStandby(candidate.CandidateID) {
				return candidate.CandidateID
			}
			if backup == "" {
				backup = candidate.CandidateID
			}
		}
	}
	return backup
}

func routeTargets(interval int) Targets {
	return Targets{MaxAge: max(2*time.Minute, time.Duration(interval*4+60)*time.Second), MinSamples: 24, MaxLoss: .05, TargetRTTMS: 100, TargetJitterMS: 20, TargetMbps: 100}
}

// The route declares equivalent service destinations. Normalize only for
// comparing these explicitly associated candidates; keep original measurements.
func (r *routeRuntime) evaluate(ctx context.Context, client *http.Client, measurements []Measurement, now time.Time, revision uint64, failures map[string]string) {
	r.mu.Lock()
	if r.revision != revision {
		r.mu.Unlock()
		return
	}
	spec, probes := r.spec, r.probes
	byID := make(map[string]Measurement)
	normalized := make([]Measurement, 0, len(measurements))
	for _, m := range measurements {
		byID[m.CandidateID] = m
		m.Destination = "route-" + spec.ID
		normalized = append(normalized, m)
	}
	targets := routeTargets(spec.IntervalSeconds)
	ranked, err := Rank(normalized, spec.Policy, targets, now)
	if err != nil {
		r.qualityReasons = make(map[string]string)
		for _, candidate := range spec.Candidates {
			reason := failures[candidate.Instance]
			if reason == "" {
				reason = "could not compare probe measurements: " + err.Error()
			}
			r.qualityReasons[candidate.Instance] = reason
		}
		r.mu.Unlock()
		return
	}
	eligible := make(map[string]bool)
	r.qualityReasons = make(map[string]string)
	best := ""
	if r.verified == nil {
		r.verified = make(map[string]Measurement)
	}
	for _, rec := range ranked {
		if failure := failures[rec.CandidateID]; failure != "" {
			r.qualityReasons[rec.CandidateID] = failure
		} else if rec.Reason != "" {
			measurement := byID[rec.CandidateID]
			reason := rec.Reason
			if measurement.Sent > 0 && rec.Reason == "probe loss exceeds policy limit" {
				loss := 100 * float64(measurement.Sent-measurement.Received) / float64(measurement.Sent)
				reason = fmt.Sprintf("probe loss %.1f%% exceeds the %.1f%% policy limit", loss, 100*targets.MaxLoss)
			}
			r.qualityReasons[rec.CandidateID] = fmt.Sprintf("%s (%d/%d probe replies)", reason, measurement.Received, measurement.Sent)
		}
		if rec.Eligible {
			r.verified[rec.CandidateID] = byID[rec.CandidateID]
		}
		up, observed := r.status.Health[rec.CandidateID]
		eligible[rec.CandidateID] = rec.Eligible && (!observed || up) && spec.automaticCandidate(rec.CandidateID)
		if eligible[rec.CandidateID] && (best == "" || (spec.isStandby(best) && !spec.isStandby(rec.CandidateID))) {
			best = rec.CandidateID
		}
	}
	r.status.Measurements = measurements
	active := r.status.Active
	for _, c := range r.spec.Candidates {
		if eligible[c.Instance] {
			r.failures[c.Instance] = 0
		} else {
			r.failures[c.Instance]++
		}
	}
	healthyVerified := r.status.Health[active] && !r.status.HealthCheckedAt.IsZero() &&
		now.Sub(r.status.HealthCheckedAt) <= routeHealthMaxAge && r.hasFreshVerified(active, now)
	if !spec.automaticCandidate(active) || (r.failures[active] >= 2 && !healthyVerified) {
		if best == "" || spec.isStandby(best) {
			healthy := r.bestHealthyVerified(now)
			if best == "" || (healthy != "" && !spec.isStandby(healthy)) {
				best = healthy
			}
		}
		if best == "" {
			r.status.Active = ""
			r.status.Reason = "no verified route candidate"
		} else {
			if active != "" {
				r.status.Previous = active
			}
			r.status.Active = best
			r.status.Reason = "verified failover"
			r.lastSwitch = now
		}
		clear(r.trials)
		r.mu.Unlock()
		return
	}
	if !r.spec.Optimize || !eligible[active] || best == "" || best == active ||
		spec.isStandby(best) != spec.isStandby(active) || now.Sub(r.lastSwitch) < 2*time.Minute {
		r.mu.Unlock()
		return
	}
	b, c := byID[active], byID[best]
	b.Destination, c.Destination = "route-"+r.spec.ID, "route-"+r.spec.ID
	for id := range r.trials {
		if id != best {
			delete(r.trials, id)
		}
	}
	r.trials[best] = append(r.trials[best], Trial{Baseline: b, Candidate: c})
	if len(r.trials[best]) > 3 {
		r.trials[best] = r.trials[best][len(r.trials[best])-3:]
	}
	decision, _ := Optimize(r.trials[best], spec.Policy, routeTargets(spec.IntervalSeconds), now)
	if !decision.Improve {
		r.mu.Unlock()
		return
	}
	// Switch only new flows, then immediately recheck quality. If the trial
	// regresses, restore the previous candidate atomically; it was kept warm.
	r.status.Previous = active
	r.status.Active = best
	r.status.Reason = "optimization trial"
	r.mu.Unlock()
	verified, probeErr := Measure(ctx, client, probes[best])
	verified.Destination = "route-" + spec.ID
	post, rankErr := Rank([]Measurement{b, verified}, spec.Policy, routeTargets(spec.IntervalSeconds), time.Now())
	good := probeErr == nil && rankErr == nil && len(post) == 2 && post[0].CandidateID == best && post[0].Eligible && verified.Received >= b.Received && verified.P95RTTMS <= b.P95RTTMS*1.05 && verified.JitterMS <= b.JitterMS*1.05+1 && verified.UploadMbps >= b.UploadMbps*.95 && verified.DownloadMbps >= b.DownloadMbps*.95
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.revision != revision || r.status.Active != best {
		return
	}
	if !good {
		r.status.Active = active
		r.status.Reason = "optimization rolled back after verification"
	} else {
		r.status.Reason = "optimization verified"
	}
	r.lastSwitch = now
	clear(r.trials)
}
