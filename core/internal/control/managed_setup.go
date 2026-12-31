package control

import (
	"fmt"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// NodeProfile is provided by the fleet installer and remains server-side. The
// probe credential is never returned as part of the node inventory.
type NodeProfile struct {
	TunnelHost      string `json:"tunnel_host"`
	CertificateHost string `json:"certificate_host,omitempty"`
	DisplayName     string `json:"display_name,omitempty"`
	ProbePort       int    `json:"probe_port,omitempty"`
	ProbeToken      string `json:"probe_token,omitempty"`
	ReservedPorts   []int  `json:"reserved_ports,omitempty"`
}

var profileHost = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

const managedLoopbackFirst, managedLoopbackLast = 20000, 29999

func validProfile(p NodeProfile) bool {
	if !profileHost.MatchString(p.TunnelHost) || (p.CertificateHost != "" && !profileHost.MatchString(p.CertificateHost)) || len(p.DisplayName) > 80 || strings.ContainsAny(p.DisplayName, "\r\n\x00") {
		return false
	}
	seen := make(map[int]bool)
	for _, port := range p.ReservedPorts {
		if port < 1 || port > 65535 || seen[port] {
			return false
		}
		seen[port] = true
	}
	if p.ProbeToken == "" {
		return p.ProbePort == 0
	}
	return validCredential(p.ProbeToken) && p.ProbePort >= 1 && p.ProbePort <= 65535
}

// managedTunnelRequest fills only the generated configuration workflow. The
// caller holds the controller lock, so pending deployments and reservations
// are visible to simultaneous requests, including shared-controller replicas.
func (c *Controller) managedTunnelRequest(r TunnelRequest, previous ...*TunnelRequest) (TunnelRequest, error) {
	return c.managedTunnelRequestWithPorts(r, c.reservedAndBoundPorts(), previous...)
}

func (c *Controller) managedTunnelRequestWithPorts(r TunnelRequest, used map[string]map[int]bool, previous ...*TunnelRequest) (TunnelRequest, error) {
	if r.EntryConfig != "" || r.ExitConfig != "" {
		return r, fmt.Errorf("automatic setup requires generated configurations")
	}
	if r.TrialBaseline != "" {
		baseline, ok := c.tunnels[r.TrialBaseline]
		if !ok {
			return r, fmt.Errorf("pool trial baseline no longer exists; clear the form or choose an active route candidate")
		}
		if baseline.Settings == nil || baseline.Advanced {
			return r, fmt.Errorf("pool trial requires a generated baseline; choose an active tunnel created using installed servers")
		}
		r.Entry, r.Exit, r.Engine, r.Carrier, r.Protocol, r.Target = baseline.Entry, baseline.Exit, baseline.Engine, baseline.Carrier, baseline.Protocol, baseline.Target
		r.Direction = baseline.Settings.Direction
	}
	entry, entryOK := c.profiles[r.Entry]
	exit, exitOK := c.profiles[r.Exit]
	if !entryOK || !exitOK || exit.ProbeToken == "" || r.Entry == r.Exit {
		return r, fmt.Errorf("select different installed nodes with an exit probe configured")
	}
	if r.TunnelPort < 1 || r.TunnelPort > 65535 {
		return r, fmt.Errorf("choose a valid tunnel port")
	}
	if r.Pool == 0 {
		r.Pool = 2
	}
	if r.Protocol == "" {
		r.Protocol = "tcp"
	}
	listener := r.Exit
	if r.reverse() {
		listener = r.Entry
	}
	reusingPort := false
	var reuse *TunnelRequest
	if len(previous) == 1 {
		reuse = previous[0]
		oldListener := reuse.Exit
		if reuse.reverse() {
			oldListener = reuse.Entry
		}
		reusingPort = listener == oldListener && r.TunnelPort == reuse.TunnelPort
	}
	if used[listener][r.TunnelPort] && !reusingPort {
		return r, fmt.Errorf("the selected tunnel port is already reserved on the listening node")
	}
	used[listener][r.TunnelPort] = true
	allocate := func(node string) (string, error) {
		for port := managedLoopbackFirst; port <= managedLoopbackLast; port++ {
			if used[node][port] {
				continue
			}
			used[node][port] = true
			return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil
		}
		return "", fmt.Errorf("no available managed loopback port on %s", node)
	}
	var err error
	if reuse == nil {
		r.EntryForward, err = allocate(r.Entry)
		if err != nil {
			return r, err
		}
		r.ProbeForward, err = allocate(r.Entry)
		if err != nil {
			return r, err
		}
	} else {
		r.EntryForward, r.ProbeForward = reuse.EntryForward, reuse.ProbeForward
	}
	if r.Engine == WildGuard {
		if reuse != nil && reuse.Engine == WildGuard {
			r.EntryMetrics, r.ExitMetrics = reuse.EntryMetrics, reuse.ExitMetrics
		} else {
			r.EntryMetrics, err = allocate(r.Entry)
			if err != nil {
				return r, err
			}
			r.ExitMetrics, err = allocate(r.Exit)
			if err != nil {
				return r, err
			}
		}
		if r.reverse() {
			if reuse != nil && reuse.Engine == WildGuard && reuse.reverse() && reuse.EntryTransport != "" {
				r.EntryTransport = reuse.EntryTransport
			} else {
				r.EntryTransport, err = allocate(r.Entry)
				if err != nil {
					return r, err
				}
			}
		} else {
			r.EntryTransport = ""
		}
	} else {
		r.EntryMetrics, r.ExitMetrics = "", ""
		r.EntryTransport = ""
	}
	r.EntryHost, r.ExitHost = entry.TunnelHost, exit.TunnelHost
	if r.DialHost != "" {
		if !profileHost.MatchString(r.DialHost) {
			return r, fmt.Errorf("tunnel address must be an IPv4 address or DNS hostname")
		}
		if r.reverse() {
			r.EntryHost = r.DialHost
		} else {
			r.ExitHost = r.DialHost
		}
	}
	r.EntryBind, r.ExitBind = "0.0.0.0", "0.0.0.0"
	r.ProbeTarget = net.JoinHostPort("127.0.0.1", strconv.Itoa(exit.ProbePort))
	r.ProbeURL, r.ProbeToken = "https://"+r.ProbeForward, exit.ProbeToken
	if r.ServerName != "" && !profileHost.MatchString(r.ServerName) {
		return r, fmt.Errorf("invalid TLS server name")
	}
	usesCertificate := r.Engine == WildPaqet && (r.Carrier == "h2" || r.Carrier == "direct") ||
		r.Engine == WildBack && (r.Carrier == "wss" || r.Carrier == "wssmux")
	if r.TLSMode == "auto" && usesCertificate {
		r.TLSMode = "fleet"
		if validTunnelCertificateDomain(strings.ToLower(r.DialHost)) {
			r.TLSMode = "acme"
		}
	}
	if r.TLSMode != "" && r.TLSMode != "fleet" && r.TLSMode != "custom" && r.TLSMode != "acme" {
		return r, fmt.Errorf("invalid TLS certificate mode")
	}
	if (r.TLSMode == "custom" || r.TLSMode == "acme") && !usesCertificate {
		return r, fmt.Errorf("select an engine/carrier supporting verified certificates")
	}
	if usesCertificate {
		if r.TLSMode == "custom" && r.DialHost == "" {
			return r, fmt.Errorf("enter the listening server address or DNS name for the custom TLS certificate")
		}
		listenerHost := r.ExitHost
		certProfile := exit
		if r.reverse() {
			listenerHost = r.EntryHost
			certProfile = entry
		}
		if r.TLSMode == "acme" {
			domain := strings.ToLower(listenerHost)
			if !validTunnelCertificateDomain(domain) {
				return r, fmt.Errorf("automatic certificates require the listening node's public DNS name")
			}
			if r.TunnelPort == 80 {
				return r, fmt.Errorf("automatic tunnel certificates require TCP 80 for HTTP validation; use another listener port")
			}
			if r.ServerName != "" && !strings.EqualFold(r.ServerName, domain) {
				return r, fmt.Errorf("the TLS name must match the tunnel DNS name %s", domain)
			}
			r.ServerName = domain
			r.Certificate, r.KeyFile = tunnelCertificatePaths(domain)
			r.CAFile = ""
			return r, nil
		}
		certHost := certProfile.CertificateHost
		if certHost == "" {
			certHost = certProfile.TunnelHost
		}
		if r.ServerName == "" {
			r.ServerName = listenerHost
			if r.Engine == WildPaqet && r.TLSMode != "custom" {
				r.ServerName = certHost
			}
		}
		if r.Engine == WildBack && r.ServerName != listenerHost {
			return r, fmt.Errorf("WildBack uses the tunnel address as its TLS name")
		}
		if r.TLSMode == "custom" {
			if !managedTLSPath(r.Certificate) || !managedTLSPath(r.KeyFile) || (r.CAFile != "" && !managedTLSPath(r.CAFile)) {
				return r, fmt.Errorf("custom certificate, private key and optional CA must use files under /etc/wildcontrol/tls/")
			}
		} else {
			if !strings.EqualFold(r.ServerName, certHost) {
				return r, fmt.Errorf("fleet certificate covers %s; use the installed TLS name or choose a custom certificate for %s", certHost, r.ServerName)
			}
			r.TLSMode = "fleet"
			r.Certificate, r.KeyFile, r.CAFile = "/etc/wildcontrol/engine.crt", "/etc/wildcontrol/engine.key", "/etc/wildcontrol/fleet-ca.crt"
		}
	} else {
		r.Certificate, r.KeyFile, r.CAFile = "", "", ""
	}
	return r, nil
}

func validateTLSAddresses(mode string, addresses map[string]string, entry string, exits []string, reverse bool) error {
	if mode != "custom" && mode != "acme" {
		if len(addresses) != 0 {
			return fmt.Errorf("TLS addresses require an automatic or custom certificate")
		}
		return nil
	}
	listeners := exits
	if reverse {
		listeners = []string{entry}
	}
	for _, node := range listeners {
		if mode == "acme" && !validTunnelCertificateDomain(strings.ToLower(addresses[node])) {
			return fmt.Errorf("enter a public TLS DNS name for the listener on %s", node)
		}
		if !profileHost.MatchString(addresses[node]) {
			return fmt.Errorf("enter an IPv4 address or DNS name for the custom TLS listener on %s", node)
		}
	}
	if len(addresses) != len(listeners) {
		return fmt.Errorf("enter TLS addresses for the listening servers only")
	}
	return nil
}

func managedTLSPath(value string) bool {
	return value == path.Clean(value) && strings.HasPrefix(value, "/etc/wildcontrol/tls/") && !strings.ContainsAny(value, "\r\n\x00")
}

func (c *Controller) reservedPorts() map[string]map[int]bool {
	used := make(map[string]map[int]bool)
	reservePort := func(node string, port int) {
		if used[node] == nil {
			used[node] = make(map[int]bool)
		}
		if port > 0 {
			used[node][port] = true
		}
	}
	reserveAddress := func(node, address string) {
		if _, port, err := splitEndpoint(address); err == nil {
			reservePort(node, port)
		}
	}
	for node, p := range c.profiles {
		reservePort(node, p.ProbePort)
		reservePort(node, 26000) // installed local entry health endpoint
		for _, port := range p.ReservedPorts {
			reservePort(node, port)
		}
	}
	for _, tunnel := range c.tunnels {
		if (tunnel.State == "removed" && !c.tunnelRemoving(tunnel.ID)) || tunnel.Settings == nil {
			continue
		}
		for _, s := range []*TunnelRequest{tunnel.Settings, tunnel.EditSettings} {
			if s == nil {
				continue
			}
			listener := s.Exit
			if s.reverse() {
				listener = s.Entry
			}
			reservePort(listener, s.TunnelPort)
			if s.TLSMode == "acme" {
				reservePort(listener, 80)
			}
			reserveAddress(s.Entry, s.EntryForward)
			reserveAddress(s.Entry, s.ProbeForward)
			reserveAddress(s.Entry, s.EntryMetrics)
			reserveAddress(s.Entry, s.EntryTransport)
			reserveAddress(s.Exit, s.ExitMetrics)
		}
		if tunnel.TrialSpec != nil {
			reserveAddress(tunnel.TrialSpec.Node, tunnel.TrialSpec.Listen)
		}
	}
	for id, node := range c.nodes {
		for _, route := range node.Routes {
			if route.Spec != nil {
				reserveAddress(id, route.Spec.Listen)
			}
		}
	}
	for _, job := range c.jobs {
		if job.State == "pending" && job.Route != nil {
			reserveAddress(job.Node, job.Route.Listen)
		}
	}
	for _, service := range c.services {
		for _, mapping := range service.Ports {
			reserveAddress(service.Entry, mapping.Route.Listen)
		}
	}
	for _, plan := range c.removals {
		for _, step := range plan.Routes {
			reserveAddress(step.Node, step.Listen)
		}
	}
	return used
}

func (c *Controller) reservedAndBoundPorts() map[string]map[int]bool {
	used := c.reservedPorts()
	for id, node := range c.nodes {
		if time.Since(node.LastSeen) >= time.Minute || len(node.BoundPorts) == 0 {
			continue
		}
		if used[id] == nil {
			used[id] = make(map[int]bool)
		}
		for _, port := range node.BoundPorts {
			used[id][int(port)] = true
		}
	}
	return used
}
