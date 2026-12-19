package control

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRouteFailoverAndOptimizerRollback(t *testing.T) {
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "unready", 503) }))
	defer bad.Close()
	now := time.Now()
	r := &routeRuntime{spec: RouteSpec{ID: "r", Node: "entry", Candidates: []RouteCandidate{{Instance: "a"}, {Instance: "b"}}, Policy: Balanced, Optimize: true, IntervalSeconds: 15}, probes: map[string]ProbeConfig{"b": {URL: bad.URL, Token: strings.Repeat("x", 32), CandidateID: "b", Source: "entry", Destination: "exit-b"}}, status: RouteStatus{ID: "r", Active: "a"}, failures: make(map[string]int), trials: make(map[string][]Trial), lastSwitch: now.Add(-10 * time.Minute)}
	for n := 0; n < 3; n++ {
		when := now.Add(time.Duration(n-3) * 15 * time.Second)
		a := Measurement{CandidateID: "a", Source: "entry", Destination: "exit-a", Workload: ProbeWorkload, MeasuredAt: when, Verified: true, Sent: 24, Received: 24, P95RTTMS: 180, JitterMS: 30, UploadMbps: 30, DownloadMbps: 30}
		b := a
		b.CandidateID = "b"
		b.Destination = "exit-b"
		b.P95RTTMS = 80
		b.JitterMS = 10
		b.UploadMbps = 100
		b.DownloadMbps = 100
		r.evaluate(context.Background(), bad.Client(), []Measurement{a, b}, now, 0)
	}
	if status := r.snapshot(); status.Active != "a" || !strings.Contains(status.Reason, "rolled back") {
		t.Fatalf("expected verified rollback, got %+v", status)
	}
	a := Measurement{CandidateID: "a", Source: "entry", Destination: "exit-a", Workload: ProbeWorkload, MeasuredAt: now, Sent: 24}
	b := Measurement{CandidateID: "b", Source: "entry", Destination: "exit-b", Workload: ProbeWorkload, MeasuredAt: now, Verified: true, Sent: 24, Received: 24, P95RTTMS: 80, JitterMS: 10, UploadMbps: 100, DownloadMbps: 100}
	for range 2 {
		r.evaluate(context.Background(), bad.Client(), []Measurement{a, b}, now, 0)
	}
	if s := r.snapshot(); s.Active != "b" || s.Previous != "a" {
		t.Fatalf("expected failover, got %+v", s)
	}
}

func TestTunnelTransitionRecovery(t *testing.T) {
	admin, token := strings.Repeat("a", 32), strings.Repeat("b", 32)
	path := filepath.Join(t.TempDir(), "state.json")
	c, err := NewPersistentController(admin, map[string]string{"entry": token, "exit": strings.Repeat("c", 32)}, path)
	if err != nil {
		t.Fatal(err)
	}
	c.tunnels["t"] = Tunnel{ID: "t", Entry: "entry", Exit: "exit", Engine: WildPaqet, State: "deploying_exit", CurrentJob: "exit-job", EntryDeployment: &Deployment{Engine: WildPaqet, Config: "test"}}
	c.jobs["exit-job"] = Job{ID: "exit-job", Node: "exit", Instance: "t", Action: "deploy", Parent: "t", State: "succeeded"}
	if err := c.saveJobs(); err != nil {
		t.Fatal(err)
	}
	// Simulate a controller crash after completing the exit job, before advancing.
	c, err = NewPersistentController(admin, map[string]string{"entry": token, "exit": strings.Repeat("c", 32)}, path)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := c.tunnels["t"]
	job := c.jobs[tunnel.CurrentJob]
	if tunnel.State != "deploying_entry" || job.Node != "entry" || job.Deployment == nil {
		t.Fatalf("lost deployment: %+v", tunnel)
	}
	job.State = "failed"
	c.jobs[job.ID] = job
	if err := c.advanceTunnel(job); err != nil {
		t.Fatal(err)
	}
	tunnel = c.tunnels["t"]
	if tunnel.State != "rolling_back_entry" || c.jobs[tunnel.CurrentJob].Action != "remove" {
		t.Fatalf("missing rollback: %+v", tunnel)
	}
}

func TestUDPRoutePreservesHealthyFlowAndFailsOver(t *testing.T) {
	listen := func() *net.UDPConn {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	a, b, front := listen(), listen(), listen()
	for _, backend := range []struct {
		conn *net.UDPConn
		tag  byte
	}{{a, 'a'}, {b, 'b'}} {
		go func() {
			buffer := make([]byte, 1024)
			for {
				n, addr, err := backend.conn.ReadFromUDP(buffer)
				if err != nil {
					return
				}
				_, _ = backend.conn.WriteToUDP(append([]byte{backend.tag}, buffer[:n]...), addr)
			}
		}()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &routeRuntime{spec: RouteSpec{Candidates: []RouteCandidate{{"a", a.LocalAddr().String()}, {"b", b.LocalAddr().String()}}}, status: RouteStatus{Active: "a", Health: map[string]bool{"a": true, "b": true}}, udp: front, udpFlows: make(map[udpFlowKey]*udpFlow), cancel: cancel}
	go r.serveDatagrams(ctx)
	defer r.stop()
	client, err := net.DialUDP("udp", nil, front.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	exchange := func(want byte) {
		t.Helper()
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := client.Write([]byte("test")); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, 16)
		n, err := client.Read(buffer)
		if err != nil || n != 5 || buffer[0] != want {
			t.Fatalf("UDP result %q %v, want %c", buffer[:n], err, want)
		}
	}
	exchange('a')
	r.mu.Lock()
	r.status.Active = "b"
	r.mu.Unlock()
	exchange('a')
	r.mu.Lock()
	r.status.Health = map[string]bool{"a": false, "b": true}
	r.mu.Unlock()
	exchange('b')
}

func TestInspectionRedaction(t *testing.T) {
	dir := t.TempDir()
	config, log := filepath.Join(dir, "native.conf"), filepath.Join(dir, "engine.log")
	if err := os.WriteFile(config, []byte("transport:\n  kcp:\n    key: private-value\n  tls:\n    secret: secret-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log, []byte("ready\nprivate-value\nsecret-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := (Instance{Engine: WildPaqet, Config: config}).inspect(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private-value", "secret-value"} {
		if strings.Contains(result.Config, secret) || strings.Contains(result.Logs, secret) {
			t.Fatal("inspection disclosed native secret")
		}
	}
}

func TestPoolTrialProposalAndAttachment(t *testing.T) {
	now := time.Now()
	m := Measurement{CandidateID: "base", Source: "entry", Destination: "exit", Workload: ProbeWorkload, MeasuredAt: now, Verified: true, Sent: 24, Received: 24, P95RTTMS: 50, JitterMS: 5, UploadMbps: 35, DownloadMbps: 40}
	if pool, err := proposePool(2, 16, m, nil); err != nil || pool != 3 {
		t.Fatalf("expected bounded increase: %d %v", pool, err)
	}
	m.P95RTTMS = 180
	if pool, err := proposePool(2, 16, m, nil); err != nil || pool != 1 {
		t.Fatalf("expected reduction: %d %v", pool, err)
	}
	m.P95RTTMS = 50
	c, err := NewController(strings.Repeat("a", 32), map[string]string{"entry": strings.Repeat("b", 32), "exit": strings.Repeat("c", 32)})
	if err != nil {
		t.Fatal(err)
	}
	base := TunnelRequest{ID: "base", Entry: "entry", Exit: "exit", Engine: WildGuard, Carrier: "tcp-tls", Pool: 2, ExitHost: "127.0.0.1", ExitBind: "127.0.0.1", TunnelPort: 20001, EntryForward: "127.0.0.1:20002", Target: "127.0.0.1:443", Protocol: "tcp", ProbeForward: "127.0.0.1:20003", ProbeTarget: "127.0.0.1:9000"}
	c.tunnels["base"] = Tunnel{ID: "base", Entry: "entry", Exit: "exit", Engine: WildGuard, Carrier: "tcp-tls", State: "active", Forward: base.EntryForward, Settings: &base}
	spec := RouteSpec{ID: "r", Node: "entry", Listen: "127.0.0.1:20000", Protocol: "tcp", Policy: Balanced, Optimize: true, IntervalSeconds: 60, Candidates: []RouteCandidate{{"base", base.EntryForward}, {"backup", "127.0.0.1:20004"}}}
	c.nodes["entry"] = NodeStatus{ID: "entry", Online: true, LastSeen: now, Routes: []RouteStatus{{ID: "r", Active: "base", Spec: &spec, Measurements: []Measurement{m}}}}
	request := TunnelRequest{ID: "trial", TrialRoute: "r", TrialBaseline: "base", TunnelPort: 20101, EntryForward: "127.0.0.1:20102", ProbeForward: "127.0.0.1:20103", ProbeURL: "https://127.0.0.1:20103", ProbeToken: strings.Repeat("p", 32), EntryMetrics: "127.0.0.1:20104", ExitMetrics: "127.0.0.1:20105"}
	prepared, trial, err := c.preparePoolTrial(request)
	if err != nil || prepared.Pool != 3 || len(trial.Candidates) != 3 {
		t.Fatalf("invalid trial: %+v %v", prepared, err)
	}
	if _, _, err := RenderPair(prepared); err != nil {
		t.Fatal(err)
	}
	if len(spec.Candidates) != 2 {
		t.Fatal("baseline route mutated during trial creation")
	}
	completed := Job{ID: "probe", Parent: "trial", Node: "entry", Instance: "trial", Action: "probe", State: "succeeded", Measurement: &m}
	c.tunnels["trial"] = Tunnel{ID: "trial", Entry: "entry", Exit: "exit", State: "verifying", CurrentJob: completed.ID, TrialSpec: trial}
	if err := c.advanceTunnel(completed); err != nil {
		t.Fatal(err)
	}
	state := c.tunnels["trial"]
	job := c.jobs[state.CurrentJob]
	if state.State != "attaching_trial" || job.Route == nil || len(job.Route.Candidates) != 3 {
		t.Fatalf("trial not attached: %+v", state)
	}
}

func TestEnrollmentPersistsHashAndRevokes(t *testing.T) {
	admin := strings.Repeat("a", 32)
	path := filepath.Join(t.TempDir(), "state.json")
	c, err := NewPersistentController(admin, nil, path)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/nodes/enroll", strings.NewReader(`{"id":"server"}`))
	request.Header.Set("Authorization", "Bearer "+admin)
	response := httptest.NewRecorder()
	c.Handler().ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("enrollment: %d", response.Code)
	}
	var enrolled struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &enrolled); err != nil || len(enrolled.Token) != 64 {
		t.Fatal("invalid enrollment credential")
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), enrolled.Token) {
		t.Fatal("plaintext enrollment token persisted")
	}
	c, err = NewPersistentController(admin, nil, path)
	if err != nil {
		t.Fatal(err)
	}
	report := func() int {
		req := httptest.NewRequest(http.MethodPost, "/v1/nodes/server/report", strings.NewReader(`{"instances":[]}`))
		req.Header.Set("Authorization", "Bearer "+enrolled.Token)
		res := httptest.NewRecorder()
		c.Handler().ServeHTTP(res, req)
		return res.Code
	}
	if report() != 200 {
		t.Fatal("enrollment token did not survive restart")
	}
	deployment := &Deployment{Engine: WildGuard, Config: "private native config"}
	job, err := c.newJob("peer", "pair", "deploy", "pair", deployment)
	if err != nil {
		t.Fatal(err)
	}
	c.jobs[job.ID] = job
	c.tunnels["pair"] = Tunnel{ID: "pair", Entry: "peer", Exit: "server", State: "deploying_entry", CurrentJob: job.ID, EntryDeployment: deployment}
	request = httptest.NewRequest(http.MethodPost, "/v1/nodes/server/revoke", nil)
	request.Header.Set("Authorization", "Bearer "+admin)
	response = httptest.NewRecorder()
	c.Handler().ServeHTTP(response, request)
	if response.Code != 200 || report() != 401 {
		t.Fatal("revoked credential accepted")
	}
	c, err = NewPersistentController(admin, nil, path)
	if err != nil {
		t.Fatal(err)
	}
	if canceled := c.jobs[job.ID]; canceled.State != "failed" || canceled.Deployment != nil || canceled.CompletedAt == nil {
		t.Fatalf("paired deployment survived revocation: %+v", canceled)
	}
	if tunnel := c.tunnels["pair"]; tunnel.State != "unmanaged" || tunnel.CurrentJob != "" || tunnel.EntryDeployment != nil {
		t.Fatalf("revoked tunnel retained active deployment: %+v", tunnel)
	}
	if _, err := NewPersistentController(admin, map[string]string{"server": strings.Repeat("b", 32)}, path); err == nil {
		t.Fatal("revoked identity can receive a static credential")
	}
	request = httptest.NewRequest(http.MethodPost, "/v1/nodes/enroll", strings.NewReader(`{"id":"server"}`))
	request.Header.Set("Authorization", "Bearer "+admin)
	response = httptest.NewRecorder()
	c.Handler().ServeHTTP(response, request)
	if response.Code != 409 {
		t.Fatal("revoked identity can receive new credentials")
	}
}

func TestMetricHistoryRatesBoundsAndRemoval(t *testing.T) {
	admin := strings.Repeat("a", 32)
	c, err := NewController(admin, map[string]string{"node": strings.Repeat("b", 32)})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	observe := func(at time.Time, tx, rx uint64) {
		c.recordMetrics("node", []InstanceStatus{{ID: "engine", Telemetry: &Telemetry{TXBytes: tx, RXBytes: rx, HealthyPool: 1, TotalPool: 2}}}, at)
	}
	observe(now, 1000, 2000)
	observe(now.Add(10*time.Second), 3000, 5000)
	observe(now.Add(20*time.Second), 10, 6000)
	observe(now.Add(3*time.Minute), 100, 7000)
	history := c.metrics["node"]["engine"]
	if history[0].TXBytesPerSecond != nil || *history[1].TXBytesPerSecond != 200 || *history[1].RXBytesPerSecond != 300 || history[2].TXBytesPerSecond != nil || *history[2].RXBytesPerSecond != 100 || history[3].RXBytesPerSecond != nil {
		t.Fatalf("unexpected counter rates: %+v", history)
	}
	for n := 0; n < metricHistoryLimit+20; n++ {
		observe(now.Add(time.Duration(200+n*10)*time.Second), uint64(100+n*10), uint64(7000+n*10))
	}
	if len(c.metrics["node"]["engine"]) != metricHistoryLimit {
		t.Fatal("metric history exceeded limit")
	}
	request := httptest.NewRequest(http.MethodGet, "/v1/metrics?node=node&instance=engine", nil)
	res := httptest.NewRecorder()
	c.Handler().ServeHTTP(res, request)
	if res.Code != http.StatusUnauthorized {
		t.Fatal("metrics accepted unauthenticated request")
	}
	request.Header.Set("Authorization", "Bearer "+admin)
	res = httptest.NewRecorder()
	c.Handler().ServeHTTP(res, request)
	var returned []MetricSample
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &returned) != nil || len(returned) != metricHistoryLimit {
		t.Fatal("metric history not returned")
	}
	c.recordMetrics("node", nil, now)
	if len(c.metrics["node"]) != 0 {
		t.Fatal("removed instance retained metrics")
	}
}

func TestOptimizerVerifiedSwitch(t *testing.T) {
	token := strings.Repeat("p", 32)
	handler, err := ProbeHandler(token)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	now := time.Now()
	r := &routeRuntime{spec: RouteSpec{ID: "switch", Node: "entry", Candidates: []RouteCandidate{{Instance: "a"}, {Instance: "b"}}, Policy: Balanced, Optimize: true, IntervalSeconds: 15}, probes: map[string]ProbeConfig{"b": {URL: server.URL, Token: token, CandidateID: "b", Source: "entry", Destination: "exit-b"}}, status: RouteStatus{ID: "switch", Active: "a"}, failures: make(map[string]int), trials: make(map[string][]Trial), lastSwitch: now.Add(-10 * time.Minute)}
	for n := 0; n < 3; n++ {
		when := now.Add(time.Duration(n-3) * 15 * time.Second)
		a := Measurement{CandidateID: "a", Source: "entry", Destination: "exit-a", Workload: ProbeWorkload, MeasuredAt: when, Verified: true, Sent: 24, Received: 24, P95RTTMS: 180, JitterMS: 30, UploadMbps: 10, DownloadMbps: 10}
		b := a
		b.CandidateID = "b"
		b.Destination = "exit-b"
		b.P95RTTMS = 50
		b.JitterMS = 10
		b.UploadMbps = 100
		b.DownloadMbps = 100
		r.evaluate(context.Background(), server.Client(), []Measurement{a, b}, now, 0)
	}
	if s := r.snapshot(); s.Active != "b" || s.Reason != "optimization verified" {
		t.Fatalf("expected verified optimization: %+v", s)
	}
}

func TestPreflightDetectsOccupiedPort(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	path := filepath.Join(t.TempDir(), "native.toml")
	if err := os.WriteFile(path, []byte("role = 'entry'\nmetrics_addr = '"+listener.Addr().String()+"'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	i := Instance{Engine: WildGuard, Config: path}
	if err := i.preflightPorts(context.Background()); err == nil {
		t.Fatal("occupied metrics port accepted")
	}
	listener.Close()
	if err := i.preflightPorts(context.Background()); err != nil {
		t.Fatal(err)
	}
}
