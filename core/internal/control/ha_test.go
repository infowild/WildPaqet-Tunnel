package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAgentControllerReplicaFailover(t *testing.T) {
	var first, second atomic.Int32
	var received atomic.Value
	primary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-WildControl-Cluster", "fleet")
		first.Add(1)
		var report Report
		_ = json.NewDecoder(r.Body).Decode(&report)
		if report.Result == nil || report.Result.ID != "result" {
			t.Error("missing job result on first replica")
		}
		http.Error(w, "unavailable", 503)
	}))
	defer primary.Close()
	backup := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-WildControl-Cluster", "fleet")
		second.Add(1)
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		received.Store(buf.String())
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("a", 32) {
			t.Error("missing node credential")
		}
		_, _ = w.Write([]byte("null"))
	}))
	defer backup.Close()
	a := Agent{ID: "entry", Token: strings.Repeat("a", 32), Controllers: []string{primary.URL, backup.URL}, ControllerCluster: "fleet", result: &Job{ID: "result", State: "succeeded"}}
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	// httptest TLS servers use the same test certificate.
	if err := a.Sync(context.Background(), primary.Client()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(received.Load().(string), `"id":"result"`) || a.result != nil || first.Load() != 1 || second.Load() != 1 {
		t.Fatal("result was not retried and acknowledged")
	}
	if err := a.Sync(context.Background(), primary.Client()); err != nil || first.Load() != 1 || second.Load() != 2 {
		t.Fatal("agent did not retain healthy replica")
	}
	unauthorized := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-WildControl-Cluster", "fleet")
		w.WriteHeader(401)
	}))
	defer unauthorized.Close()
	a.Controllers = []string{unauthorized.URL, backup.URL}
	a.preferredController = 0
	if err := a.Sync(context.Background(), unauthorized.Client()); err == nil || second.Load() != 2 {
		t.Fatal("agent fell back after authoritative authentication failure")
	}
}

func TestEntryGroupJobsAtomicAndPersistent(t *testing.T) {
	admin := strings.Repeat("a", 32)
	nodes := map[string]string{"entry-a": strings.Repeat("b", 32), "entry-b": strings.Repeat("c", 32)}
	path := filepath.Join(t.TempDir(), "controller.json")
	c, err := NewPersistentController(admin, nodes, path)
	if err != nil {
		t.Fatal(err)
	}
	for index, id := range []string{"entry-a", "entry-b"} {
		c.nodes[id] = NodeStatus{ID: id, EntryHealth: true, LastSeen: time.Now()}
		for n, name := range []string{id + "-1", id + "-2"} {
			c.tunnels[name] = Tunnel{ID: name, Entry: id, State: "active", Protocol: "both", Forward: net.JoinHostPort("127.0.0.1", []string{"31001", "31002", "31003", "31004"}[index*2+n])}
		}
	}
	valid := `{"id":"shared-entry","listen":"0.0.0.0:23000","protocol":"both","policy":"balanced","interval_seconds":15,"members":[{"node":"entry-a","candidates":[{"instance":"entry-a-1"},{"instance":"entry-a-2"}]},{"node":"entry-b","candidates":[{"instance":"entry-b-1"},{"instance":"entry-b-2"}]}]}`
	request := func(body string) int {
		r := httptest.NewRequest(http.MethodPost, "/v1/entry-groups", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+admin)
		w := httptest.NewRecorder()
		c.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if request(strings.Replace(valid, "entry-b-2", "missing", 1)) != 409 || len(c.jobs) != 0 || len(c.entryGroups) != 0 {
		t.Fatal("invalid second member partially queued an entry group")
	}
	if request(valid) != 200 || len(c.jobs) != 2 || len(c.entryGroups) != 1 {
		t.Fatal("entry group did not queue both routes")
	}
	if request(valid) != 409 || len(c.jobs) != 2 {
		t.Fatal("conflicting revision accepted while jobs are pending")
	}
	c, err = NewPersistentController(admin, nodes, path)
	if err != nil || len(c.entryGroups["shared-entry"].Members) != 2 || len(c.jobs) != 2 {
		t.Fatal("entry group did not survive controller restart", err)
	}
	for id, job := range c.jobs {
		job.State = "succeeded"
		c.jobs[id] = job
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/entry-groups/shared-entry/remove", nil)
	r.Header.Set("Authorization", "Bearer "+admin)
	w := httptest.NewRecorder()
	c.Handler().ServeHTTP(w, r)
	if w.Code != 200 || len(c.jobs) != 4 || !c.entryGroups["shared-entry"].Removing {
		t.Fatal("entry group removal did not queue both nodes")
	}
}

func TestEntryReadinessRequiresFreshHealthAndAllListeners(t *testing.T) {
	now := time.Now()
	route := &routeRuntime{spec: RouteSpec{ID: "edge", Protocol: "both", IntervalSeconds: 15},
		status:   RouteStatus{Active: "a", Health: map[string]bool{"a": true}, HealthCheckedAt: now},
		verified: map[string]Measurement{"a": {CandidateID: "a", Verified: true, MeasuredAt: now}}}
	route.tcpReady.Store(true)
	a := &Agent{routes: map[string]*routeRuntime{"edge": route}}
	server := httptest.NewServer(a.healthHandler())
	defer server.Close()
	address := strings.TrimPrefix(server.URL, "http://")
	if CheckRouteReady(address, "edge") == nil {
		t.Fatal("missing UDP listener was declared ready")
	}
	route.udpReady.Store(true)
	if err := CheckRouteReady(address, "edge"); err != nil {
		t.Fatal(err)
	}
	route.mu.Lock()
	route.status.HealthCheckedAt = now.Add(-time.Minute)
	route.mu.Unlock()
	if CheckRouteReady(address, "edge") == nil || CheckRouteReady(address, "missing") == nil || CheckRouteReady("192.0.2.1:8080", "edge") == nil {
		t.Fatal("stale, unknown or remote readiness was accepted")
	}
}

func TestVRRPConfiguration(t *testing.T) {
	cfg := VRRPConfig{Interface: "eth0", SourceIP: "10.0.0.11", Peers: []string{"10.0.0.12"}, VirtualIP: "10.0.0.100/24", RouterID: 25, Priority: 120, HealthAddress: "127.0.0.1:26000", RouteID: "entry"}
	var output bytes.Buffer
	if err := RenderVRRP(&output, cfg); err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"state BACKUP", "nopreempt", "check_unicast_src", "weight 0", "init_fail", "min_ttl 255 max_ttl 255", "10.0.0.100/24 dev eth0", "route-ready -health 127.0.0.1:26000 -route entry"} {
		if !strings.Contains(output.String(), needle) {
			t.Fatal("missing VRRP setting", needle)
		}
	}
	for _, change := range []func(*VRRPConfig){func(c *VRRPConfig) { c.RouteID = "x; touch /tmp/a" }, func(c *VRRPConfig) { c.Peers = []string{c.SourceIP} }, func(c *VRRPConfig) { c.VirtualIP = "10.0.0.255/24" }, func(c *VRRPConfig) { c.Peers = []string{"10.1.0.12"} }, func(c *VRRPConfig) { c.HealthAddress = "0.0.0.0:26000" }} {
		invalid := cfg
		change(&invalid)
		if RenderVRRP(&bytes.Buffer{}, invalid) == nil {
			t.Fatal("unsafe VRRP configuration accepted")
		}
	}
}

func TestStandbyPreservesExistingPublicPortsAndThreeExits(t *testing.T) {
	admin := strings.Repeat("a", 32)
	tokens := make(map[string]string)
	profiles := make(map[string]NodeProfile)
	for i, id := range []string{"iran-one", "Ir-Oxin", "east", "west", "north"} {
		tokens[id] = strings.Repeat(string(rune('b'+i)), 32)
		profiles[id] = NodeProfile{TunnelHost: id + ".example.com", ProbePort: 25100, ProbeToken: strings.Repeat(string(rune('p'+i)), 32)}
	}
	path := filepath.Join(t.TempDir(), "state.json")
	c, err := NewPersistentController(admin, tokens, path, profiles)
	if err != nil {
		t.Fatal(err)
	}
	for id := range tokens {
		c.nodes[id] = NodeStatus{ID: id, LastSeen: time.Now(), Online: true, EntryHealth: true, Engines: []Engine{WildPaqet}}
	}
	source, _, err := c.planService(ServiceRequest{ID: "existing", Entry: "iran-one", Exits: []string{"east", "west", "north"}, Engine: WildPaqet, Carrier: "stealth", TunnelPort: 7100,
		Mappings: []ServiceMapping{{Port: 8443, Target: "127.0.0.1:443", Protocol: "tcp"}, {Port: 8053, Target: "127.0.0.1:53", Protocol: "both"}}})
	if err != nil {
		t.Fatal(err)
	}
	finishTunnel := func(id, state string) {
		tunnel := c.tunnels[id]
		job := c.jobs[tunnel.CurrentJob]
		job.State = "succeeded"
		if state == "failed" {
			job.State, tunnel.Error = "failed", "end-to-end verification failed"
		}
		tunnel.State, tunnel.CurrentJob, tunnel.EntryDeployment = state, "", nil
		c.tunnels[id], c.jobs[job.ID] = tunnel, job
	}
	for id := range c.tunnels {
		finishTunnel(id, "active")
	}
	publish := func(plan ServicePlan) {
		node := c.nodes[plan.Entry]
		for i := range plan.Ports {
			mapping := &plan.Ports[i]
			spec := mapping.Route
			if job := c.jobs[mapping.RouteJob]; job.Route != nil {
				spec = *job.Route
				job.State = "succeeded"
				c.jobs[job.ID] = job
			}
			node.Routes = append(node.Routes, RouteStatus{ID: spec.ID, Spec: &spec, Ready: true,
				Active: spec.Candidates[0].Instance, HealthCheckedAt: time.Now()})
			mapping.State = "published"
		}
		c.nodes[plan.Entry], c.services[plan.ID] = node, plan
	}
	publish(source)
	original, _ := json.Marshal(c.nodes[source.Entry])
	reservations := c.reservedPorts()
	request := func(path string, body any, authorized bool) *httptest.ResponseRecorder {
		payload, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(payload))
		if authorized {
			r.Header.Set("Authorization", "Bearer "+admin)
		}
		w := httptest.NewRecorder()
		c.Handler().ServeHTTP(w, r)
		return w
	}
	req := standbyRequest{Primary: "iran-one", Standby: "Ir-Oxin",
		Routes: []string{"existing-p8443", "existing-p8053"}}
	if w := request("/v1/standby/preview", req, false); w.Code != 401 {
		t.Fatalf("unauthenticated preview accepted: %d", w.Code)
	}
	narrow := req
	narrow.ID, narrow.FirstPort, narrow.LastPort = "legacy-range", 7100, 7100
	if w := request("/v1/standby/preview", narrow, true); w.Code != 409 || len(c.tunnels) != 6 || len(c.jobs) != 6 || len(c.services) != 1 {
		t.Fatalf("conflicting plan left partial state: %d %s", w.Code, w.Body)
	}
	east := c.nodes["east"]
	east.BoundPorts = []uint16{7101, 7102, 7104}
	c.nodes[east.ID] = east
	standbyNode := c.nodes["Ir-Oxin"]
	standbyNode.BoundPorts = []uint16{20000}
	c.nodes[standbyNode.ID] = standbyNode
	w := request("/v1/standby/preview", req, true)
	var preview standbyPreview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &preview) != nil || len(preview.Ports) != 2 ||
		!strings.HasPrefix(preview.ID, "standby-") || len(c.jobs) != 6 || len(c.tunnels) != 6 || len(c.services) != 1 {
		t.Fatalf("preview failed or changed state: %d %s", w.Code, w.Body)
	}
	for _, port := range preview.Ports {
		expectedProtocol, expectedTarget := "tcp", "127.0.0.1:443"
		if port.Port == 8053 {
			expectedProtocol, expectedTarget = "both", "127.0.0.1:53"
		}
		if len(port.Paths) != 3 || port.Protocol != expectedProtocol {
			t.Fatalf("incomplete preview for public port %d: %+v", port.Port, port)
		}
		for i, pair := range port.Paths {
			if pair.Exit != source.Exits[i] || pair.Target != expectedTarget || pair.Listener != pair.Exit ||
				reservations[pair.Listener][pair.NativePort] ||
				(pair.Listener == "east" && slices.Contains(east.BoundPorts, uint16(pair.NativePort))) ||
				pair.Tunnel == pair.SourceTunnel {
				t.Fatalf("the standby changed exits or reused an active bind: %+v", pair)
			}
		}
	}
	req.PreviewHash = preview.PreviewHash
	busy := east
	busy.BoundPorts = append(slices.Clone(east.BoundPorts), uint16(preview.Ports[0].Paths[0].NativePort))
	c.nodes[east.ID] = busy
	if w := request("/v1/standby", req, true); w.Code != 409 || len(c.tunnels) != 6 {
		t.Fatalf("stale preview accepted: %d %s", w.Code, w.Body)
	}
	c.nodes[east.ID] = east
	slices.Reverse(req.Routes)
	if w := request("/v1/standby", req, true); w.Code != 200 || len(c.tunnels) != 12 || len(c.jobs) != 12 {
		t.Fatalf("standby commit failed: %d %s", w.Code, w.Body)
	}
	if w := request("/v1/standby", req, true); w.Code != 409 || len(c.tunnels) != 12 {
		t.Fatalf("duplicate standby commit accepted: %d %s", w.Code, w.Body)
	}
	after, _ := json.Marshal(c.nodes[source.Entry])
	if !bytes.Equal(original, after) {
		t.Fatal("preparing the standby changed the primary entry")
	}
	persisted, err := NewPersistentController(admin, tokens, path, profiles)
	if err != nil || len(persisted.services[preview.ID].Ports) != 2 || len(persisted.jobs) != 12 {
		t.Fatal("standby jobs and mapping did not survive reloading", err)
	}
	plan := c.services[preview.ID]
	lost := plan.Ports[0].Route.Candidates[2].Instance
	for _, mapping := range plan.Ports {
		for _, candidate := range mapping.Route.Candidates {
			tunnel := c.tunnels[candidate.Instance]
			if tunnel.Settings.EntryForward == "127.0.0.1:20000" || tunnel.Settings.ProbeForward == "127.0.0.1:20000" {
				t.Fatal("standby forward reused a locally bound port")
			}
			state := "active"
			if candidate.Instance == lost {
				state = "failed"
			}
			finishTunnel(candidate.Instance, state)
		}
	}
	if err := c.reconcileServices(); err != nil || c.services[plan.ID].Ports[0].State != "failed" || c.services[plan.ID].Ports[1].State != "publishing" {
		t.Fatal("standby accepted an incomplete exit set or blocked a separate healthy port", err)
	}
	cutover := map[string]any{
		"virtual_ip": "10.1.0.100/24", "router_id": 100,
		"primary": standbyVRRPHost{Interface: "eth0", SourceIP: "10.1.0.11", HealthAddress: "127.0.0.1:26000"},
		"standby": standbyVRRPHost{Interface: "eth1", SourceIP: "10.1.0.12", HealthAddress: "127.0.0.1:26000"},
	}
	cutoverPath := "/v1/standby/" + plan.ID + "/vrrp"
	if w := request(cutoverPath, cutover, true); w.Code != 409 {
		t.Fatalf("VRRP exported without healthy standby ports: %d %s", w.Code, w.Body)
	}
	if w := request("/v1/services/"+plan.ID+"/retry", map[string]int{"port": 8053}, true); w.Code != 200 {
		t.Fatalf("retry could not prepare the missing standby exit: %d %s", w.Code, w.Body)
	}
	finishTunnel(lost, "active")
	if err := c.reconcileServices(); err != nil {
		t.Fatal(err)
	}
	publish(c.services[plan.ID])
	if w := request("/v1/routes", c.services[plan.ID].Ports[0].Route, true); w.Code != 409 {
		t.Fatalf("an independent route edit could overwrite the standby topology: %d %s", w.Code, w.Body)
	}
	w = request(cutoverPath, cutover, true)
	var configs map[string]string
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &configs) != nil {
		t.Fatalf("ready failover did not export two configs: %d %s", w.Code, w.Body)
	}
	for host, config := range configs {
		idPrefix, priority := "existing", "150"
		if host == "standby" {
			idPrefix, priority = plan.ID, "100"
		}
		for _, required := range []string{"-route " + idPrefix + "-p8443", "-route " + idPrefix + "-p8053", "priority " + priority,
			"wildv4_" + plan.ID + "_ready_1\n        wildv4_" + plan.ID + "_ready_2", "nopreempt"} {
			if !strings.Contains(config, required) {
				t.Fatalf("missing %q from %s VRRP: %s", required, host, config)
			}
		}
	}
	node := c.nodes[plan.Primary]
	node.Routes[0].HealthCheckedAt = time.Now().Add(-time.Minute)
	c.nodes[plan.Primary] = node
	if w := request(cutoverPath, cutover, true); w.Code != 409 {
		t.Fatalf("stale data-plane health passed cutover checks: %d %s", w.Code, w.Body)
	}
}

func TestStandbyAutomaticallyAllocatesReversePortOnStandby(t *testing.T) {
	tokens := map[string]string{"primary": strings.Repeat("b", 32), "standby": strings.Repeat("c", 32), "exit": strings.Repeat("d", 32)}
	profiles := map[string]NodeProfile{
		"primary": {TunnelHost: "primary.example.test"},
		"standby": {TunnelHost: "standby.example.test"},
		"exit":    {TunnelHost: "exit.example.test", ProbePort: 25100, ProbeToken: strings.Repeat("p", 32)},
	}
	c, err := NewController(strings.Repeat("a", 32), tokens, profiles)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for id := range tokens {
		c.nodes[id] = NodeStatus{ID: id, LastSeen: now, Online: true, EntryHealth: true, Engines: []Engine{WildPaqet}}
	}
	source, _, err := c.planService(ServiceRequest{ID: "reverse", Entry: "primary", Exits: []string{"exit"},
		Engine: WildPaqet, Carrier: "stealth", Direction: "reverse", TunnelPort: 7200,
		Mappings: []ServiceMapping{{Port: 7443, Target: "127.0.0.1:443", Protocol: "both"}}})
	if err != nil {
		t.Fatal(err)
	}
	route := source.Ports[0].Route
	sourceID := route.Candidates[0].Instance
	sourceTunnel := c.tunnels[sourceID]
	job := c.jobs[sourceTunnel.CurrentJob]
	job.State = "succeeded"
	c.jobs[job.ID] = job
	sourceTunnel.State, sourceTunnel.CurrentJob = "active", ""
	c.tunnels[sourceID] = sourceTunnel
	primary := c.nodes["primary"]
	primary.Routes = []RouteStatus{{ID: route.ID, Spec: &route, Ready: true, Active: sourceID, HealthCheckedAt: now}}
	c.nodes[primary.ID] = primary
	standby := c.nodes["standby"]
	standby.BoundPorts = []uint16{7200}
	c.nodes[standby.ID] = standby

	req := standbyRequest{Primary: primary.ID, Standby: standby.ID, Routes: []string{route.ID}}
	preview, code, err := c.planStandby(req, false)
	if err != nil || code != 200 || len(preview.Ports) != 1 || len(preview.Ports[0].Paths) != 1 {
		t.Fatalf("preview: %d %+v %v", code, preview, err)
	}
	port := preview.Ports[0]
	pair := port.Paths[0]
	if port.Port != 7443 || port.Protocol != "both" || pair.Listener != standby.ID ||
		pair.NativePort != 7201 || pair.Exit != "exit" || pair.SourceTunnel != sourceID || pair.Direction != "reverse" ||
		pair.Target != "127.0.0.1:443" {
		t.Fatalf("reverse standby changed the published route or selected the wrong listener: %+v", port)
	}
	req.PreviewHash = preview.PreviewHash
	if _, code, err = c.planStandby(req, true); err != nil || code != 200 {
		t.Fatalf("commit: %d %v", code, err)
	}
	if c.tunnels[sourceID].Settings.TunnelPort != 7200 || c.tunnels[pair.Tunnel].Settings.TunnelPort != 7201 {
		t.Fatal("reverse standby must add a pair without changing the primary pair")
	}
}

func TestEntryReadinessSetFailsWhenOnePortLosesItsPath(t *testing.T) {
	now := time.Now()
	route := func(id, protocol string) *routeRuntime {
		r := &routeRuntime{spec: RouteSpec{ID: id, Protocol: protocol, IntervalSeconds: 60},
			status:   RouteStatus{Active: "path", Health: map[string]bool{"path": true}, HealthCheckedAt: now},
			verified: map[string]Measurement{"path": {CandidateID: "path", Verified: true, MeasuredAt: now}}}
		r.tcpReady.Store(true)
		r.udpReady.Store(true)
		return r
	}
	a := Agent{routes: map[string]*routeRuntime{"port-one": route("port-one", "tcp"), "port-two": route("port-two", "both")}}
	check := func(path string, expected int) {
		w := httptest.NewRecorder()
		a.healthHandler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != expected {
			t.Fatalf("%s: got %d, want %d", path, w.Code, expected)
		}
	}
	path := "/ready-set?route=port-one&route=port-two"
	check(path, 204)
	a.routes["port-two"].udpReady.Store(false)
	check(path, 503)
	check("/ready/port-one", 204)
	check("/ready-set?route=port-one&route=port-one", 400)
	check("/ready-set?route=port-one&route=missing", 503)
}

func TestSharedControllerReplicas(t *testing.T) {
	dsn := os.Getenv("WILD_V4_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set WILD_V4_TEST_POSTGRES_DSN to test a disposable TLS PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin := strings.Repeat("a", 32)
	cfg := DatabaseConfig{DSN: dsn, Cluster: "regression-" + time.Now().UTC().Format("20060102-150405.000000000")}
	cfg.Cluster = strings.ReplaceAll(cfg.Cluster, ".", "-")
	a, err := NewSharedController(ctx, cfg, admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := NewSharedController(ctx, cfg, admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if wrong, err := NewSharedController(ctx, cfg, strings.Repeat("w", 32), nil); err == nil {
		wrong.Close()
		t.Fatal("credential drift allowed another replica")
	}
	request := func(handler http.Handler, method, path, credential, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+credential)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	var wg sync.WaitGroup
	var successful atomic.Int32
	var enrolled string
	var mu sync.Mutex
	for _, replica := range []*SharedController{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := request(replica, "POST", "/v1/nodes/enroll", admin, `{"id":"node"}`)
			if res.Code == 200 {
				var data struct{ Token string }
				_ = json.Unmarshal(res.Body.Bytes(), &data)
				mu.Lock()
				enrolled = data.Token
				mu.Unlock()
				successful.Add(1)
			} else if res.Code != 409 {
				t.Errorf("enroll status: %d", res.Code)
			}
		}()
	}
	wg.Wait()
	if successful.Load() != 1 || enrolled == "" {
		t.Fatal("concurrent enrollment did not serialize")
	}
	report := `{"instances":[{"id":"tunnel","engine":"wildguard","state":"active","telemetry":{"tx_bytes":10,"rx_bytes":20}}]}`
	if res := request(a, "POST", "/v1/nodes/node/report", enrolled, report); res.Code != 200 {
		t.Fatalf("report to first replica: %d %s", res.Code, res.Body)
	}
	if res := request(b, "GET", "/v1/nodes", admin, ""); res.Code != 200 || !strings.Contains(res.Body.String(), `"id":"tunnel"`) {
		t.Fatal("second replica did not observe inventory")
	}
	assertTraffic := func(c *SharedController, tx, rx uint64) {
		t.Helper()
		res := request(c, "GET", "/v1/nodes", admin, "")
		var nodes []NodeStatus
		if err := json.Unmarshal(res.Body.Bytes(), &nodes); res.Code != 200 || err != nil || len(nodes) != 1 || nodes[0].Traffic == nil ||
			nodes[0].Traffic.trafficBytes != (trafficBytes{TX: tx, RX: rx}) {
			t.Fatalf("wrong shared traffic totals: %d %s (%v)", res.Code, res.Body, err)
		}
	}
	assertTraffic(b, 10, 20)
	// A replica running the previous version can rewrite the main state without
	// seeing the second row. Its write must leave the saved traffic intact.
	if _, err := a.pool.Exec(ctx, `UPDATE wildcontrol.state SET document=$1 WHERE cluster=$2`,
		[]byte(`{"jobs":{},"tunnels":{},"enrolled":{"node":"`+enrollmentDigest("Bearer "+enrolled)+`"}}`), cfg.Cluster); err != nil {
		t.Fatal(err)
	}
	assertTraffic(b, 10, 20)
	if res := request(b, "POST", "/v1/traffic/reset", admin, "{}"); res.Code != 200 {
		t.Fatalf("reset through peer: %d %s", res.Code, res.Body)
	}
	assertTraffic(a, 0, 0)
	if res := request(a, "POST", "/v1/nodes/node/report", enrolled, report); res.Code != 200 {
		t.Fatalf("replayed report: %d %s", res.Code, res.Body)
	}
	assertTraffic(b, 0, 0)
	job := request(b, "POST", "/v1/jobs", admin, `{"node":"node","instance":"tunnel","action":"inspect"}`)
	if job.Code != 200 {
		t.Fatalf("queue: %d %s", job.Code, job.Body)
	}
	var queued Job
	_ = json.Unmarshal(job.Body.Bytes(), &queued)
	if res := request(a, "POST", "/v1/nodes/node/report", enrolled, report); res.Code != 200 || !strings.Contains(res.Body.String(), queued.ID) {
		t.Fatal("queued job was not available on peer replica")
	}
	result := `{"instances":[],"result":{"id":"` + queued.ID + `","state":"succeeded"}}`
	for _, replica := range []*SharedController{a, b} {
		if res := request(replica, "POST", "/v1/nodes/node/report", enrolled, result); res.Code != 200 || strings.TrimSpace(res.Body.String()) != "null" {
			t.Fatalf("job acknowledgement not idempotent: %d %s", res.Code, res.Body)
		}
	}
	if res := request(a, "POST", "/v1/nodes/node/revoke", admin, ""); res.Code != 200 {
		t.Fatal("shared revocation failed")
	}
	if res := request(b, "POST", "/v1/nodes/node/report", enrolled, report); res.Code != 401 {
		t.Fatal("revocation did not reach the other replica")
	}
	if res := request(b, "POST", "/v1/nodes/enroll", admin, `{"id":"node"}`); res.Code != 409 {
		t.Fatal("revoked node could re-enroll through peer")
	}
}

func TestDatabaseTLSRequired(t *testing.T) {
	for _, dsn := range []string{"postgres://user@localhost/db?sslmode=disable&target_session_attrs=read-write", "postgres://user@localhost/db?sslmode=require&target_session_attrs=read-write", "postgres://user@localhost/db?sslmode=verify-full"} {
		if _, err := databasePoolConfig(dsn); err == nil {
			t.Fatal("insecure database DSN accepted")
		}
	}
}

func TestCredentialPlaceholdersAndInvalidReports(t *testing.T) {
	if _, err := NewController("REPLACE_WITH_UNIQUE_RANDOM_ADMIN_TOKEN", nil); err == nil {
		t.Fatal("placeholder admin credential accepted")
	}
	if _, err := ProbeHandler("REPLACE_WITH_UNIQUE_RANDOM_PROBE_TOKEN"); err == nil {
		t.Fatal("placeholder probe credential accepted")
	}
	admin, token := strings.Repeat("a", 32), strings.Repeat("b", 32)
	c, err := NewController(admin, map[string]string{"node": token})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"instances":[{"id":"../../path","engine":"wildguard"}]}`,
		`{"instances":[],"routes":[{"id":"r","owns_virtual_ip":true}]}`,
		`{"instances":[],"routes":[{"id":"r","spec":{"id":"r","node":"other"}}]}`,
	} {
		r := httptest.NewRequest(http.MethodPost, "/v1/nodes/node/report", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		c.Handler().ServeHTTP(w, r)
		if w.Code != 400 || !c.nodes["node"].LastSeen.IsZero() {
			t.Fatal("invalid report accepted or changed inventory")
		}
	}
}
