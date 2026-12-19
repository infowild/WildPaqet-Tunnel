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
	route := &routeRuntime{spec: RouteSpec{ID: "edge", Protocol: "both", IntervalSeconds: 15}, status: RouteStatus{Active: "a", Health: map[string]bool{"a": true}, HealthCheckedAt: now, Measurements: []Measurement{{CandidateID: "a", Verified: true, MeasuredAt: now}}}}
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
