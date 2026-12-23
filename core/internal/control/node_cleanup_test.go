package control

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCleanedNodeCanBeEnrolledAgainWithFreshCredentials(t *testing.T) {
	admin, original, agent, probe := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32)
	path := filepath.Join(t.TempDir(), "state.json")
	static := map[string]string{"iran": original}
	c, err := NewPersistentController(admin, static, path)
	if err != nil {
		t.Fatal(err)
	}
	call := func(route, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("POST", route, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		c.Handler().ServeHTTP(w, r)
		return w
	}
	report := func(token string) int { return call("/v1/nodes/iran/report", token, `{"instances":[]}`).Code }
	if report(original) != 200 {
		t.Fatal("initial static node not authorized")
	}
	c.tunnels["dependent"] = Tunnel{ID: "dependent", Entry: "iran", Exit: "peer", State: "active"}
	if got := call("/v1/nodes/iran/cleanup/begin", admin, "{}"); got.Code != 409 {
		t.Fatalf("server cleanup with dependent tunnel: %d", got.Code)
	}
	delete(c.tunnels, "dependent")
	if got := call("/v1/nodes/iran/cleanup/begin", admin, "{}"); got.Code != 200 || report(original) != 401 {
		t.Fatalf("failed to reserve server cleanup: %d", got.Code)
	}
	newTicket := `{"id":"iran","tunnel_host":"iran.example.com","ssh":"root@192.0.2.5"}`
	if got := call("/v1/onboarding", admin, newTicket); got.Code != 409 {
		t.Fatal("enrollment allowed before remote cleanup confirmation")
	}
	c, err = NewPersistentController(admin, static, path)
	if err != nil || !c.cleanups["iran"] || report(original) != 401 {
		t.Fatalf("cleanup reservation not persisted: %v", err)
	}
	if got := call("/v1/nodes/iran/cleanup/finish", admin, "{}"); got.Code != 200 {
		t.Fatalf("cleanup finish: %d %s", got.Code, got.Body)
	}
	issued := call("/v1/onboarding", admin, newTicket)
	var ticket struct{ Code string }
	if issued.Code != 200 || json.Unmarshal(issued.Body.Bytes(), &ticket) != nil || ticket.Code == "" {
		t.Fatalf("cleaned server ID could not be reused: %d %s", issued.Code, issued.Body)
	}
	claim := `{"code":"` + ticket.Code + `","id":"iran","agent_token":"` + agent + `","profile":{"tunnel_host":"iran.example.com","probe_port":25100,"probe_token":"` + probe + `"}}`
	if got := call("/v1/onboarding/claim", admin, claim); got.Code != 200 || report(agent) != 200 || report(original) != 401 {
		t.Fatalf("new credential or retired static credential: %d %s", got.Code, got.Body)
	}
	c, err = NewPersistentController(admin, static, path)
	if err != nil || report(agent) != 200 || report(original) != 401 {
		t.Fatalf("re-enrolled identity did not survive restart: %v", err)
	}
}

func TestPendingEnrollmentCleanupInvalidatesOneTimeCode(t *testing.T) {
	admin := strings.Repeat("a", 32)
	c, err := NewController(admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	call := func(route, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", route, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+admin)
		w := httptest.NewRecorder()
		c.Handler().ServeHTTP(w, r)
		return w
	}
	body := `{"id":"iran","tunnel_host":"iran.example.com","ssh":"root@192.0.2.5"}`
	issued := call("/v1/onboarding", body)
	var ticket struct{ Code string }
	if issued.Code != 200 || json.Unmarshal(issued.Body.Bytes(), &ticket) != nil {
		t.Fatal("ticket unavailable")
	}
	if call("/v1/nodes/iran/cleanup/begin", "{}").Code != 200 || call("/v1/onboarding/inspect", `{"code":"`+ticket.Code+`"}`).Code != 404 {
		t.Fatal("cleanup did not invalidate unfinished ticket")
	}
	if call("/v1/onboarding", body).Code != 409 || call("/v1/nodes/iran/cleanup/finish", "{}").Code != 200 || call("/v1/onboarding", body).Code != 200 {
		t.Fatal("unfinished registration ID was not reserved and released")
	}
}

func TestCleanupRevokedNodeWithOrphanedTunnel(t *testing.T) {
	for _, test := range []struct {
		name  string
		peer  NodeStatus
		allow bool
	}{
		{"fresh peer without instance", NodeStatus{LastSeen: time.Now()}, true},
		{"offline peer", NodeStatus{LastSeen: time.Now().Add(-2 * time.Minute)}, false},
		{"surviving instance", NodeStatus{LastSeen: time.Now(), Instances: []InstanceStatus{{ID: "orphan"}}}, false},
		{"surviving listener", NodeStatus{LastSeen: time.Now(), Routes: []RouteStatus{{ID: "route", Active: "orphan"}}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			admin := strings.Repeat("a", 32)
			c, err := NewController(admin, nil)
			if err != nil {
				t.Fatal(err)
			}
			c.revoked["iran"] = true
			c.nodes["peer"] = test.peer
			c.tunnels["orphan"] = Tunnel{ID: "orphan", Entry: "iran", Exit: "peer", State: "unmanaged"}
			c.tunnels["active"] = Tunnel{ID: "active", Entry: "other", Exit: "peer", State: "active"}
			r := httptest.NewRequest("POST", "/v1/nodes/iran/cleanup/begin", strings.NewReader("{}"))
			r.Header.Set("Authorization", "Bearer "+admin)
			w := httptest.NewRecorder()
			c.Handler().ServeHTTP(w, r)
			_, retained := c.tunnels["orphan"]
			if test.allow != (w.Code == 200) || retained == test.allow || c.cleanups["iran"] != test.allow || c.tunnels["active"].State != "active" {
				t.Fatalf("cleanup result %d, orphan retained %t: %s", w.Code, retained, w.Body)
			}
		})
	}
}

func TestCleanupUnmanagedPeerBeforeDeletingRevokedNode(t *testing.T) {
	admin, peerToken := strings.Repeat("a", 32), strings.Repeat("b", 32)
	c, err := NewController(admin, map[string]string{"peer": peerToken})
	if err != nil {
		t.Fatal(err)
	}
	c.revoked["iran"] = true
	c.nodes["peer"] = NodeStatus{ID: "peer", LastSeen: time.Now(), Instances: []InstanceStatus{
		{ID: "orphan", Engine: WildPaqet, Managed: true}, {ID: "active", Engine: WildPaqet, Managed: true},
	}}
	c.tunnels["orphan"] = Tunnel{ID: "orphan", Entry: "iran", Exit: "peer", Engine: WildPaqet, State: "unmanaged"}
	c.tunnels["active"] = Tunnel{ID: "active", Entry: "other", Exit: "peer", Engine: WildPaqet, State: "active"}
	call := func(path, token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		c.Handler().ServeHTTP(w, r)
		return w
	}
	path := "/v1/tunnels/orphan/action"
	cleanup := "/v1/nodes/iran/cleanup/begin"
	request := `{"action":"cleanup-peer"}`
	if got := call("/v1/tunnels/active/action", admin, request); got.Code != 409 {
		t.Fatalf("active tunnel accepted orphan cleanup: %d", got.Code)
	}
	var job Job
	got := call(path, admin, request)
	if got.Code != 200 || json.Unmarshal(got.Body.Bytes(), &job) != nil || job.Node != "peer" || job.Instance != "orphan" || job.Action != "remove" {
		t.Fatalf("invalid peer cleanup job: %d %s", got.Code, got.Body)
	}
	if call(path, admin, request).Code != 409 || call(cleanup, admin, `{}`).Code != 409 {
		t.Fatal("duplicate job or premature cleanup accepted")
	}
	job.State = "succeeded"
	report, err := json.Marshal(Report{Instances: []InstanceStatus{{ID: "active", Engine: WildPaqet, Managed: true}}, Result: &job})
	if err != nil || call("/v1/nodes/peer/report", peerToken, string(report)).Code != 200 {
		t.Fatalf("peer cleanup report failed: %v", err)
	}
	if got := call(cleanup, admin, `{}`); got.Code != 200 {
		t.Fatalf("cleanup after report failed: %d %s", got.Code, got.Body)
	}
	if _, exists := c.tunnels["orphan"]; exists || c.tunnels["active"].State != "active" || len(c.nodes["peer"].Instances) != 1 {
		t.Fatal("cleanup did not preserve the active peer tunnel")
	}
	if _, exists := c.jobs[job.ID]; exists {
		t.Fatal("obsolete orphan removal job retained")
	}
}
