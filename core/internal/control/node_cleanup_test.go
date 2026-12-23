package control

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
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
