package control

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestRouteIncidentHistoryAndBulkClear(t *testing.T) {
	admin, agent := strings.Repeat("a", 32), strings.Repeat("b", 32)
	path := filepath.Join(t.TempDir(), "state.json")
	c, err := NewPersistentController(admin, map[string]string{"entry": agent}, path)
	if err != nil {
		t.Fatal(err)
	}
	c.jobs["pending"] = Job{ID: "pending", Node: "entry", Instance: "pair", Action: "start", State: "pending"}
	c.jobs["finished"] = Job{ID: "finished", Node: "entry", Instance: "pair", Action: "probe", State: "failed"}
	c.jobs["protected"] = Job{ID: "protected", Node: "entry", Instance: "route", Action: "route", State: "succeeded", Inspection: &Inspection{Logs: "old log"}}
	spec := RouteSpec{ID: "route", Node: "entry", Listen: "0.0.0.0:7443", Protocol: "both", Policy: Balanced, IntervalSeconds: 60,
		Candidates: []RouteCandidate{{Instance: "pair", Address: "127.0.0.1:20000"}}}
	c.services["service"] = ServicePlan{ID: "service", Entry: "entry", Ports: []ServicePortPlan{{Route: spec, RouteJob: "protected", State: "published"}}}
	handler := c.Handler()
	request := func(method, path, credential string, body any, status int) *httptest.ResponseRecorder {
		t.Helper()
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+credential)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s: %d want %d: %s", method, path, w.Code, status, w.Body)
		}
		return w
	}
	report := func(ready bool, cause string) {
		request("POST", "/v1/nodes/entry/report", agent,
			Report{Routes: []RouteStatus{{ID: spec.ID, Spec: &spec, Ready: ready, Reason: cause}}}, http.StatusOK)
	}
	report(false, "pair: probe request timed out")
	report(false, "pair: probe request timed out")
	report(false, "pair: probe HTTP 403")
	report(true, "verified path recovered")
	report(true, routeTrafficFailurePrefix+"pair: connection refused")
	w := request("GET", "/v1/operations/route-incidents", admin, nil, http.StatusOK)
	var events []routeIncident
	if err := json.Unmarshal(w.Body.Bytes(), &events); err != nil || len(events) != 2 ||
		events[0].EndedAt != nil || !strings.Contains(events[0].Reason, "connection refused") ||
		events[1].EndedAt == nil || !strings.Contains(events[1].Reason, "HTTP 403") || events[1].Listener != "0.0.0.0:7443 · both" {
		t.Fatalf("unexpected incident transitions: %+v (%v)", events, err)
	}
	request("POST", "/v1/operations/clear-history", agent, map[string]string{}, http.StatusUnauthorized)
	request("GET", "/v1/operations/route-incidents", agent, nil, http.StatusUnauthorized)
	c.statePath = filepath.Join(t.TempDir(), "unavailable", "state.json")
	request("POST", "/v1/operations/clear-history", admin, map[string]string{}, http.StatusInternalServerError)
	if len(c.jobs) != 3 || len(c.routeIncidents) != 2 || c.jobs["protected"].Inspection == nil {
		t.Fatal("failed save did not restore history")
	}
	c.statePath = path
	request("POST", "/v1/operations/clear-history", admin, map[string]string{}, http.StatusOK)
	saved, err := NewPersistentController(admin, map[string]string{"entry": agent}, path)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.jobs) != 2 || saved.jobs["pending"].State != "pending" ||
		saved.jobs["protected"].State != "succeeded" || saved.jobs["protected"].Inspection != nil ||
		len(saved.routeIncidents) != 1 || saved.routeIncidents[0].EndedAt != nil ||
		saved.services["service"].Ports[0].RouteJob != "protected" {
		t.Fatalf("clear discarded required state: jobs=%+v incidents=%+v", saved.jobs, saved.routeIncidents)
	}
}

func TestRevokingNodeEndsRouteIncidents(t *testing.T) {
	admin := strings.Repeat("a", 32)
	path := filepath.Join(t.TempDir(), "state.json")
	c, err := NewPersistentController(admin, nil, path)
	if err != nil {
		t.Fatal(err)
	}
	c.enrolled["entry"] = strings.Repeat("a", 64)
	c.routeIncidents = []routeIncident{{Node: "entry", Route: "first"}, {Node: "other", Route: "second"}}
	req := httptest.NewRequest("POST", "/v1/nodes/entry/revoke", nil)
	req.Header.Set("Authorization", "Bearer "+admin)
	w := httptest.NewRecorder()
	c.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	saved, err := NewPersistentController(admin, nil, path)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.routeIncidents) != 2 || saved.routeIncidents[0].EndedAt == nil || saved.routeIncidents[1].EndedAt != nil {
		t.Fatalf("revocation ended the wrong incidents: %+v", saved.routeIncidents)
	}
}

func TestProbeDiagnosticsDistinguishHealthAndUploadFailure(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/upload" {
			http.Error(w, "internal detail must not be returned", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.Copy(w, r.Body)
	}))
	defer server.Close()
	cfg := ProbeConfig{URL: server.URL, Token: strings.Repeat("x", 32), CandidateID: "pair", Source: "entry", Destination: "exit"}
	m, err := Measure(context.Background(), server.Client(), cfg)
	if err == nil || !strings.Contains(err.Error(), "upload probe: probe HTTP 503") ||
		strings.Contains(err.Error(), "internal detail") || m.Received != probeFrames {
		t.Fatalf("incorrect probe failure: %+v %v", m, err)
	}
	if err := checkProbeError(context.Background(), http.DefaultClient, cfg); err == nil ||
		!strings.Contains(err.Error(), "TLS certificate verification failed") || strings.Contains(err.Error(), cfg.URL) {
		t.Fatalf("incorrect TLS diagnosis: %v", err)
	}
	runtime := routeRuntime{spec: RouteSpec{Protocol: "both", Candidates: []RouteCandidate{{Instance: "pair"}}},
		status:        RouteStatus{ID: "route", Reason: "no verified route candidate"},
		probeFailures: map[string]string{"pair": "probe HTTP 503"}}
	runtime.tcpReady.Store(true)
	status := runtime.snapshot()
	if status.Ready || !strings.Contains(status.Reason, "UDP public listener is not running") ||
		!strings.Contains(status.Reason, "pair: probe HTTP 503") {
		t.Fatalf("incorrect readiness diagnosis: %+v", status)
	}
}
