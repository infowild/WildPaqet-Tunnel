package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrafficTotalsPersistAndResetAcrossClients(t *testing.T) {
	admin, agent := strings.Repeat("a", 32), strings.Repeat("b", 32)
	path := filepath.Join(t.TempDir(), "state.json")
	reopen := func() *Controller {
		t.Helper()
		c, err := NewPersistentController(admin, map[string]string{"entry": agent}, path)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := reopen()
	request := func(method, endpoint, bearer string, data any, status int) []byte {
		t.Helper()
		payload, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, endpoint, bytes.NewReader(payload))
		r.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		c.Handler().ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: %d want %d: %s", method, endpoint, w.Code, status, w.Body)
		}
		return w.Body.Bytes()
	}
	report := func(telemetry *Telemetry) {
		t.Helper()
		request(http.MethodPost, "/v1/nodes/entry/report", agent, Report{Instances: []InstanceStatus{
			{ID: "pair", Engine: WildPaqet, State: "active", Telemetry: telemetry},
		}}, http.StatusOK)
	}
	assertTraffic := func(tx, rx uint64, hasInstance bool) {
		t.Helper()
		var nodes []NodeStatus
		body := request(http.MethodGet, "/v1/nodes", admin, nil, http.StatusOK)
		want := trafficBytes{TX: tx, RX: rx}
		if err := json.Unmarshal(body, &nodes); err != nil || len(nodes) != 1 || nodes[0].Traffic == nil || nodes[0].Traffic.trafficBytes != want {
			t.Fatalf("traffic totals should be %+v: %s (%v)", want, body, err)
		}
		instance, exists := nodes[0].Traffic.Instances["pair"]
		if exists != hasInstance || (exists && instance != want) {
			t.Fatalf("unexpected tunnel totals: %s", body)
		}
	}
	report(&Telemetry{TXBytes: 100, RXBytes: 190})
	assertTraffic(100, 190, true)
	c = reopen()
	assertTraffic(100, 190, true)
	report(&Telemetry{TXBytes: 100, RXBytes: 190})
	report(nil)
	assertTraffic(100, 190, true)
	// Only TX reset. RX continues from its previous baseline.
	report(&Telemetry{TXBytes: 5, RXBytes: 210})
	assertTraffic(105, 210, true)
	request(http.MethodPost, "/v1/traffic/reset", agent, struct{}{}, http.StatusUnauthorized)
	assertTraffic(105, 210, true)
	request(http.MethodPost, "/v1/traffic/reset", admin, struct{}{}, http.StatusOK)
	c = reopen()
	assertTraffic(0, 0, true)
	report(&Telemetry{TXBytes: 5, RXBytes: 210})
	assertTraffic(0, 0, true)
	report(&Telemetry{TXBytes: 17, RXBytes: 235})
	assertTraffic(12, 25, true)
	request(http.MethodPost, "/v1/nodes/entry/report", agent, Report{}, http.StatusOK)
	assertTraffic(12, 25, false)
}
