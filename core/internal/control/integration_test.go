package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type telegramTestTransport func(*http.Request) (*http.Response, error)

func (transport telegramTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestTelegramPairingMonitoringAndAlerts(t *testing.T) {
	admin := strings.Repeat("a", 32)
	botToken := "123456789:" + strings.Repeat("x", 35)
	tokens := map[string]string{"entry": strings.Repeat("b", 32)}
	statePath := filepath.Join(t.TempDir(), "controller.json")
	c, err := NewPersistentController(admin, tokens, statePath)
	if err != nil {
		t.Fatal(err)
	}
	type delivery struct {
		Chat    int64  `json:"chat_id"`
		Message string `json:"text"`
	}
	var sent []delivery
	var updates []telegramUpdate
	var duringPoll func()
	api := telegramAPI{client: &http.Client{Transport: telegramTestTransport(func(r *http.Request) (*http.Response, error) {
		var result any
		if r.URL.Host != "api.telegram.org" || !strings.HasPrefix(r.URL.Path, "/bot"+botToken+"/") {
			t.Fatal("request did not reach the expected test Bot API path")
		}
		switch r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:] {
		case "getMe":
			result = map[string]any{"is_bot": true, "username": "WildTestBot"}
		case "getUpdates":
			if duringPoll != nil {
				duringPoll()
				duringPoll = nil
			}
			result = updates
			updates = nil
		case "sendMessage":
			var message delivery
			if err := json.NewDecoder(r.Body).Decode(&message); err != nil {
				return nil, err
			}
			sent = append(sent, message)
			result = map[string]int{"message_id": len(sent)}
		default:
			t.Fatal("unexpected Telegram method")
		}
		body, err := json.Marshal(map[string]any{"ok": true, "result": result})
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}}
	original := telegramService
	telegramService = api
	t.Cleanup(func() { telegramService = original })
	request := func(method, path, auth, body string, status int) string {
		t.Helper()
		r := httptest.NewRequest(method, "/v1/telegram"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+auth)
		w := httptest.NewRecorder()
		c.Handler().ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s returned %d, want %d: %s", path, w.Code, status, w.Body)
		}
		return w.Body.String()
	}
	request(http.MethodGet, "", tokens["entry"], "", http.StatusUnauthorized)
	config := request(http.MethodPost, "", admin, `{"token":"`+botToken+`"}`, http.StatusOK)
	if strings.Contains(config, botToken) || !strings.Contains(config, "WildTestBot") || c.telegram.Code == "" {
		t.Fatal("invalid or unsafe Telegram settings response")
	}
	visit := func(_ context.Context, write bool, visit func(*Controller) bool) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		if visit(c) && write {
			return c.saveJobs()
		}
		return nil
	}
	began := time.Now().Add(-2 * time.Minute)
	cycle := func() { telegramCycle(t.Context(), api, visit, began) }
	queue := func(id, chat int64, kind, text string) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"update_id": id, "message": map[string]any{
			"text": text, "chat": map[string]any{"type": kind, "id": chat},
		}})
		if err != nil {
			t.Fatal(err)
		}
		var update telegramUpdate
		if err := json.Unmarshal(body, &update); err != nil {
			t.Fatal(err)
		}
		updates = append(updates, update)
	}
	code := c.telegram.Code
	queue(1, 99, "private", "/status")
	queue(2, 99, "group", "/link "+code)
	queue(3, 99, "private", "/link wrong")
	cycle()
	if len(sent) != 0 || c.telegram.Chat != 0 || c.telegram.Offset != 4 {
		t.Fatal("unpaired chat received information or could claim the bot")
	}
	queue(4, 42, "private", "/link "+code)
	cycle()
	if len(sent) != 1 || sent[0].Chat != 42 || c.telegram.Chat != 42 || c.telegram.Code != "" {
		t.Fatal("private pairing did not consume the code")
	}
	spec := &RouteSpec{ID: "web", Listen: "0.0.0.0:8443", Protocol: "both",
		Candidates: []RouteCandidate{{Instance: "path"}, {Instance: "backup", Standby: true}}}
	c.nodes["entry"] = NodeStatus{ID: "entry", LastSeen: time.Now(), Routes: []RouteStatus{
		{ID: spec.ID, Spec: spec, Active: "backup", Previous: "path", Ready: true, Reason: "health-check failover; dial timeout"},
	}}
	queue(5, 99, "private", "/incidents")
	queue(6, 42, "private", "/status")
	cycle()
	if len(sent) != 3 || !strings.Contains(sent[1].Message, "Servers online: 1/1") ||
		!strings.Contains(sent[2].Message, "Standby backup") || !strings.Contains(sent[2].Message, "dial timeout") {
		t.Fatalf("monitoring or alert delivery mismatch: %+v", sent)
	}
	if slices.ContainsFunc(sent, func(message delivery) bool { return message.Chat != 42 }) {
		t.Fatal("monitoring data was sent outside the paired chat")
	}
	cycle()
	if len(sent) != 3 {
		t.Fatal("ongoing incident was notified again")
	}
	reloaded, err := NewPersistentController(admin, tokens, statePath)
	if err != nil || reloaded.telegram.Chat != 42 || reloaded.telegram.Offset != 7 || len(reloaded.telegram.Alerts) != 1 {
		t.Fatalf("bot pairing and delivery state were not persisted: %v", err)
	}
	if reloaded.telegramMonitoring(time.Now(), time.Now()).issues["route/entry/web"] == "" {
		t.Fatal("an unreported listener was marked cleared after a Controller restart")
	}
	node := c.nodes["entry"]
	node.Routes[0].Active, node.Routes[0].Previous, node.Routes[0].Reason = "path", "", "verified route"
	c.nodes["entry"] = node
	cycle()
	if len(sent) != 4 || !strings.Contains(sent[3].Message, "Cleared · Public listener entry/web") {
		t.Fatal("recovery notification missing")
	}
	snapshot, _, err := c.backupSnapshot()
	if err != nil || bytes.Contains(snapshot.State, []byte(botToken)) {
		t.Fatal("Telegram credentials leaked into panel backup")
	}
	duringPoll = func() { request(http.MethodPost, "/pair", admin, "{}", http.StatusOK) }
	queue(7, 42, "private", "/status")
	cycle()
	if len(sent) != 4 || c.telegram.Chat != 0 {
		t.Fatal("unlinked chat received status after the poll resumed")
	}
	request(http.MethodPost, "/remove", admin, "{}", http.StatusOK)
	cycle()
	if c.telegram != nil || len(sent) != 4 {
		t.Fatal("removed bot still has configuration or sent messages")
	}
}

func TestTelegramTransportErrorHidesToken(t *testing.T) {
	token := "123456789:" + strings.Repeat("x", 35)
	api := telegramAPI{client: &http.Client{Transport: telegramTestTransport(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New(r.URL.String())
	})}}
	err := api.call(t.Context(), token, "getMe", struct{}{}, nil)
	if err == nil || strings.Contains(err.Error(), token) {
		t.Fatal("Telegram transport error failed to redact the token")
	}
}

func TestTelegramDailyBackup(t *testing.T) {
	admin, token := strings.Repeat("a", 32), "123456789:"+strings.Repeat("x", 35)
	c, err := NewController(admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.telegram = telegramPairing(token, "WildTestBot", 0)
	c.telegram.Chat = 42
	toggle := httptest.NewRequest(http.MethodPost, "/v1/telegram/backup", strings.NewReader(`{"enabled":true}`))
	toggle.Header.Set("Authorization", "Bearer "+admin)
	response := httptest.NewRecorder()
	c.Handler().ServeHTTP(response, toggle)
	if response.Code != http.StatusOK || !c.telegram.BackupEnabled || time.Until(c.telegram.BackupDue) < 23*time.Hour {
		t.Fatalf("daily backup was not scheduled: %s", response.Body)
	}
	deliveries := 0
	api := telegramAPI{client: &http.Client{Transport: telegramTestTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/sendDocument") {
			body, err := io.ReadAll(r.Body)
			if err != nil || int64(len(body)) != r.ContentLength {
				t.Fatalf("backup upload did not declare its exact multipart size: %v", err)
			}
			_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil {
				return nil, err
			}
			parts := multipart.NewReader(bytes.NewReader(body), params["boundary"])
			var archive []byte
			var chat, password string
			for {
				part, err := parts.NextPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					return nil, err
				}
				data, err := io.ReadAll(part)
				if err != nil {
					return nil, err
				}
				switch part.FormName() {
				case "caption":
					_, password, _ = strings.Cut(string(data), "Backup passphrase: ")
				case "chat_id":
					chat = string(data)
				case "document":
					archive = data
				case "protect_content":
					t.Fatal("Telegram file protection would block saving the backup")
				}
			}
			plain, err := openPanelBackup([]byte(password), archive)
			if chat != "42" || len(password) != 48 || err != nil || bytes.Contains(plain, []byte(token)) {
				t.Fatal("backup did not include a usable passphrase and encrypted panel data for the paired chat")
			}
			deliveries++
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ok":true,"result":[]}`))}, nil
	})}}
	visit := func(_ context.Context, _ bool, use func(*Controller) bool) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		use(c)
		return nil
	}
	telegramCycle(t.Context(), api, visit, time.Now())
	if deliveries != 0 {
		t.Fatal("backup was sent before its scheduled time")
	}
	c.jobs["pending"] = Job{State: "pending"}
	c.telegram.BackupDue = time.Now().Add(-time.Minute)
	telegramCycle(t.Context(), api, visit, time.Now())
	if deliveries != 0 || c.telegram.BackupError == "" || time.Until(c.telegram.BackupDue) < 14*time.Minute {
		t.Fatal("the worker did not defer a backup while a job was pending")
	}
	delete(c.jobs, "pending")
	c.telegram.BackupDue = time.Now().Add(-time.Minute)
	telegramCycle(t.Context(), api, visit, time.Now())
	telegramCycle(t.Context(), api, visit, time.Now())
	if deliveries != 1 || c.telegram.BackupLast.IsZero() || time.Until(c.telegram.BackupDue) < 23*time.Hour {
		t.Fatal("daily backup was not delivered once and rescheduled")
	}
}

func TestPublishedRouteRecheckThroughControllerAndAgent(t *testing.T) {
	admin, token := strings.Repeat("a", 32), strings.Repeat("b", 32)
	controller, err := NewPersistentController(admin, map[string]string{"entry": token}, filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(controller.Handler())
	defer server.Close()
	route := &routeRuntime{
		spec: RouteSpec{ID: "service-p7443", Node: "entry", Listen: "0.0.0.0:7443", Protocol: "both",
			Policy: Balanced, IntervalSeconds: 60, Candidates: []RouteCandidate{{Instance: "path", Address: "127.0.0.1:20000"}}},
		status:      RouteStatus{ID: "service-p7443", Reason: "no verified route candidate"},
		checkHealth: make(chan struct{}, 1), checkQuality: make(chan struct{}, 1),
	}
	agent := Agent{ID: "entry", Token: token, Controller: server.URL, managed: &managedRuntime{},
		routes: map[string]*routeRuntime{route.spec.ID: route}}
	rerun := func(credential string, expected int) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/routes/service-p7443/recheck", strings.NewReader(`{"node":"entry"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+credential)
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != expected {
			t.Fatalf("route recheck returned %d, want %d", res.StatusCode, expected)
		}
	}
	sync := func() {
		t.Helper()
		if err := agent.Sync(context.Background(), server.Client()); err != nil {
			t.Fatal(err)
		}
	}
	sync()
	rerun(token, http.StatusUnauthorized)
	rerun(admin, http.StatusOK)
	rerun(admin, http.StatusConflict)
	sync()
	if agent.result == nil || agent.result.State != "succeeded" || agent.result.Route != nil ||
		len(route.checkHealth) != 1 || len(route.checkQuality) != 1 {
		t.Fatalf("recheck did not wake the existing route: %+v", agent.result)
	}
	if route.revision != 0 || route.spec.Listen != "0.0.0.0:7443" || route.spec.Candidates[0].Instance != "path" {
		t.Fatal("recheck modified the public route")
	}
	sync()
	for _, job := range controller.jobs {
		if job.State != "succeeded" || job.Route != nil || job.Deployment != nil {
			t.Fatalf("route check persisted unexpected deployment state: %+v", job)
		}
	}
	legacy := controller.nodes["entry"]
	legacy.RouteCheck = false
	controller.nodes["entry"] = legacy
	rerun(admin, http.StatusConflict)
}

func TestControllerAgent(t *testing.T) {
	admin, token, other := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	controller, err := NewController(admin, map[string]string{"one": token, "two": other})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(controller.Handler())
	defer server.Close()
	client := server.Client()
	panelAssets := []struct {
		path    string
		markers []string
	}{
		{"/", []string{`id="attention-slot"`, `id="path-lines"`, `id="fleet-traffic-sum"`, "Prepare a standby entry"}},
		{"/panel.js", []string{"Needs attention", "Fleet status timeline", "Retry route check"}},
		{"/panel.css", []string{".nav-attention", ".path-line", ".fleet-panel"}},
	}
	for _, asset := range panelAssets {
		res, err := client.Get(server.URL + asset.path)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != http.StatusOK || res.Header.Get("Content-Security-Policy") == "" {
			t.Fatalf("panel asset failed: %s %d (%v)", asset.path, res.StatusCode, err)
		}
		for _, marker := range asset.markers {
			if !bytes.Contains(body, []byte(marker)) {
				t.Errorf("panel asset %s is missing %q", asset.path, marker)
			}
		}
	}
	request := func(method, path, credential, body string, status int) []byte {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+credential)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var raw json.RawMessage
		if res.StatusCode != status {
			t.Fatalf("%s %s: expected %d, got %d", method, path, status, res.StatusCode)
		}
		if status == 200 {
			if err := json.NewDecoder(res.Body).Decode(&raw); err != nil {
				t.Fatal(err)
			}
		}
		return raw
	}
	request("GET", "/v1/nodes", token, "", 401)
	request("POST", "/v1/nodes/two/report", token, `{"instances":[]}`, 401)
	agent := Agent{ID: "one", Token: token, Controller: server.URL, Instances: []Instance{{ID: "test", Engine: WildGuard, Binary: "missing-engine", Config: "missing"}}}
	if err := agent.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := agent.Sync(context.Background(), client); err != nil {
		t.Fatal(err)
	}
	var nodes []NodeStatus
	if err := json.Unmarshal(request("GET", "/v1/nodes", admin, "", 200), &nodes); err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 || !nodes[0].Online || nodes[1].Online || nodes[0].Instances[0].Installed {
		t.Fatalf("wrong status: %+v", nodes)
	}
	request("POST", "/v1/jobs", admin, `{"node":"one","instance":"test","action":"start"}`, 200)
	request("POST", "/v1/jobs", admin, `{"node":"one","instance":"test","action":"stop"}`, 409)
	for range 2 {
		if err := agent.Sync(context.Background(), client); err != nil {
			t.Fatal(err)
		}
	}
	var jobs []Job
	if err := json.Unmarshal(request("GET", "/v1/jobs", admin, "", 200), &jobs); err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].State != "failed" {
		t.Fatalf("unexpected job result: %+v", jobs)
	}
}

func TestAgentReportsQueuedJobResultsWithoutWaitingForIdleInterval(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	jobs := []string{"first", "second", "third"}
	var completed atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report Report
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
			http.Error(w, "invalid report", http.StatusBadRequest)
			return
		}
		index := int(completed.Load())
		if report.Result != nil {
			if index >= len(jobs) || report.Result.ID != jobs[index] {
				t.Errorf("unexpected result %q", report.Result.ID)
				http.Error(w, "unexpected result", http.StatusBadRequest)
				return
			}
			index = int(completed.Add(1))
		}
		if index == len(jobs) {
			respond(w, nil)
			cancel()
			return
		}
		respond(w, Job{ID: jobs[index], Node: "entry", Instance: "missing", Action: "inspect", State: "pending"})
	}))
	defer server.Close()
	agent := Agent{ID: "entry", Controller: server.URL, Token: strings.Repeat("a", 32), SyncIntervalSeconds: 30}
	started := time.Now()
	if err := agent.Run(ctx, server.Client(), func(error) {}); err != nil {
		t.Fatal(err)
	}
	if got := int(completed.Load()); got != len(jobs) {
		t.Fatalf("only %d/%d job results reported in %v", got, len(jobs), time.Since(started))
	}
}

func TestObserveInstancesDoesNotSerializeMetricsRequests(t *testing.T) {
	const count = 4
	var arrived atomic.Int32
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if arrived.Add(1) == count {
			close(release)
		}
		select {
		case <-release:
			respond(w, map[string]any{"active_transport": "tcp-tls", "pool_healthy": 2, "pool_size": 2})
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	config := filepath.Join(t.TempDir(), "engine.toml")
	if err := os.WriteFile(config, []byte("[pool]\nsize = 2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	instances := make([]Instance, 0, count)
	for _, id := range []string{"first", "second", "third", "fourth"} {
		instances = append(instances, Instance{ID: id, Engine: WildGuard, Binary: binary, Config: config, StatusEndpoint: server.Listener.Addr().String()})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	statuses := observeInstances(ctx, instances)
	for index, status := range statuses {
		if status.ID != instances[index].ID || status.Telemetry == nil || status.Telemetry.HealthyPool != 2 {
			t.Fatalf("metrics requests did not run concurrently: %+v", status)
		}
	}
}

func TestPendingJobDispatchPrioritizesCleanupAndKeepsFIFO(t *testing.T) {
	now := time.Now()
	c := &Controller{jobs: map[string]Job{
		"probe":     {ID: "probe", Node: "entry", Action: "probe", State: "pending", CreatedAt: now},
		"deploy":    {ID: "deploy", Node: "entry", Action: "deploy", State: "pending", CreatedAt: now.Add(time.Second)},
		"remove":    {ID: "remove", Node: "entry", Action: "remove", State: "pending", CreatedAt: now.Add(2 * time.Second)},
		"route":     {ID: "route", Node: "entry", Action: "route-remove", State: "pending", CreatedAt: now.Add(3 * time.Second)},
		"unrelated": {ID: "unrelated", Node: "exit", Action: "remove", State: "pending", CreatedAt: now},
	}}
	for _, expected := range []string{"remove", "route", "probe", "deploy"} {
		job := c.nextPendingJob("entry")
		if job == nil || job.ID != expected {
			t.Fatalf("expected %s, got %+v", expected, job)
		}
		delete(c.jobs, job.ID)
	}
	if job := c.nextPendingJob("entry"); job != nil {
		t.Fatalf("unexpected job: %+v", job)
	}
}

func TestNativePoolSettings(t *testing.T) {
	for _, test := range []struct {
		engine Engine
		config string
		size   int
	}{
		{WildPaqet, "transport:\n  conn: 4\n", 4},
		{WildGuard, "[pool]\nsize = 6\n", 6},
		{WildSpeed, "lanes = 8\n", 8},
	} {
		size, err := PoolSize(test.engine, []byte(test.config))
		if err != nil || size != test.size {
			t.Fatalf("%s: %d %v", test.engine, size, err)
		}
		draft, err := RenderPool(test.engine, []byte(test.config), 3)
		if err != nil {
			t.Fatal(err)
		}
		got, err := PoolSize(test.engine, draft)
		if err != nil || got != 3 {
			t.Fatalf("%s draft: %d %v", test.engine, got, err)
		}
	}
	if _, err := PoolSize(WildGuard, []byte("[pool]\nsize = 17\n")); err == nil {
		t.Fatal("accepted invalid pool size")
	}
}

func TestPersistentController(t *testing.T) {
	admin, token := strings.Repeat("a", 32), strings.Repeat("b", 32)
	path := filepath.Join(t.TempDir(), "jobs.json")
	c, err := NewPersistentController(admin, map[string]string{"one": token}, path)
	if err != nil {
		t.Fatal(err)
	}
	c.jobs["job"] = Job{ID: "job", Node: "one", Instance: "instance", Action: "start", State: "pending"}
	if err := c.saveJobs(); err != nil {
		t.Fatal(err)
	}
	restored, err := NewPersistentController(admin, map[string]string{"one": token}, path)
	if err != nil {
		t.Fatal(err)
	}
	if restored.jobs["job"] != c.jobs["job"] {
		t.Fatal("job not restored")
	}
}

func TestOptimizerProtectsQuality(t *testing.T) {
	now := time.Now()
	targets := Targets{MaxAge: 10 * time.Minute, MinSamples: 20, MaxLoss: 0.1, TargetRTTMS: 50, TargetJitterMS: 10, TargetMbps: 100}
	trials := make([]Trial, 3)
	for i := range trials {
		b := Measurement{CandidateID: "current", Source: "a", Destination: "b", Workload: "bulk", MeasuredAt: now.Add(time.Duration(i-3) * time.Minute), Verified: true, Sent: 100, Received: 100, P95RTTMS: 100, JitterMS: 10, UploadMbps: 30, DownloadMbps: 30}
		c := b
		c.CandidateID = "candidate"
		c.UploadMbps = 100
		c.DownloadMbps = 100
		c.P95RTTMS = 50
		trials[i] = Trial{Baseline: b, Candidate: c}
	}
	decision, err := Optimize(trials, Balanced, targets, now)
	if err != nil || !decision.Improve {
		t.Fatalf("expected improvement: %+v %v", decision, err)
	}
	trials[1].Candidate.JitterMS = 30
	decision, err = Optimize(trials, Balanced, targets, now)
	if err != nil || decision.Improve {
		t.Fatalf("accepted degraded jitter: %+v %v", decision, err)
	}
}

func TestCommonProbe(t *testing.T) {
	token := strings.Repeat("p", 32)
	handler, err := ProbeHandler(token)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewTLSServer(handler)
	defer s.Close()
	cfg := ProbeConfig{URL: s.URL, Token: token, CandidateID: "test", Source: "a", Destination: "b"}
	result, err := Measure(context.Background(), s.Client(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Verified || result.Sent != 24 || result.Received != 24 || result.UploadMbps <= 0 || result.DownloadMbps <= 0 {
		t.Fatalf("invalid probe result: %+v", result)
	}
	cfg.Token = strings.Repeat("x", 32)
	if err := checkProbeError(context.Background(), s.Client(), cfg); err == nil || err.Error() != "probe HTTP 401" {
		t.Fatalf("probe authorization failure was not diagnosed: %v", err)
	}
	result, err = Measure(context.Background(), s.Client(), cfg)
	if err == nil || result.Verified || result.Received != 0 {
		t.Fatal("invalid credential accepted")
	}
}

func TestProbeJobAndRecommendation(t *testing.T) {
	token, admin, probeToken := strings.Repeat("n", 32), strings.Repeat("a", 32), strings.Repeat("p", 32)
	handler, err := ProbeHandler(probeToken)
	if err != nil {
		t.Fatal(err)
	}
	probe := httptest.NewTLSServer(handler)
	defer probe.Close()
	c, err := NewController(admin, map[string]string{"source": token})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(c.Handler())
	defer server.Close()
	client := server.Client()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfg, []byte("lanes = 2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a := Agent{ID: "source", Token: token, Controller: server.URL, Instances: []Instance{{ID: "candidate", Engine: WildSpeed, Binary: bin, Config: cfg,
		Probe: &ProbeConfig{URL: probe.URL, Token: probeToken, CandidateID: "candidate", Source: "source", Destination: "target"}}}}
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := a.Sync(context.Background(), client); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/jobs", strings.NewReader(`{"node":"source","instance":"candidate","action":"probe"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+admin)
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("queue probe: HTTP %d", res.StatusCode)
	}
	for range 2 {
		if err := a.Sync(context.Background(), client); err != nil {
			t.Fatal(err)
		}
	}
	req, err = http.NewRequest(http.MethodGet, server.URL+"/v1/recommendations?source=source&destination=target&policy=balanced", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+admin)
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var recommendations []Recommendation
	if err := json.NewDecoder(res.Body).Decode(&recommendations); err != nil {
		t.Fatal(err)
	}
	if len(recommendations) != 1 || !recommendations[0].Eligible || recommendations[0].CandidateID != "candidate" {
		t.Fatalf("unexpected recommendation: %+v", recommendations)
	}
}

func TestWildGuardTelemetryRedactsSecrets(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" {
			t.Error("wrong path")
		}
		_, _ = w.Write([]byte(`{"active_transport":"wss","pool_healthy":2,"pool_size":4,"active_conns":3,"bytes_tx":100,"bytes_rx":200,"pairing_token":"sensitive-token"}`))
	}))
	defer s.Close()
	i := Instance{Engine: WildGuard, StatusEndpoint: strings.TrimPrefix(s.URL, "http://")}
	got, err := i.nativeStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.HealthyPool != 2 || got.TotalPool != 4 || got.Carrier != "wss" {
		t.Fatalf("wrong telemetry: %+v", got)
	}
	data, err := json.Marshal(got)
	if err != nil || bytes.Contains(data, []byte("sensitive-token")) {
		t.Fatal("unexpected secret in telemetry")
	}
	i.StatusEndpoint = "203.0.113.1:9090"
	if _, err := i.nativeStatus(context.Background()); err == nil {
		t.Fatal("accepted nonlocal endpoint")
	}
}
