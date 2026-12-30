package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"unicode/utf8"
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
		Chat      int64  `json:"chat_id"`
		MessageID int64  `json:"message_id"`
		Message   string `json:"text"`
		Markup    struct {
			Buttons [][]telegramButton `json:"inline_keyboard"`
		} `json:"reply_markup"`
	}
	var sent, edited []delivery
	var answered []string
	var updates []telegramUpdate
	var duringPoll func()
	var editDescription string
	api := telegramAPI{client: &http.Client{Transport: telegramTestTransport(func(r *http.Request) (*http.Response, error) {
		var result any
		if r.URL.Host != "api.telegram.org" || !strings.HasPrefix(r.URL.Path, "/bot"+botToken+"/") {
			t.Fatal("request did not reach the expected test Bot API path")
		}
		method := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		switch method {
		case "getMe":
			result = map[string]any{"is_bot": true, "username": "WildTestBot"}
		case "getUpdates":
			var poll struct {
				Allowed []string `json:"allowed_updates"`
			}
			if err := json.NewDecoder(r.Body).Decode(&poll); err != nil || !slices.Contains(poll.Allowed, "callback_query") {
				t.Fatal("polling must request Telegram button callbacks")
			}
			if duringPoll != nil {
				duringPoll()
				duringPoll = nil
			}
			result = updates
			updates = nil
		case "sendMessage", "editMessageText":
			var message delivery
			if err := json.NewDecoder(r.Body).Decode(&message); err != nil {
				return nil, err
			}
			if method == "editMessageText" {
				edited = append(edited, message)
				if editDescription != "" {
					body, _ := json.Marshal(map[string]any{"ok": false, "error_code": 400, "description": editDescription})
					editDescription = ""
					return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(bytes.NewReader(body))}, nil
				}
			} else {
				sent = append(sent, message)
			}
			result = map[string]int{"message_id": len(sent)}
		case "answerCallbackQuery":
			var answer struct {
				ID string `json:"callback_query_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&answer); err != nil || answer.ID == "" {
				t.Fatal("invalid acknowledgement for callback")
			}
			answered = append(answered, answer.ID)
			result = true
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
	var updateID int64
	enqueue := func(update map[string]any) {
		t.Helper()
		updateID++
		update["update_id"] = updateID
		body, err := json.Marshal(update)
		if err != nil {
			t.Fatal(err)
		}
		var typed telegramUpdate
		if err := json.Unmarshal(body, &typed); err != nil {
			t.Fatal(err)
		}
		updates = append(updates, typed)
	}
	queue := func(chat int64, kind, text string) {
		enqueue(map[string]any{"message": map[string]any{"text": text, "chat": map[string]any{"type": kind, "id": chat}}})
	}
	callback := func(id string, sender, chat, message int64, kind, action string, origin ...delivery) {
		info := map[string]any{"message_id": message, "date": time.Now().Unix(), "chat": map[string]any{"type": kind, "id": chat}}
		if len(origin) > 0 {
			info["text"], info["reply_markup"] = origin[0].Message, origin[0].Markup
		}
		enqueue(map[string]any{"callback_query": map[string]any{
			"id": id, "from": map[string]any{"id": sender}, "data": action,
			"message": info,
		}})
	}
	button := func(message delivery, label string) string {
		t.Helper()
		for _, row := range message.Markup.Buttons {
			for _, item := range row {
				if strings.HasPrefix(item.Text, label) {
					return item.Data
				}
			}
		}
		t.Fatalf("missing %q button in %s", label, message.Message)
		return ""
	}
	code := c.telegram.Code
	queue(99, "private", "/status")
	queue(99, "group", "/link "+code)
	queue(99, "private", "/link wrong")
	queue(42, "private", "/start")
	cycle()
	if len(sent) != 0 || c.telegram.Chat != 0 || c.telegram.Offset != updateID+1 {
		t.Fatal("unpaired chat received information or could claim the bot")
	}
	queue(42, "private", "/link "+code)
	cycle()
	if len(sent) != 1 || sent[0].Chat != 42 || c.telegram.Chat != 42 || c.telegram.Code != "" ||
		!strings.Contains(sent[0].Message, "WildPaqet linked.") || strings.Contains(sent[0].Message, code) {
		t.Fatal("private pairing did not open the dashboard and consume the code")
	}
	tunnelsButton := button(sent[0], "Tunnels")
	serversButton := button(sent[0], "Servers")
	spec := &RouteSpec{ID: "web", Listen: "0.0.0.0:8443", Protocol: "both",
		Candidates: []RouteCandidate{{Instance: "path"}, {Instance: "backup", Standby: true}}}
	otherPort := RouteSpec{ID: "web-http", Listen: "0.0.0.0:8080", Protocol: "tcp",
		Candidates: []RouteCandidate{{Instance: "path"}, {Instance: "backup", Standby: true, StandbyDisabled: true}}}
	instances := []InstanceStatus{{ID: "path", State: "active"}, {ID: "backup", State: "active"}}
	c.nodes["entry"] = NodeStatus{ID: "entry", DisplayName: "Public entry", LastSeen: time.Now(), Instances: instances, Routes: []RouteStatus{
		{ID: spec.ID, Spec: spec, Active: "backup", Previous: "path", Ready: true, Reason: "health-check failover; dial timeout token=" + admin},
		{ID: otherPort.ID, Spec: &otherPort, Active: "path", Ready: true},
	}}
	c.nodes["exit"] = NodeStatus{ID: "exit", LastSeen: time.Now(), Instances: instances}
	c.tunnels["path"] = Tunnel{ID: "path", Entry: "entry", Exit: "exit", Engine: WildPaqet, Carrier: "h2", State: "active"}
	c.tunnels["backup"] = Tunnel{ID: "backup", Entry: "entry", Exit: "exit", Engine: WildSpeed, Carrier: "quic", State: "active"}
	c.services["multi"] = ServicePlan{ID: "multi", Entry: "entry", Ports: []ServicePortPlan{{Route: *spec}, {Route: otherPort}}}
	queue(99, "private", "/incidents")
	queue(42, "private", "/start")
	cycle()
	if len(sent) != 3 || !strings.Contains(sent[1].Message, "Servers online: 2/2") ||
		!strings.Contains(sent[1].Message, "Listeners on standby: 1") || !strings.Contains(sent[2].Message, "Standby backup") ||
		!strings.Contains(sent[2].Message, "dial timeout token=[redacted]") || strings.Contains(sent[2].Message, admin) {
		t.Fatalf("monitoring or alert delivery mismatch: %+v", sent)
	}
	button(sent[1], "Overview")
	if slices.ContainsFunc(sent, func(message delivery) bool { return message.Chat != 42 }) {
		t.Fatal("monitoring data was sent outside the paired chat")
	}
	cycle()
	if len(sent) != 3 {
		t.Fatal("ongoing incident was notified again")
	}
	reloaded, err := NewPersistentController(admin, tokens, statePath)
	if err != nil || reloaded.telegram.Chat != 42 || reloaded.telegram.Offset != updateID+1 || len(reloaded.telegram.Alerts) != 1 {
		t.Fatalf("bot pairing and delivery state were not persisted: %v", err)
	}
	if reloaded.telegramMonitoring(time.Now(), time.Now()).issues["route/entry/web"] == "" {
		t.Fatal("an unreported listener was marked cleared after a Controller restart")
	}
	detailButton := button(sent[2], "Details")
	callback("other-sender", 99, 42, 11, "private", serversButton)
	callback("group", 42, 42, 11, "group", serversButton)
	callback("other-chat", 42, 99, 11, "private", serversButton)
	callback("servers", 42, 42, 11, "private", serversButton)
	callback("tunnels", 42, 42, 11, "private", tunnelsButton)
	callback("incident", 42, 42, 12, "private", detailButton, sent[2])
	cycle()
	if len(sent) != 3 || len(edited) != 3 || len(answered) != 6 ||
		edited[0].MessageID != 11 || !strings.Contains(edited[0].Message, "Last heartbeat") ||
		!strings.Contains(edited[0].Message, "Public entry") ||
		!strings.Contains(edited[1].Message, "wildspeed/quic") ||
		!strings.Contains(edited[2].Message, "Status: Open") || !strings.Contains(edited[2].Message, "dial timeout token=[redacted]") {
		t.Fatal("dashboard callbacks failed validation or rendered incorrect views")
	}
	callback("ports", 42, 42, 11, "private", button(edited[1], "Service ports"))
	cycle()
	ports := edited[len(edited)-1]
	if ports.MessageID != 11 || !strings.Contains(ports.Message, "0.0.0.0:8443") ||
		!strings.Contains(ports.Message, "Active path: backup") || !strings.Contains(ports.Message, "0.0.0.0:8080") ||
		!strings.Contains(ports.Message, "Active path: path") || !strings.Contains(ports.Message, "backup (manual)") {
		t.Fatal("service-port view did not show each listener, active path and standby policy")
	}
	editDescription = "Bad Request: message is not modified: identical message"
	callback("refresh", 42, 42, 11, "private", button(ports, "Refresh"))
	cycle()
	if len(sent) != 3 || len(edited) != 5 || edited[4].MessageID != 11 || c.telegram.Error != "" {
		t.Fatal("refresh should edit the current message and ignore an unchanged Telegram message")
	}
	node := c.nodes["entry"]
	node.Routes[0].Active, node.Routes[0].Previous, node.Routes[0].Reason = "path", "", "verified route"
	c.nodes["entry"] = node
	cycle()
	if len(sent) != 4 || !strings.Contains(sent[3].Message, "Cleared · Public listener entry/web") {
		t.Fatal("recovery notification missing")
	}
	reloaded, err = NewPersistentController(admin, tokens, statePath)
	if err != nil || len(reloaded.telegram.Recovered) != 1 || reloaded.telegram.Recovered[0].ResolvedAt.IsZero() {
		t.Fatalf("recovery history did not survive reload: %v", err)
	}
	callback("recovered", 42, 42, 12, "private", detailButton, sent[2])
	cycle()
	detail := edited[len(edited)-1]
	if detail.MessageID != 12 || !strings.Contains(detail.Message, "Status: Recovered") ||
		!strings.Contains(detail.Message, "Started:") || !strings.Contains(detail.Message, "Duration:") ||
		!strings.Contains(detail.Message, "dial timeout token=[redacted]") {
		t.Fatal("the original alert no longer opens the recovered record")
	}
	snapshot, _, err := c.backupSnapshot()
	if err != nil || bytes.Contains(snapshot.State, []byte(botToken)) {
		t.Fatal("Telegram credentials leaked into panel backup")
	}
	duringPoll = func() { request(http.MethodPost, "/pair", admin, "{}", http.StatusOK) }
	callback("unpaired-during-poll", 42, 42, 11, "private", serversButton)
	cycle()
	if len(sent) != 4 || len(edited) != 6 || c.telegram.Chat != 0 {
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

func TestTelegramDashboardPagination(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	monitor := telegramMonitor{observedAt: now}
	for i := 1; i <= 12; i++ {
		monitor.servers = append(monitor.servers, fmt.Sprintf("server-%02d\n%s", i, strings.Repeat("سلام", 160)))
	}
	state := &telegramState{}
	first := monitor.dashboard("servers", state)
	second := monitor.dashboard("servers:1", state)
	last := monitor.dashboard("servers:2", state)
	if !strings.Contains(first.Text, "Page 1/3") || !strings.Contains(first.Text, "server-05") ||
		strings.Contains(first.Text, "server-06") || !strings.Contains(second.Text, "server-06") ||
		strings.Contains(second.Text, "server-11") || !strings.Contains(last.Text, "server-12") {
		t.Fatal("server inventory was not divided into stable pages")
	}
	for index, page := range []telegramPage{first, second, last} {
		if !utf8.ValidString(page.Text) || len(page.Text) >= telegramTextLimit || !strings.Contains(page.Text, "12:00:00 UTC") {
			t.Fatalf("page %d has invalid length, timestamp or UTF-8", index)
		}
		for _, row := range page.Buttons {
			for _, button := range row {
				if len(button.Data) > 64 {
					t.Fatalf("callback data exceeds the Telegram limit: %q", button.Data)
				}
			}
		}
	}
	if first.Buttons[0][0].Data != "wp:servers:1" ||
		second.Buttons[0][0].Data != "wp:servers:0" || second.Buttons[0][1].Data != "wp:servers:2" ||
		last.Buttons[0][0].Data != "wp:servers:1" {
		t.Fatal("page navigation points at the wrong records")
	}
	if monitor.dashboard("servers:-1", state).Text != "" || monitor.dashboard("unknown", state).Text != "" {
		t.Fatal("invalid callback data opened a dashboard page")
	}
}

func TestTelegramIncidentRetainsLatestCauseAndFirstObservation(t *testing.T) {
	start := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	const key = "route/entry/web"
	monitor := telegramMonitor{
		observedAt: start.Add(30 * time.Second),
		issues:     map[string]string{key: "Listener web\nInitial report"},
		starts:     map[string]time.Time{key: start},
	}
	state := &telegramState{}
	state.observeTelegramIssues(monitor)
	_, initial := monitor.notifications(state, monitor.observedAt)
	if len(initial) != 1 || !initial[0].StartedAt.Equal(start) {
		t.Fatalf("initial incident has the wrong start time: %+v", initial)
	}
	state.recordTelegramDelivery(initial, monitor.observedAt)
	monitor.observedAt = start.Add(time.Minute)
	monitor.issues[key] = "Listener web\nConfirmed backend timeout"
	state.observeTelegramIssues(monitor)
	if _, changes := monitor.notifications(state, monitor.observedAt); len(changes) != 0 {
		t.Fatal("a changed cause ignored the notification throttling window")
	}
	monitor.observedAt = start.Add(80 * time.Second)
	delete(monitor.issues, key)
	state.observeTelegramIssues(monitor)
	_, recovered := monitor.notifications(state, monitor.observedAt)
	if len(recovered) != 1 || recovered[0].id() != initial[0].id() ||
		!recovered[0].ResolvedAt.Equal(monitor.observedAt) || recovered[0].duration(monitor.observedAt) != "1m20s" ||
		!strings.Contains(recovered[0].Text, "Confirmed backend timeout") {
		t.Fatalf("recovery lost the original incident or its latest observed cause: %+v", recovered)
	}
	state.recordTelegramDelivery(recovered, monitor.observedAt)
	detail := monitor.dashboard("detail:"+initial[0].id(), state)
	if !strings.Contains(detail.Text, "Confirmed backend timeout") || !strings.Contains(detail.Text, "Status: Recovered") {
		t.Fatal("the alert's detail page no longer opens the recovered incident")
	}
}

func TestTelegramSendsNewAlertWhenTheSameIncidentReturns(t *testing.T) {
	for _, recordedBetweenPolls := range []bool{false, true} {
		t.Run(fmt.Sprintf("history_between_polls_%t", recordedBetweenPolls), func(t *testing.T) {
			const key = "route/entry/web"
			const issue = "Listener web\nBackend timeout"
			start := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
			recoveredAt, reopenedAt := start.Add(time.Minute), start.Add(2*time.Minute)
			monitor := telegramMonitor{observedAt: start, issues: map[string]string{key: issue}}
			state := &telegramState{}
			state.observeTelegramIssues(monitor)
			_, original := monitor.notifications(state, monitor.observedAt)
			state.recordTelegramDelivery(original, monitor.observedAt)
			monitor.observedAt = start.Add(30 * time.Second)
			state.observeTelegramIssues(monitor)
			if _, changes := monitor.notifications(state, monitor.observedAt); len(changes) != 0 {
				t.Fatal("the continuous outage was announced again")
			}

			if recordedBetweenPolls {
				monitor.starts = map[string]time.Time{key: reopenedAt}
				monitor.ends = map[string]time.Time{key: recoveredAt}
			} else {
				monitor.observedAt = recoveredAt
				delete(monitor.issues, key)
				state.observeTelegramIssues(monitor)
				// Leave the recovery pending, as it would be after a failed send.
				monitor.issues[key] = issue
			}
			monitor.observedAt = reopenedAt
			state.observeTelegramIssues(monitor)
			page, changes := monitor.notifications(state, monitor.observedAt)
			if len(changes) != 2 || changes[0].id() == original[0].id() ||
				!changes[0].StartedAt.Equal(reopenedAt) || changes[1].id() != original[0].id() ||
				!changes[1].ResolvedAt.Equal(recoveredAt) || !strings.Contains(page.Text, "New · Listener web") ||
				!strings.Contains(page.Text, "Cleared · Listener web") {
				t.Fatalf("the repeated outage or pending recovery was lost: %+v", changes)
			}
			state.recordTelegramDelivery(changes, monitor.observedAt)
			if state.Alerts[key].SentAt.IsZero() || state.Recovered[0].Pending {
				t.Fatal("sending the earlier recovery must keep the newly open incident")
			}
			if _, changes := monitor.notifications(state, monitor.observedAt); len(changes) != 0 {
				t.Fatal("a delivered alert was repeated")
			}
		})
	}
}

func TestTelegramReviewDismissesOnlyTheSelectedNotice(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	first := telegramIncident{Key: "route/entry/first", Text: "Listener first\nFirst cause", StartedAt: now.Add(-time.Hour), ResolvedAt: now}
	second := telegramIncident{Key: "route/entry/second", Text: "Listener second\nSecond cause", StartedAt: now.Add(-2 * time.Hour), ResolvedAt: now}
	firstID, secondID := first.id(), second.id()
	monitor := telegramMonitor{observedAt: now}
	state := &telegramState{Chat: 42, Recovered: []telegramIncident{first, second}}
	type edit struct {
		Chat   int64            `json:"chat_id"`
		ID     int64            `json:"message_id"`
		Text   string           `json:"text"`
		Markup telegramKeyboard `json:"reply_markup"`
	}
	var edits []edit
	var deleted []int64
	api := telegramAPI{client: &http.Client{Transport: telegramTestTransport(func(r *http.Request) (*http.Response, error) {
		_, method, _ := strings.Cut(r.URL.Path[1:], "/")
		switch method {
		case "editMessageText", "deleteMessage":
			var message edit
			if err := json.NewDecoder(r.Body).Decode(&message); err != nil || message.Chat != 42 {
				t.Fatal("unexpected Telegram message operation")
			}
			if method == "editMessageText" {
				edits = append(edits, message)
			} else {
				deleted = append(deleted, message.ID)
			}
		case "answerCallbackQuery":
		default:
			t.Fatalf("unexpected Telegram method %q", method)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ok":true,"result":true}`))}, nil
	})}}
	message := func(id int64, age time.Duration, page telegramPage) *telegramMessage {
		msg := &telegramMessage{ID: id, Date: now.Add(-age).Unix(), Text: page.Text, Markup: &telegramKeyboard{Rows: page.Buttons}}
		msg.Chat.ID, msg.Chat.Type = 42, "private"
		return msg
	}
	fromEdit := func(e edit, age time.Duration) *telegramMessage {
		return message(e.ID, age, telegramPage{Text: e.Text, Buttons: e.Markup.Rows})
	}
	click := func(sender int64, msg *telegramMessage, data string) {
		t.Helper()
		q := telegramCallback{ID: "mock-callback", Data: data, Message: msg}
		q.From.ID = sender
		if err := api.handleCallback(t.Context(), state, monitor, q); err != nil {
			t.Fatal(err)
		}
	}

	group := telegramNoticePage([]telegramNotice{{firstID, "New · " + first.Text}, {secondID, "New · " + second.Text}})
	group.Buttons[0][0].Data = "wp:detail:" + firstID // RC2's existing alert button.
	original := message(11, time.Hour, group)
	click(42, original, telegramReviewAction+firstID)
	click(99, original, group.Buttons[0][0].Data)
	if len(edits) != 0 || len(deleted) != 0 {
		t.Fatal("an unauthorized or unoffered action edited the message")
	}
	click(42, original, group.Buttons[0][0].Data)
	if len(edits) != 1 || !strings.Contains(edits[0].Text, "Observed cause") ||
		!strings.Contains(edits[0].Text, "Listener second") {
		t.Fatal("opening details removed an unreviewed notice")
	}
	rows := edits[0].Markup.Rows
	if rows[len(rows)-1][0].Text != "Mark as reviewed" {
		t.Fatal("the alert review button must use the English label")
	}
	firstDetail := fromEdit(edits[0], time.Hour)
	click(42, firstDetail, telegramReviewAction+firstID)
	if len(edits) != 2 || len(deleted) != 0 || strings.Contains(edits[1].Text, "Listener first") ||
		!strings.Contains(edits[1].Text, "Listener second") || len(state.Recovered) != 2 {
		t.Fatal("reviewing one notice did not leave the other notice and incident history intact")
	}
	saved, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	state = &telegramState{}
	if err := json.Unmarshal(saved, state); err != nil {
		t.Fatal(err)
	}
	click(42, firstDetail, "wp:alerts")
	if len(edits) != 3 || strings.Contains(edits[2].Text, "Listener first") {
		t.Fatal("a stale callback restored the reviewed notice after reload")
	}
	click(42, fromEdit(edits[2], time.Hour), telegramNoticeAction+secondID)
	if len(edits) != 4 {
		t.Fatal("the remaining notice could not be reviewed")
	}
	secondDetail := fromEdit(edits[3], time.Hour)
	click(42, secondDetail, telegramReviewAction+secondID)
	click(42, secondDetail, telegramReviewAction+secondID)
	if !slices.Equal(deleted, []int64{11}) || len(edits) != 4 {
		t.Fatalf("the final notice should delete its message exactly once: %v", deleted)
	}
	if page := monitor.dashboard("detail:"+firstID, state); !strings.Contains(page.Text, "First cause") {
		t.Fatal("reviewing the message removed an incident from the dashboard")
	}

	old := message(12, 72*time.Hour, telegramNoticePage([]telegramNotice{{firstID, "New · " + first.Text}}))
	click(42, old, telegramNoticeAction+firstID)
	if len(edits) != 5 {
		t.Fatal("details for an old message did not open")
	}
	click(42, fromEdit(edits[4], 72*time.Hour), telegramReviewAction+firstID)
	if len(deleted) != 1 || len(edits) != 6 || edits[5].ID != 12 ||
		edits[5].Text != "WildPaqet · Reviewed" || edits[5].Markup.Rows[0][0].Data != "wp:incidents" {
		t.Fatal("an old notification should be cleared in place with an incident history button")
	}
}
