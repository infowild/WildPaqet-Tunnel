package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"
)

func TestPanelBackupRoundTrip(t *testing.T) {
	admin, replacementAdmin := strings.Repeat("a", 32), strings.Repeat("f", 32)
	tokens := map[string]string{"entry": strings.Repeat("b", 32)}
	profiles := map[string]NodeProfile{"entry": {TunnelHost: "entry.example.com"}}
	source, err := NewController(admin, tokens, profiles)
	if err != nil {
		t.Fatal(err)
	}
	exitToken := strings.Repeat("c", 32)
	source.enrolled["exit"] = enrollmentDigest(exitToken)
	source.profiles["exit"] = NodeProfile{TunnelHost: "exit.example.com", ProbePort: 25100, ProbeToken: strings.Repeat("d", 32)}
	source.revoked["retired"] = true
	source.onboarding["unused-code"] = EnrollmentTicket{ID: "unused", Expires: time.Now().Add(time.Hour)}
	edit := NodeProfileEdit{TunnelHost: "new-entry.example.com", DisplayName: "Primary"}
	source.profiles["entry"] = edit.apply(source.profiles["entry"])
	source.profileEdits["entry"] = edit
	for _, id := range []string{"entry", "exit"} {
		source.nodes[id] = NodeStatus{ID: id, LastSeen: time.Now(), Engines: []Engine{WildPaqet}}
	}
	plan, _, err := source.planService(ServiceRequest{ID: "web", Entry: "entry", Exits: []string{"exit"},
		Engine: WildPaqet, Carrier: "stealth", TunnelPort: 7100,
		Mappings: []ServiceMapping{{Port: 8444, Target: "127.0.0.1:443"}}})
	if err != nil {
		t.Fatal(err)
	}
	passphrase := "backup smoke passphrase"
	export := func(credential string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/v1/backup/export", strings.NewReader(`{"passphrase":"`+passphrase+`"}`))
		request.Header.Set("Authorization", "Bearer "+credential)
		response := httptest.NewRecorder()
		source.Handler().ServeHTTP(response, request)
		return response
	}
	if got := export(exitToken).Code; got != http.StatusUnauthorized {
		t.Fatalf("Agent credential could export panel backup: %d", got)
	}
	if got := export(admin).Code; got != http.StatusConflict {
		t.Fatalf("export accepted a pending deployment: %d", got)
	}
	tunnelID := plan.Ports[0].Route.Candidates[0].Instance
	tunnel := source.tunnels[tunnelID]
	job := source.jobs[tunnel.CurrentJob]
	job.State, job.Deployment = "succeeded", nil
	tunnel.State, tunnel.CurrentJob, tunnel.EntryDeployment = "active", "", nil
	source.jobs[job.ID], source.tunnels[tunnelID] = job, tunnel
	if err := source.reconcileServices(); err != nil {
		t.Fatal(err)
	}
	routeJob := source.jobs[source.services[plan.ID].Ports[0].RouteJob]
	routeJob.State = "succeeded"
	source.jobs[routeJob.ID] = routeJob
	source.traffic["entry"] = nodeTraffic{Total: trafficBytes{TX: 123}}
	response := export(admin)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(response.Header().Get("Content-Disposition"), ".wpaqbackup") {
		t.Fatalf("backup export failed: %d %s", response.Code, response.Body)
	}
	archive := response.Body.Bytes()
	if bytes.Contains(archive, []byte("new-entry.example.com")) {
		t.Fatal("backup exposed unencrypted profile")
	}

	statePath := filepath.Join(t.TempDir(), "restored.json")
	destination, err := NewPersistentController(replacementAdmin, tokens, statePath, profiles)
	if err != nil {
		t.Fatal(err)
	}
	upload := func(action, password, confirmation string, data []byte) *httptest.ResponseRecorder {
		t.Helper()
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		if err := form.WriteField("passphrase", password); err != nil {
			t.Fatal(err)
		}
		if confirmation != "" {
			if err := form.WriteField("confirmation", confirmation); err != nil {
				t.Fatal(err)
			}
		}
		file, err := form.CreateFormFile("backup", "panel.wpaqbackup")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := form.Close(); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/v1/backup/"+action, &body)
		request.Header.Set("Authorization", "Bearer "+replacementAdmin)
		request.Header.Set("Content-Type", form.FormDataContentType())
		response := httptest.NewRecorder()
		destination.Handler().ServeHTTP(response, request)
		return response
	}
	if res := upload("preview", "wrong backup passphrase", "", archive); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("wrong passphrase returned %d", res.Code)
	}
	tampered := bytes.Clone(archive)
	tampered[len(tampered)-1] ^= 1
	if res := upload("preview", passphrase, "", tampered); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("tampered file returned %d", res.Code)
	}
	if res := upload("restore", passphrase, "", archive); res.Code != http.StatusConflict {
		t.Fatalf("restore without review returned %d", res.Code)
	}
	review := upload("preview", passphrase, "", archive)
	var summary panelBackupPreview
	if review.Code != http.StatusOK || json.Unmarshal(review.Body.Bytes(), &summary) != nil ||
		summary.Block != "" || summary.Nodes != 2 || summary.Tunnels != 1 || summary.Services != 1 || len(destination.services) != 0 {
		t.Fatalf("invalid preview: %d %s", review.Code, review.Body)
	}
	destination.revoked["later-revocation"] = true
	if res := upload("restore", passphrase, summary.Digest, archive); res.Code != http.StatusConflict ||
		!destination.revoked["later-revocation"] || len(destination.services) != 0 {
		t.Fatalf("restore overwrote existing state: %d %s", res.Code, res.Body)
	}
	delete(destination.revoked, "later-revocation")
	destination.statePath = filepath.Join(statePath, "not-a-directory")
	if res := upload("restore", passphrase, summary.Digest, archive); res.Code != http.StatusInternalServerError ||
		len(destination.services) != 0 || len(destination.enrolled) != 0 {
		t.Fatalf("failed disk write modified live state: %d %s", res.Code, res.Body)
	}
	destination.statePath = statePath
	if res := upload("restore", passphrase, summary.Digest, archive); res.Code != http.StatusOK {
		t.Fatalf("restore failed: %d %s", res.Code, res.Body)
	}
	loaded, err := NewPersistentController(replacementAdmin, tokens, statePath, profiles)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.enrolled["exit"] != enrollmentDigest(exitToken) || !loaded.revoked["retired"] ||
		loaded.profiles["entry"].TunnelHost != edit.TunnelHost || len(loaded.onboarding) != 0 ||
		loaded.traffic["entry"].Total.TX != 123 || loaded.tunnels[tunnelID].State != "active" ||
		loaded.services[plan.ID].Ports[0].Route.Listen != "0.0.0.0:8444" || len(loaded.jobs) != 2 {
		t.Fatalf("restored state differs from the backup")
	}
	if !loaded.nodes["exit"].LastSeen.IsZero() || loaded.nextPendingJob("entry") != nil {
		t.Fatalf("restore recreated live telemetry or queued new work")
	}
}

func TestPanelFirstManagedTunnel(t *testing.T) {
	admin, entryToken, exitToken := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	probe := strings.Repeat("p", 32)
	nodes := map[string]string{"entry": entryToken, "exit": exitToken}
	profiles := map[string]NodeProfile{"entry": {TunnelHost: "192.0.2.10"}, "exit": {TunnelHost: "198.51.100.20", ProbePort: 25100, ProbeToken: probe}}
	c, err := NewController(admin, nodes, profiles)
	if err != nil {
		t.Fatal(err)
	}
	for id := range nodes {
		c.nodes[id] = NodeStatus{ID: id, LastSeen: time.Now(), Online: true, Engines: []Engine{WildPaqet, WildGuard, WildSpeed, WildBack}}
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+admin)
		w := httptest.NewRecorder()
		c.Handler().ServeHTTP(w, r)
		return w
	}
	first := request("POST", "/v1/tunnels", `{"id":"first","entry":"entry","exit":"exit","engine":"wildguard","carrier":"tcp-tls","tunnel_port":7000,"target":"127.0.0.1:443","auto_setup":true}`)
	if first.Code != http.StatusOK || strings.Contains(first.Body.String(), probe) {
		t.Fatalf("managed create failed or leaked a secret: %d %s", first.Code, first.Body)
	}
	base := c.tunnels["first"]
	if base.Settings.ExitHost != "198.51.100.20" || base.Settings.EntryForward == "" || base.Settings.EntryMetrics == "" || base.EntryDeployment.Probe.Token != probe || base.Settings.ProbeToken != "" {
		t.Fatal("managed tunnel defaults were not applied privately")
	}
	conflict := request("POST", "/v1/tunnels", `{"id":"conflict","entry":"entry","exit":"exit","engine":"wildpaqet","carrier":"stealth","tunnel_port":7000,"target":"127.0.0.1:443","auto_setup":true}`)
	if conflict.Code != http.StatusBadRequest {
		t.Fatal("duplicate listener on the same host was accepted")
	}
	second := request("POST", "/v1/tunnels", `{"id":"reverse","entry":"entry","exit":"exit","engine":"wildback","carrier":"wss","tunnel_port":7000,"target":"127.0.0.1:443","auto_setup":true}`)
	if second.Code != http.StatusOK {
		t.Fatalf("reverse managed create failed: %s", second.Body)
	}
	reverse := c.tunnels["reverse"]
	if reverse.Settings.EntryForward == base.Settings.EntryForward || reverse.Settings.ProbeForward == base.Settings.ProbeForward || reverse.Settings.EntryHost != "192.0.2.10" || reverse.Settings.Certificate != "/etc/wildcontrol/engine.crt" {
		t.Fatal("reverse setup reused a port or missed TLS settings")
	}
	inventory := request("GET", "/v1/nodes", "")
	if !strings.Contains(inventory.Body.String(), "198.51.100.20") || strings.Contains(inventory.Body.String(), probe) {
		t.Fatal("node inventory leaked private probe configuration or missed its host")
	}
	base.State, base.CurrentJob = "active", ""
	c.tunnels["first"] = base
	route := request("POST", "/v1/routes", `{"id":"service","node":"entry","listen":"0.0.0.0:8444","protocol":"tcp","policy":"balanced","interval_seconds":60,"optimize":true,"candidates":[{"instance":"first"}]}`)
	if route.Code != http.StatusOK {
		t.Fatalf("single candidate route rejected: %s", route.Body)
	}
	profiles["exit"] = NodeProfile{TunnelHost: "198.51.100.20", ProbePort: 25100, ProbeToken: admin}
	if _, err := NewController(admin, nodes, profiles); err == nil {
		t.Fatal("reused admin credential accepted as a probe token")
	}
}

func TestRetryServiceAndTunnel(t *testing.T) {
	admin := strings.Repeat("a", 32)
	tokens := map[string]string{"entry": strings.Repeat("b", 32), "east": strings.Repeat("c", 32), "west": strings.Repeat("d", 32)}
	profiles := map[string]NodeProfile{
		"entry": {TunnelHost: "entry.example.com"},
		"east":  {TunnelHost: "east.example.com", ProbePort: 25100, ProbeToken: strings.Repeat("e", 32)},
		"west":  {TunnelHost: "west.example.com", ProbePort: 25100, ProbeToken: strings.Repeat("f", 32)},
	}
	c, err := NewController(admin, tokens, profiles)
	if err != nil {
		t.Fatal(err)
	}
	for id := range tokens {
		c.nodes[id] = NodeStatus{ID: id, LastSeen: time.Now(), Online: true, Engines: []Engine{WildPaqet}}
	}
	created, _, err := c.planService(ServiceRequest{ID: "svc", Entry: "entry", Exits: []string{"east", "west"}, Engine: WildPaqet, Carrier: "stealth", TunnelPort: 7100,
		Mappings: []ServiceMapping{{Port: 8444, Target: "127.0.0.1:443", Protocol: "tcp"}}})
	if err != nil {
		t.Fatal(err)
	}
	mapping := &created.Ports[0]
	activeID, failedID := mapping.Route.Candidates[0].Instance, mapping.Route.Candidates[1].Instance
	failedJobs := make(map[string]string)
	for _, id := range []string{activeID, failedID} {
		tunnel := c.tunnels[id]
		job := c.jobs[tunnel.CurrentJob]
		tunnel.State, job.State = "active", "succeeded"
		if id == failedID {
			tunnel.State, tunnel.Error, job.State = "failed", "end-to-end verification failed", "failed"
		}
		failedJobs[id] = job.ID
		tunnel.CurrentJob, tunnel.EntryDeployment, job.Deployment = "", nil, nil
		c.tunnels[id], c.jobs[job.ID] = tunnel, job
	}
	mapping.State = "published"
	live := mapping.Route
	live.Candidates = live.Candidates[:1:1]
	node := c.nodes["entry"]
	node.Routes = []RouteStatus{{ID: live.ID, Spec: &live, Active: activeID, Ready: true}}
	c.nodes["entry"] = node
	request := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+admin)
		w := httptest.NewRecorder()
		c.Handler().ServeHTTP(w, r)
		return w
	}
	if w := request("/v1/tunnels/"+activeID+"/retry", "{}"); w.Code != http.StatusConflict {
		t.Fatalf("active tunnel retried: %d %s", w.Code, w.Body)
	}
	if w := request("/v1/services/svc/retry", `{"port":8444}`); w.Code != http.StatusOK {
		t.Fatalf("service retry failed: %d %s", w.Code, w.Body)
	}
	retry := c.tunnels[failedID]
	if retry.State != "deploying_exit" || retry.CurrentJob == failedJobs[failedID] || retry.CurrentJob == "" || c.tunnels[activeID].State != "active" ||
		c.nodes["entry"].Routes[0].Active != activeID || c.services["svc"].Ports[0].State != "provisioning" {
		t.Fatalf("retry did not queue just the failed path: %+v", retry)
	}
	if w := request("/v1/services/svc/retry", `{"port":8444}`); w.Code != http.StatusConflict || len(c.jobs) != 3 {
		t.Fatalf("duplicate service retry accepted: %d %s", w.Code, w.Body)
	}
	if err := c.reconcileServices(); err != nil || len(c.jobs) != 3 {
		t.Fatal("the ready listener was queued for replacement before verification")
	}
	job := c.jobs[retry.CurrentJob]
	job.State, retry.State, retry.CurrentJob = "succeeded", "active", ""
	c.jobs[job.ID], c.tunnels[failedID] = job, retry
	if err := c.reconcileServices(); err != nil {
		t.Fatal(err)
	}
	newRoute := c.jobs[c.services["svc"].Ports[0].RouteJob].Route
	if newRoute == nil || newRoute.ID != live.ID || newRoute.Listen != live.Listen || len(newRoute.Candidates) != 2 {
		t.Fatalf("the recovered path was not attached to the existing listener: %+v", newRoute)
	}
	routeJob := c.jobs[c.services["svc"].Ports[0].RouteJob]
	routeJob.State = "succeeded"
	c.jobs[routeJob.ID] = routeJob
	retry.State, retry.Error = "failed", "end-to-end verification failed"
	c.tunnels[failedID] = retry
	if w := request("/v1/tunnels/"+failedID+"/retry", "{}"); w.Code != http.StatusOK ||
		c.tunnels[failedID].CurrentJob == "" || strings.Contains(w.Body.String(), profiles["west"].ProbeToken) {
		t.Fatalf("standalone retry failed or leaked a probe credential: %d %s", w.Code, w.Body)
	}
	start := c.tunnels[failedID]
	delete(c.jobs, start.CurrentJob)
	start.State, start.CurrentJob, start.Error = "failed", "", "verification after start failed"
	c.tunnels[failedID] = start
	if w := request("/v1/tunnels/"+failedID+"/retry", "{}"); w.Code != http.StatusConflict {
		t.Fatalf("start retried without reports from the existing instances: %d %s", w.Code, w.Body)
	}
	for _, id := range []string{start.Entry, start.Exit} {
		node := c.nodes[id]
		node.Instances = append(node.Instances, InstanceStatus{ID: start.ID, Engine: start.Engine, Managed: true})
		c.nodes[id] = node
	}
	if w := request("/v1/tunnels/"+failedID+"/retry", "{}"); w.Code != http.StatusOK {
		t.Fatalf("failed start was not retried: %d %s", w.Code, w.Body)
	}
	restarted := c.tunnels[failedID]
	if job := c.jobs[restarted.CurrentJob]; job.Action != "start" || job.Deployment != nil || restarted.State != "starting_exit" {
		t.Fatalf("start retry tried to deploy over the existing instances: %+v", job)
	}
}

func TestMultiLocationMultiPortService(t *testing.T) {
	admin := strings.Repeat("a", 32)
	nodes := map[string]string{"entry": strings.Repeat("b", 32), "east": strings.Repeat("c", 32), "west": strings.Repeat("d", 32)}
	profiles := map[string]NodeProfile{
		"entry": {TunnelHost: "entry.example.com", ReservedPorts: []int{80, 8443}},
		"east":  {TunnelHost: "east.example.com", ProbePort: 25100, ProbeToken: strings.Repeat("e", 32)},
		"west":  {TunnelHost: "west.example.com", ProbePort: 25100, ProbeToken: strings.Repeat("f", 32)},
	}
	path := filepath.Join(t.TempDir(), "state.json")
	c, err := NewPersistentController(admin, nodes, path, profiles)
	if err != nil {
		t.Fatal(err)
	}
	online := func(c *Controller) {
		for id := range nodes {
			c.nodes[id] = NodeStatus{ID: id, LastSeen: time.Now(), Online: true, Engines: []Engine{WildPaqet}}
		}
	}
	online(c)
	req := ServiceRequest{ID: "multi", Entry: "entry", Exits: []string{"east", "west"}, Engine: WildPaqet, Carrier: "stealth", Pool: 2, TunnelPort: 7100, Optimize: true, Mappings: []ServiceMapping{{Port: 8444, Target: "127.0.0.1:443", Protocol: "tcp"}, {Port: 8445, Target: "127.0.0.1:53", Protocol: "both"}}}
	plan, _, err := c.planService(req)
	if err != nil || len(c.tunnels) != 4 || len(c.jobs) != 4 || len(plan.Ports) != 2 {
		t.Fatalf("service creation failed: %+v %v", plan, err)
	}
	for _, port := range plan.Ports {
		if len(port.Route.Candidates) != 2 {
			t.Fatal("missing location candidate")
		}
	}
	conflict := req
	conflict.ID, conflict.TunnelPort, conflict.Exits = "conflict", 7099, []string{"west", "east"}
	conflict.Mappings = []ServiceMapping{{Port: 8446, Target: "127.0.0.1:443", Protocol: "tcp"}}
	if _, _, err := c.planService(conflict); err == nil || len(c.tunnels) != 4 || len(c.jobs) != 4 || len(c.services) != 1 {
		t.Fatal("conflicting batch was not rolled back atomically")
	}
	conflict.ID, conflict.TunnelPort, conflict.Mappings[0].Port = "reserved", 7200, 80
	if _, _, err := c.planService(conflict); err == nil {
		t.Fatal("ACME port accepted as service listener")
	}
	c, err = NewPersistentController(admin, nodes, path, profiles)
	if err != nil {
		t.Fatal(err)
	}
	online(c)
	for id, tunnel := range c.tunnels {
		job := c.jobs[tunnel.CurrentJob]
		job.State, tunnel.State = "succeeded", "active"
		if id == plan.Ports[0].Route.Candidates[1].Instance {
			job.State, tunnel.State = "failed", "failed"
		}
		tunnel.CurrentJob, tunnel.EntryDeployment, job.Deployment = "", nil, nil
		c.tunnels[id], c.jobs[job.ID] = tunnel, job
	}
	if err := c.reconcileServices(); err != nil {
		t.Fatal(err)
	}
	for index, mapping := range c.services["multi"].Ports {
		job := c.jobs[mapping.RouteJob]
		if mapping.State != "publishing" || job.Route == nil || len(job.Route.Candidates) != index+1 {
			t.Fatalf("wrong independently verified route: %+v %+v", mapping, job)
		}
	}
	if err := c.reconcileServices(); err != nil || len(c.jobs) != 6 {
		t.Fatal("service reconciliation created duplicate jobs")
	}
	manual := req
	manual.ID, manual.TunnelPort = "available", 7300
	manual.Mappings = []ServiceMapping{{Port: 8450, Target: "127.0.0.1:443", Protocol: "tcp"}}
	partial, _, err := c.planService(manual)
	if err != nil {
		t.Fatal(err)
	}
	first := partial.Ports[0].Route.Candidates[0]
	tunnel := c.tunnels[first.Instance]
	job := c.jobs[tunnel.CurrentJob]
	job.State, tunnel.State, tunnel.CurrentJob, tunnel.EntryDeployment = "succeeded", "active", "", nil
	c.tunnels[tunnel.ID], c.jobs[job.ID] = tunnel, job
	spec := partial.Ports[0].Route
	spec.Candidates = []RouteCandidate{first}
	payload, _ := json.Marshal(spec)
	r := httptest.NewRequest("POST", "/v1/routes", strings.NewReader(string(payload)))
	r.Header.Set("Authorization", "Bearer "+admin)
	w := httptest.NewRecorder()
	c.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK || c.services["available"].Ports[0].State != "publishing" {
		t.Fatalf("manual publish of verified location failed: %s", w.Body)
	}
	created := len(c.jobs)
	if err := c.reconcileServices(); err != nil || len(c.jobs) != created {
		t.Fatal("manual publication was overwritten by automatic reconciliation")
	}
}

func TestDeletionDetachesCandidateAndReleasesPortAfterAcknowledgement(t *testing.T) {
	admin := strings.Repeat("a", 32)
	nodes := map[string]string{"entry": strings.Repeat("b", 32), "east": strings.Repeat("c", 32), "west": strings.Repeat("d", 32)}
	profiles := map[string]NodeProfile{"entry": {TunnelHost: "entry.example.com"}, "east": {TunnelHost: "east.example.com", ProbePort: 25100, ProbeToken: strings.Repeat("e", 32)}, "west": {TunnelHost: "west.example.com", ProbePort: 25100, ProbeToken: strings.Repeat("f", 32)}}
	c, err := NewPersistentController(admin, nodes, filepath.Join(t.TempDir(), "state.json"), profiles)
	if err != nil {
		t.Fatal(err)
	}
	for id := range nodes {
		c.nodes[id] = NodeStatus{ID: id, Online: true, LastSeen: time.Now(), Engines: []Engine{WildGuard}}
	}
	request := ServiceRequest{ID: "service", Entry: "entry", Exits: []string{"east", "west"}, Engine: WildGuard, Carrier: "tcp-tls", Pool: 2, TunnelPort: 7100, Mappings: []ServiceMapping{{Port: 8444, Target: "127.0.0.1:443", Protocol: "tcp"}, {Port: 8445, Target: "127.0.0.1:443", Protocol: "tcp"}}}
	service, _, err := c.planService(request)
	if err != nil {
		t.Fatal(err)
	}
	for id, tunnel := range c.tunnels {
		job := c.jobs[tunnel.CurrentJob]
		job.State = "succeeded"
		job.Deployment = nil
		c.jobs[job.ID] = job
		tunnel.State, tunnel.CurrentJob, tunnel.EntryDeployment = "active", "", nil
		c.tunnels[id] = tunnel
	}
	entry := c.nodes["entry"]
	for _, mapping := range service.Ports {
		spec := mapping.Route
		entry.Routes = append(entry.Routes, RouteStatus{ID: spec.ID, Spec: &spec, Ready: true})
	}
	c.nodes["entry"] = entry
	// A single deleted candidate must preserve the other candidate and port.
	firstID := service.Ports[0].Route.Candidates[0].Instance
	plan, _, err := c.beginRemoval("tunnel", firstID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !c.tunnelRemoving(firstID) || len(plan.Routes) != 1 || plan.Routes[0].Spec == nil || len(plan.Routes[0].Spec.Candidates) != 1 {
		t.Fatal("candidate replacement not planned")
	}
	if job := c.jobs[plan.Routes[0].Job]; job.Action != "route" || job.State != "pending" {
		t.Fatal("first removal operation was not queued immediately")
	}
	if err := c.servicePortConflict("entry", 8444); !strings.Contains(err.Error(), "deletion of "+firstID) {
		t.Fatalf("incorrect port reservation diagnostic: %v", err)
	}
	if err := c.reconcileRemovals(); err != nil {
		t.Fatal(err)
	}
	if t0 := c.tunnels[firstID]; t0.State != "active" {
		t.Fatal("engine stopped before listener acknowledged")
	}
	// Restart with the persisted deletion and replay Agent acknowledgements.
	restored, err := NewPersistentController(admin, nodes, c.statePath, profiles)
	if err != nil {
		t.Fatal(err)
	}
	restored.nodes = c.nodes
	c = restored
	report := func(node string, result Job, routes []RouteStatus) {
		body, _ := json.Marshal(Report{Instances: []InstanceStatus{}, Routes: routes, Engines: []Engine{WildGuard}, Result: &result})
		r := httptest.NewRequest(http.MethodPost, "/v1/nodes/"+node+"/report", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+nodes[node])
		w := httptest.NewRecorder()
		c.Handler().ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("report failed: %d %s", w.Code, w.Body)
		}
	}
	step := c.removals[plan.ID].Routes[0]
	job := c.jobs[step.Job]
	job.State = "succeeded"
	job.Route = nil
	remaining := service.Ports[1].Route
	report("entry", job, []RouteStatus{{ID: step.ID, Spec: step.Spec, Ready: true}, {ID: remaining.ID, Spec: &remaining, Ready: true}})
	remove := c.jobs[c.tunnels[firstID].CurrentJob]
	if remove.Action != "remove" || remove.Node != "entry" {
		t.Fatal("entry cleanup not queued")
	}
	remove.State = "succeeded"
	report("entry", remove, c.nodes["entry"].Routes)
	remove = c.jobs[c.tunnels[firstID].CurrentJob]
	if remove.Node != "east" {
		t.Fatal("exit cleanup not queued")
	}
	remove.State = "failed"
	remove.Error = "temporary file error"
	report("east", remove, nil)
	if c.removals[plan.ID].State != "failed" || !c.reservedPorts()["east"][7100] {
		t.Fatal("failed cleanup released native port")
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/removals/"+plan.ID+"/retry", nil)
	r.Header.Set("Authorization", "Bearer "+admin)
	w := httptest.NewRecorder()
	c.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if err := c.reconcileRemovals(); err != nil {
		t.Fatal(err)
	}
	// Retried route update and both idempotent instance removals.
	step = c.removals[plan.ID].Routes[0]
	job = c.jobs[step.Job]
	job.State = "succeeded"
	job.Route = nil
	report("entry", job, c.nodes["entry"].Routes)
	remove = c.jobs[c.tunnels[firstID].CurrentJob]
	remove.State = "succeeded"
	report("entry", remove, c.nodes["entry"].Routes)
	remove = c.jobs[c.tunnels[firstID].CurrentJob]
	remove.State = "succeeded"
	report("east", remove, nil)
	if _, ok := c.tunnels[firstID]; ok || c.tunnelRemoving(firstID) || c.reservedPorts()["east"][7100] {
		t.Fatal("verified deletion did not release native ID and port")
	}
	if len(c.services["service"].Ports) != 2 || len(c.services["service"].Ports[0].Route.Candidates) != 1 || !c.reservedPorts()["entry"][8444] {
		t.Fatal("deletion affected another service port or candidate")
	}
	if _, _, _, err := c.planTunnel(TunnelRequest{ID: firstID, Entry: "entry", Exit: "east", Engine: WildGuard, Carrier: "tcp-tls", Pool: 2, TunnelPort: 7100, Target: "127.0.0.1:443", Protocol: "tcp", AutoSetup: true}); err != nil {
		t.Fatalf("deleted ID/port could not be reused: %v", err)
	}
}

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
		r.evaluate(context.Background(), bad.Client(), []Measurement{a, b}, now, 0, nil)
	}
	if status := r.snapshot(); status.Active != "a" || !strings.Contains(status.Reason, "rolled back") {
		t.Fatalf("expected verified rollback, got %+v", status)
	}
	a := Measurement{CandidateID: "a", Source: "entry", Destination: "exit-a", Workload: ProbeWorkload, MeasuredAt: now, Sent: 24}
	b := Measurement{CandidateID: "b", Source: "entry", Destination: "exit-b", Workload: ProbeWorkload, MeasuredAt: now, Verified: true, Sent: 24, Received: 24, P95RTTMS: 80, JitterMS: 10, UploadMbps: 100, DownloadMbps: 100}
	for range 2 {
		r.evaluate(context.Background(), bad.Client(), []Measurement{a, b}, now, 0, nil)
	}
	if s := r.snapshot(); s.Active != "b" || s.Previous != "a" {
		t.Fatalf("expected failover, got %+v", s)
	}
}

func TestPublishedPortRecoversWithoutWaitingForNextBenchmark(t *testing.T) {
	now := time.Now()
	r := &routeRuntime{
		spec: RouteSpec{ID: "service-p7443", Node: "entry", Listen: "0.0.0.0:7443", Protocol: "both",
			Policy: Balanced, IntervalSeconds: 60, Candidates: []RouteCandidate{{Instance: "path", Address: "127.0.0.1:20000"}}},
		failures: make(map[string]int), healthFailures: make(map[string]int),
		checkHealth: make(chan struct{}, 1), checkQuality: make(chan struct{}, 1),
	}
	r.tcpReady.Store(true)
	r.udpReady.Store(true)
	verified := Measurement{CandidateID: "path", Source: "entry", Destination: "exit", Workload: ProbeWorkload,
		MeasuredAt: now, Verified: true, Sent: 24, Received: 24, P95RTTMS: 20, JitterMS: 2, UploadMbps: 50, DownloadMbps: 60}
	failed := verified
	failed.Verified, failed.Received = false, 0
	checkHealth := func(ok bool, at time.Time) {
		r.applyHealth(map[string]bool{"path": ok}, r.revision, at, nil)
	}
	checkReady := func(want bool, at time.Time) {
		t.Helper()
		if got := r.readyLocked(at); got != want {
			t.Fatalf("readiness %v, want %v: %+v", got, want, r.status)
		}
	}
	checkHealth(true, now)
	checkReady(false, now) // A new path still needs an end-to-end measurement.
	r.evaluate(context.Background(), nil, []Measurement{verified}, now, 0, nil)
	checkReady(true, now)
	for _, elapsed := range []time.Duration{time.Minute, 2 * time.Minute} {
		at := now.Add(elapsed)
		checkHealth(true, at)
		r.evaluate(context.Background(), nil, []Measurement{failed}, at, 0, nil)
		checkReady(true, at)
		if r.status.Measurements[0].Verified {
			t.Fatal("the failed benchmark was hidden from diagnostics")
		}
	}
	at := now.Add(2*time.Minute + 5*time.Second)
	checkHealth(false, at)
	checkReady(true, at)
	at = at.Add(5 * time.Second)
	checkHealth(false, at)
	checkReady(false, at)
	if r.status.Active != "" {
		t.Fatal("continued failure left a candidate active")
	}
	at = at.Add(5 * time.Second)
	checkHealth(true, at)
	checkReady(true, at)
	if r.status.Active != "path" || r.status.Reason != "verified path recovered" {
		t.Fatalf("fast health recovery did not restore the path: %+v", r.status)
	}

	at = now.Add(routeTargets(r.spec.IntervalSeconds).MaxAge + time.Second)
	checkHealth(false, at)
	checkHealth(false, at.Add(5*time.Second))
	at = at.Add(10 * time.Second)
	checkHealth(true, at)
	checkReady(false, at)
	select {
	case <-r.checkQuality:
	default:
		t.Fatal("a recovered path with expired verification did not schedule a fresh measurement")
	}
	verified.MeasuredAt = at
	r.evaluate(context.Background(), nil, []Measurement{verified}, at, 0, nil)
	checkReady(true, at)
	spec := r.spec
	spec.Candidates = []RouteCandidate{{Instance: "path", Address: "127.0.0.1:20001"}}
	r.replace(spec, nil)
	checkHealth(true, at)
	checkReady(false, at)
	if r.hasFreshVerified("path", at) {
		t.Fatal("verification from a different forward was reused")
	}
	// A result from the previous route revision cannot restore a new candidate.
	r.evaluate(context.Background(), nil, []Measurement{verified}, at, 0, nil)
	checkReady(false, at)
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
	r := &routeRuntime{spec: RouteSpec{Candidates: []RouteCandidate{{Instance: "a", Address: a.LocalAddr().String()}, {Instance: "b", Address: b.LocalAddr().String()}}}, status: RouteStatus{Active: "a", Health: map[string]bool{"a": true, "b": true}}, udp: front, udpFlows: make(map[udpFlowKey]*udpFlow), cancel: cancel}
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
	if pool, err := proposePool(2, 16, m, nil); err != nil || pool != 3 {
		t.Fatalf("stable intercontinental RTT should permit a trial: %d %v", pool, err)
	}
	m.JitterMS = 30
	if pool, err := proposePool(2, 16, m, nil); err != nil || pool != 1 {
		t.Fatalf("expected reduction: %d %v", pool, err)
	}
	m.P95RTTMS = 50
	m.JitterMS = 5
	c, err := NewController(strings.Repeat("a", 32), map[string]string{"entry": strings.Repeat("b", 32), "exit": strings.Repeat("c", 32)})
	if err != nil {
		t.Fatal(err)
	}
	base := TunnelRequest{ID: "base", Entry: "entry", Exit: "exit", Engine: WildGuard, Carrier: "tcp-tls", Pool: 2, ExitHost: "127.0.0.1", ExitBind: "127.0.0.1", TunnelPort: 20001, EntryForward: "127.0.0.1:20002", Target: "127.0.0.1:443", Protocol: "tcp", ProbeForward: "127.0.0.1:20003", ProbeTarget: "127.0.0.1:9000"}
	c.tunnels["base"] = Tunnel{ID: "base", Entry: "entry", Exit: "exit", Engine: WildGuard, Carrier: "tcp-tls", State: "active", Forward: base.EntryForward, Settings: &base}
	spec := RouteSpec{ID: "r", Node: "entry", Listen: "127.0.0.1:20000", Protocol: "tcp", Policy: Balanced, Optimize: true, IntervalSeconds: 60, Candidates: []RouteCandidate{{Instance: "base", Address: base.EntryForward}, {Instance: "backup", Address: "127.0.0.1:20004"}}}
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
		r.evaluate(context.Background(), server.Client(), []Measurement{a, b}, now, 0, nil)
	}
	if s := r.snapshot(); s.Active != "b" || !strings.HasPrefix(s.Reason, "optimization verified") {
		t.Fatalf("expected verified optimization: %+v", s)
	}
}

func TestBoundPortReportIncludesListenersWithoutConnectionsOrAddresses(t *testing.T) {
	header := "sl local_address rem_address st\n"
	tcp := header + "0: 00000000:1BBC 00000000:0000 0A\n1: 0100007F:9C40 0100007F:1BBC 01\n"
	udp := header + "0: 00000000000000000000000000000000:1BBD 00000000000000000000000000000000:0000 07\n"
	ports := make(map[uint16]bool)
	readBoundPorts(strings.NewReader(tcp), true, ports)
	readBoundPorts(strings.NewReader(udp), false, ports)
	if !ports[7100] || !ports[7101] || ports[40000] || len(ports) != 2 {
		t.Fatalf("incorrect listener snapshot: %v", ports)
	}
	formatted := formatBoundPorts([]uint16{7100, 7101})
	parsed := parseBoundPorts(formatted)
	if formatted != "7100,7101" || len(parsed) != 2 || parsed[0] != 7100 || parsed[1] != 7101 ||
		parseBoundPorts("7100,invalid") != nil || parseBoundPorts("65536") != nil {
		t.Fatal("bound-port reports must only transmit valid port numbers")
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

func TestManagedEnrollmentTicket(t *testing.T) {
	admin := strings.Repeat("a", 32)
	agent := strings.Repeat("b", 32)
	probe := strings.Repeat("p", 32)
	state := filepath.Join(t.TempDir(), "state.json")
	c, err := NewPersistentController(admin, nil, state)
	if err != nil {
		t.Fatal(err)
	}
	call := func(path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		result := httptest.NewRecorder()
		c.Handler().ServeHTTP(result, req)
		return result
	}
	body := `{"id":"iran","tunnel_host":"iran.example.com","ssh":"root@192.0.2.5"}`
	if res := call("/v1/onboarding", agent, body); res.Code != 401 {
		t.Fatalf("non-admin issued ticket: %d", res.Code)
	}
	res := call("/v1/onboarding", admin, body)
	if res.Code != 200 {
		t.Fatalf("issue: %d %s", res.Code, res.Body)
	}
	var issued struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &issued); err != nil || len(issued.Code) != 64 {
		t.Fatal("missing one-time code")
	}
	raw, _ := os.ReadFile(state)
	if strings.Contains(string(raw), issued.Code) {
		t.Fatal("plaintext code persisted")
	}
	c, err = NewPersistentController(admin, nil, state)
	if err != nil {
		t.Fatal(err)
	}
	if res = call("/v1/onboarding/inspect", admin, `{"code":"`+issued.Code+`"}`); res.Code != 200 {
		t.Fatalf("ticket not restored: %d", res.Code)
	}
	claim := `{"code":"` + issued.Code + `","id":"iran","agent_token":"` + agent + `","profile":{"tunnel_host":"iran.example.com","probe_port":25100,"probe_token":"` + probe + `","reserved_ports":[49152]}}`
	if res = call("/v1/onboarding/claim", admin, claim); res.Code != 200 {
		t.Fatalf("claim: %d %s", res.Code, res.Body)
	}
	if res = call("/v1/onboarding/inspect", admin, `{"code":"`+issued.Code+`"}`); res.Code != 404 {
		t.Fatal("consumed code remained valid")
	}
	if res = call("/v1/onboarding/claim", admin, strings.Replace(claim, agent, strings.Repeat("c", 32), 1)); res.Code == 200 {
		t.Fatal("consumed code replaced credentials")
	}
	c, err = NewPersistentController(admin, nil, state)
	if err != nil {
		t.Fatal(err)
	}
	if res = call("/v1/onboarding/claim", admin, claim); res.Code != 200 {
		t.Fatalf("identical claim was not retryable: %d", res.Code)
	}
	if res = call("/v1/nodes/iran/report", agent, `{"instances":[]}`); res.Code != 200 {
		t.Fatal("Agent credential did not survive restart")
	}
	if c.profiles["iran"].TunnelHost != "iran.example.com" || !c.reservedPorts()["iran"][49152] {
		t.Fatal("managed profile was not restored")
	}
	if res = call("/v1/nodes/iran/profile", admin, `{"tunnel_host":"new.example.com","display_name":"Iran backup"}`); res.Code != 200 {
		t.Fatalf("profile edit failed: %d", res.Code)
	}
	c, err = NewPersistentController(admin, nil, state)
	if err != nil {
		t.Fatal(err)
	}
	profile := c.profiles["iran"]
	if profile.TunnelHost != "new.example.com" || profile.CertificateHost != "iran.example.com" || profile.DisplayName != "Iran backup" || profile.ProbeToken != probe || !c.reservedPorts()["iran"][49152] {
		t.Fatal("edited profile or existing credentials did not survive restart")
	}
	if res = call("/v1/nodes/iran/revoke", admin, ""); res.Code != 200 {
		t.Fatal("revoke failed")
	}
	if res = call("/v1/onboarding/claim", admin, claim); res.Code == 200 {
		t.Fatal("revoked identity was resurrected")
	}
}

func TestManagedTunnelCertificateSettings(t *testing.T) {
	c, err := NewController(strings.Repeat("a", 32), map[string]string{"iran": strings.Repeat("b", 32), "usa": strings.Repeat("c", 32)},
		map[string]NodeProfile{"iran": {TunnelHost: "iran.example.com"}, "usa": {TunnelHost: "usa.example.com", ProbePort: 25100, ProbeToken: strings.Repeat("p", 32)}})
	if err != nil {
		t.Fatal(err)
	}
	req := TunnelRequest{ID: "reverse", Entry: "iran", Exit: "usa", Engine: WildBack, Carrier: "wssmux", Pool: 8, TunnelPort: 7000, Target: "127.0.0.1:7443", Protocol: "tcp", DialHost: "reverse.example.com", TLSMode: "custom", Certificate: "/etc/wildcontrol/tls/fullchain.pem", KeyFile: "/etc/wildcontrol/tls/privkey.pem"}
	missing := req
	missing.DialHost = ""
	if _, err := c.managedTunnelRequest(missing); err == nil || !strings.Contains(err.Error(), "enter the listening server address") {
		t.Fatalf("custom TLS accepted without an explicit listening address: %v", err)
	}
	settings, err := c.managedTunnelRequest(req)
	if err != nil || settings.EntryHost != req.DialHost || settings.ServerName != req.DialHost || settings.Certificate != req.Certificate {
		t.Fatalf("custom reverse certificate not preserved: %v", err)
	}
	if _, _, err := RenderPair(settings); err != nil {
		t.Fatal(err)
	}
	req.Certificate = "/etc/shadow"
	if _, err := c.managedTunnelRequest(req); err == nil {
		t.Fatal("arbitrary certificate path accepted")
	}
	req.TLSMode, req.Certificate, req.DialHost = "fleet", "", ""
	settings, err = c.managedTunnelRequest(req)
	if err != nil || settings.ServerName != "iran.example.com" || settings.CAFile != "/etc/wildcontrol/fleet-ca.crt" {
		t.Fatalf("incorrect reverse fleet certificate name: %v", err)
	}
	req.Engine, req.Carrier, req.DialHost, req.ServerName = WildPaqet, "h2", "pay.example.com", "pay.example.com"
	if _, err := c.managedTunnelRequest(req); err == nil || !strings.Contains(err.Error(), "fleet certificate covers usa.example.com") {
		t.Fatalf("unexpected result for mismatched TLS name: %v", err)
	}
	req.ServerName = ""
	settings, err = c.managedTunnelRequest(req)
	if err != nil || settings.ExitHost != "pay.example.com" || settings.ServerName != "usa.example.com" {
		t.Fatalf("dial host must be independent from the installed certificate identity: %v", err)
	}
}

func TestAutomaticTunnelCertificateTargetsOnlyListener(t *testing.T) {
	c, err := NewController(strings.Repeat("a", 32),
		map[string]string{"entry": strings.Repeat("b", 32), "exit": strings.Repeat("c", 32)},
		map[string]NodeProfile{"entry": {TunnelHost: "entry.example.com"}, "exit": {TunnelHost: "exit.example.com", ProbePort: 25100, ProbeToken: strings.Repeat("p", 32)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, direction := range []string{"direct", "reverse"} {
		t.Run(direction, func(t *testing.T) {
			req := TunnelRequest{AutoSetup: true, ID: "acme", Entry: "entry", Exit: "exit",
				Engine: WildPaqet, Carrier: "h2", Direction: direction, TunnelPort: 7443,
				Target: "127.0.0.1:443", DialHost: "Tunnel.Example.com", TLSMode: "auto",
				Certificate: "/etc/wildcontrol/controller-acme.pem", CAFile: "/etc/wildcontrol/fleet-ca.crt"}
			settings, err := c.managedTunnelRequest(req)
			if err != nil {
				t.Fatal(err)
			}
			entry, exit, err := RenderPair(settings)
			if err != nil {
				t.Fatal(err)
			}
			listener, dialer := exit, entry
			if direction == "reverse" {
				listener, dialer = entry, exit
			}
			domain := "tunnel.example.com"
			cert, key := tunnelCertificatePaths(domain)
			if listener.CertificateDomain != domain || dialer.CertificateDomain != "" ||
				!strings.Contains(listener.Config, cert) || !strings.Contains(listener.Config, key) ||
				strings.Contains(dialer.Config, "ca_file") || strings.Contains(dialer.Config, key) ||
				!strings.Contains(dialer.Config, "server_name: "+domain) {
				t.Fatal("public certificate settings must be scoped to the listener and its domain")
			}
			req.TunnelPort = 80
			if _, err := c.managedTunnelRequest(req); err == nil {
				t.Fatal("ACME tunnel accepted on the HTTP challenge port")
			}
			req.TunnelPort, req.DialHost, req.TLSMode = 7443, "192.0.2.5", "acme"
			if _, err := c.managedTunnelRequest(req); err == nil {
				t.Fatal("ACME accepted a non-DNS tunnel address")
			}
		})
	}
	certA, _ := tunnelCertificatePaths("a.example.com")
	certB, _ := tunnelCertificatePaths("b.example.com")
	if certA == certB {
		t.Fatal("different domains share the same certificate lineage")
	}
}

func TestCustomTLSServiceAndStandbyRequireEachListeningAddress(t *testing.T) {
	admin := strings.Repeat("a", 32)
	tokens := map[string]string{"entry": strings.Repeat("b", 32), "east": strings.Repeat("c", 32), "west": strings.Repeat("d", 32)}
	profiles := map[string]NodeProfile{
		"entry": {TunnelHost: "entry.example.com"},
		"east":  {TunnelHost: "east.example.com", ProbePort: 25100, ProbeToken: strings.Repeat("e", 32)},
		"west":  {TunnelHost: "west.example.com", ProbePort: 25100, ProbeToken: strings.Repeat("f", 32)},
	}
	for _, direction := range []string{"direct", "reverse"} {
		t.Run(direction, func(t *testing.T) {
			c, err := NewController(admin, tokens, profiles)
			if err != nil {
				t.Fatal(err)
			}
			for id := range tokens {
				c.nodes[id] = NodeStatus{ID: id, LastSeen: time.Now(), RouteStandby: true, RouteAutomation: true, Engines: []Engine{WildPaqet}}
			}
			req := ServiceRequest{ID: "service", Entry: "entry", Exits: []string{"east", "west"},
				Engine: WildPaqet, Carrier: "h2", Direction: direction, TLSMode: "custom",
				Certificate: "/etc/wildcontrol/tls/fullchain.pem", KeyFile: "/etc/wildcontrol/tls/privkey.pem",
				TunnelPort: 7100, Mappings: []ServiceMapping{{Port: 8444, Target: "127.0.0.1:443"}}}
			if _, _, err := c.planService(req); err == nil || len(c.jobs) != 0 {
				t.Fatal("custom TLS service queued native jobs with missing listener addresses")
			}
			req.TLSAddresses = map[string]string{"east": "custom-east.example.com", "west": "custom-west.example.com"}
			if direction == "reverse" {
				req.TLSAddresses = map[string]string{"entry": "custom-entry.example.com"}
			}
			service, _, err := c.planService(req)
			if err != nil {
				t.Fatal(err)
			}
			published := service.Ports[0].Route
			entry := c.nodes["entry"]
			entry.Routes = []RouteStatus{{ID: published.ID, Spec: &published, Ready: true}}
			c.nodes["entry"] = entry
			service.Ports[0].State = "published"
			c.services[service.ID] = service
			check := func(candidates []RouteCandidate, hosts map[string]string) {
				t.Helper()
				for _, candidate := range candidates {
					settings := c.tunnels[candidate.Instance].Settings
					host, listener := settings.ExitHost, settings.Exit
					if settings.reverse() {
						host, listener = settings.EntryHost, settings.Entry
					}
					if host != hosts[listener] || settings.ServerName != host {
						t.Fatalf("wrong custom TLS host for %s: %q", listener, host)
					}
				}
			}
			check(published.Candidates, req.TLSAddresses)
			backup := serviceBackupRequest{Engine: WildPaqet, Carrier: "direct", Direction: direction, TLSMode: "custom",
				Certificate: req.Certificate, KeyFile: req.KeyFile}
			if _, _, err := c.planServiceBackup(service.ID, backup); err == nil || len(c.tunnels) != 2 {
				t.Fatal("standby accepted missing TLS listener addresses or changed tunnel state")
			}
			backup.TLSAddresses = req.TLSAddresses
			extended, _, err := c.planServiceBackup(service.ID, backup)
			if err != nil {
				t.Fatal(err)
			}
			check(extended.Ports[0].Route.Candidates[2:], backup.TLSAddresses)
		})
	}
}

func TestManagedEngineDirections(t *testing.T) {
	c, err := NewController(strings.Repeat("a", 32), map[string]string{"iran": strings.Repeat("b", 32), "usa": strings.Repeat("c", 32)},
		map[string]NodeProfile{"iran": {TunnelHost: "iran.example.com"}, "usa": {TunnelHost: "usa.example.com", ProbePort: 25100, ProbeToken: strings.Repeat("p", 32)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct {
		engine  Engine
		carrier string
	}{
		{WildPaqet, "stealth"}, {WildPaqet, "h2"}, {WildPaqet, "direct"},
		{WildGuard, "tcp-mux"}, {WildGuard, "tcp-tls"}, {WildGuard, "ws-mux"}, {WildGuard, "wss"},
		{WildSpeed, "tcp"}, {WildSpeed, "tls"}, {WildSpeed, "ws"}, {WildSpeed, "wss"}, {WildSpeed, "quic"}, {WildSpeed, "quicv2"}, {WildSpeed, "kcp"},
		{WildBack, "tcp"}, {WildBack, "tcpmux"}, {WildBack, "ws"}, {WildBack, "wsmux"}, {WildBack, "wss"}, {WildBack, "wssmux"},
	} {
		for _, direction := range []string{"direct", "reverse"} {
			t.Run(string(candidate.engine)+"/"+candidate.carrier+"/"+direction, func(t *testing.T) {
				r, err := c.managedTunnelRequest(TunnelRequest{ID: "test", Entry: "iran", Exit: "usa", Engine: candidate.engine, Carrier: candidate.carrier, Direction: direction, TunnelPort: 7100, Target: "127.0.0.1:443", Pool: 3, Protocol: "tcp"})
				if err != nil {
					t.Fatal(err)
				}
				entry, exit, err := RenderPair(r)
				if err != nil || entry.Probe == nil || exit.Probe != nil {
					t.Fatalf("pair: %v", err)
				}
				for _, config := range []Deployment{entry, exit} {
					if pool, err := PoolSize(config.Engine, []byte(config.Config)); err != nil || pool != 3 {
						t.Fatalf("pool %d: %v", pool, err)
					}
				}
				if candidate.engine == WildGuard && direction == "reverse" {
					if entry.Proxy == nil || entry.Proxy.Target != r.EntryTransport || entry.Proxy.Listen != "0.0.0.0:7100" || exit.Proxy != nil {
						t.Fatal("missing private reverse transport proxy")
					}
					if err := validateTransportProxy(entry); err != nil {
						t.Fatal(err)
					}
					bad := entry
					bad.Proxy = &TransportProxy{Listen: entry.Proxy.Listen, Target: r.EntryMetrics}
					if err := validateTransportProxy(bad); err == nil {
						t.Fatal("transport proxy accepted the private metrics endpoint")
					}
				}
				if candidate.engine == WildPaqet && direction == "reverse" {
					if !strings.Contains(entry.Config, "role: server") || !strings.Contains(exit.Config, "role: client") || !strings.Contains(entry.Config, "reverse: true") || !strings.Contains(exit.Config, "iran.example.com:7100") {
						t.Fatal("incorrect WildPaqet reverse roles or listener")
					}
				}
				if candidate.engine == WildPaqet && candidate.carrier != "stealth" || candidate.engine == WildBack && candidate.carrier == "wssmux" {
					name := "usa.example.com"
					if direction == "reverse" {
						name = "iran.example.com"
					}
					if r.ServerName != name {
						t.Fatalf("expected certificate name %s, got %s", name, r.ServerName)
					}
				}
				if candidate.engine == WildBack && direction == "direct" {
					for _, deployment := range []Deployment{entry, exit} {
						var config map[string]any
						if err := toml.Unmarshal([]byte(deployment.Config), &config); err != nil {
							t.Fatal(err)
						}
						if err := validateWildBack(config); err != nil {
							t.Fatal(err)
						}
						updated, err := RenderPool(WildBack, []byte(deployment.Config), 5)
						if err != nil {
							t.Fatal(err)
						}
						if size, err := PoolSize(WildBack, updated); err != nil || size != 5 {
							t.Fatalf("updated direct pool %d: %v", size, err)
						}
					}
				}
			})
		}
	}
}

func TestServiceStandbyTunnelsKeepPublishedListeners(t *testing.T) {
	credential := strings.Repeat("a", 32)
	tokens := map[string]string{"entry": strings.Repeat("b", 32), "east": strings.Repeat("c", 32), "west": strings.Repeat("d", 32)}
	profiles := map[string]NodeProfile{
		"entry": {TunnelHost: "entry.example.com"},
		"east":  {TunnelHost: "east.example.com", ProbePort: 25100, ProbeToken: strings.Repeat("e", 32)},
		"west":  {TunnelHost: "west.example.com", ProbePort: 25100, ProbeToken: strings.Repeat("f", 32)},
	}
	c, err := NewController(credential, tokens, profiles)
	if err != nil {
		t.Fatal(err)
	}
	for id := range tokens {
		c.nodes[id] = NodeStatus{ID: id, LastSeen: time.Now(), RouteStandby: true, RouteAutomation: true, Engines: []Engine{WildPaqet, WildGuard}}
	}
	plan, _, err := c.planService(ServiceRequest{ID: "multi", Entry: "entry", Exits: []string{"east", "west"},
		Engine: WildPaqet, Carrier: "stealth", TunnelPort: 7100, Optimize: true,
		Mappings: []ServiceMapping{{Port: 8444, Target: "127.0.0.1:443"}, {Port: 8445, Target: "127.0.0.1:53", Protocol: "both"}}})
	if err != nil {
		t.Fatal(err)
	}
	finish := func(id, state string) {
		tunnel := c.tunnels[id]
		job := c.jobs[tunnel.CurrentJob]
		job.State, job.Deployment = "succeeded", nil
		tunnel.State, tunnel.CurrentJob, tunnel.EntryDeployment = state, "", nil
		c.tunnels[id], c.jobs[job.ID] = tunnel, job
	}
	entry := c.nodes["entry"]
	for _, mapping := range plan.Ports {
		for _, candidate := range mapping.Route.Candidates {
			finish(candidate.Instance, "active")
		}
		spec := mapping.Route
		spec.Candidates = spec.Candidates[:1] // Existing listener has a manually selected primary.
		entry.Routes = append(entry.Routes, RouteStatus{ID: spec.ID, Spec: &spec, Ready: true, Active: spec.Candidates[0].Instance})
	}
	c.nodes["entry"] = entry
	plan.Ports[0].State, plan.Ports[1].State = "publishing", "publishing"
	c.services[plan.ID] = plan
	west := c.nodes["west"]
	west.Engines = []Engine{WildPaqet}
	c.nodes["west"] = west
	req := serviceBackupRequest{Engine: WildGuard, Carrier: "tcp-tls"}
	if _, _, err := c.planServiceBackup(plan.ID, req); err == nil || len(c.tunnels) != 4 || len(c.jobs) != 4 {
		t.Fatalf("unsupported exit did not roll back the batch: %v", err)
	}
	west.Engines = []Engine{WildPaqet, WildGuard}
	c.nodes["west"] = west
	east := c.nodes["east"]
	east.BoundPorts = []uint16{7101, 7103}
	c.nodes["east"] = east
	request := httptest.NewRequest(http.MethodPost, "/v1/services/multi/standby-tunnels",
		strings.NewReader(`{"engine":"wildguard","carrier":"tcp-tls"}`))
	request.Header.Set("Authorization", "Bearer "+credential)
	response := httptest.NewRecorder()
	c.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("standby request failed: %s", response.Body.String())
	}
	updated := c.services[plan.ID]
	for _, mapping := range updated.Ports {
		if len(mapping.Route.Candidates) != 4 || mapping.Route.Listen != c.reportedRoute("entry", mapping.Route.ID).Spec.Listen {
			t.Fatalf("unexpected standby plan: %+v", mapping)
		}
		for _, candidate := range mapping.Route.Candidates[2:] {
			tunnel := c.tunnels[candidate.Instance]
			if !candidate.Standby || !candidate.StandbyDisabled || tunnel.Target != mapping.Target || tunnel.Protocol != mapping.Route.Protocol ||
				tunnel.Settings.TunnelPort < 7100 || (tunnel.Exit == "east" && tunnel.Settings.TunnelPort <= 7103) {
				t.Fatalf("wrong backup tunnel: %+v", tunnel)
			}
		}
	}
	if err := c.reconcileServices(); err != nil || len(c.jobs) != 8 {
		t.Fatalf("published before standby verification: %v", err)
	}
	for index, mapping := range updated.Ports {
		for _, candidate := range mapping.Route.Candidates[2:] {
			state := "active"
			if index == 1 {
				state = "failed"
			}
			finish(candidate.Instance, state)
		}
	}
	if err := c.reconcileServices(); err != nil {
		t.Fatal(err)
	}
	published, failed := c.services[plan.ID].Ports[0], c.services[plan.ID].Ports[1]
	spec := c.jobs[published.RouteJob].Route
	if spec == nil || spec.Listen != entry.Routes[0].Spec.Listen || !spec.Optimize || len(spec.Candidates) != 3 ||
		spec.Candidates[0] != entry.Routes[0].Spec.Candidates[0] || !spec.Candidates[1].Standby || !spec.Candidates[2].Standby {
		t.Fatalf("published route did not preserve the listener and its primary: %+v", spec)
	}
	if failed.State != "failed" || failed.RouteJob != "" {
		t.Fatalf("failed standby deployment modified the other listener: %+v", failed)
	}
	job := c.jobs[published.RouteJob]
	job.State = "succeeded"
	c.jobs[job.ID] = job
	entry.Routes[0].Spec = job.Route
	c.nodes["entry"] = entry
	primary := c.tunnels[published.Route.Candidates[0].Instance]
	primary.State = "stopped"
	c.tunnels[primary.ID] = primary
	candidate := published.Route.Candidates[2].Instance
	toggle := httptest.NewRequest(http.MethodPost, "/v1/tunnels/"+candidate+"/auto-failover", strings.NewReader(`{"enabled":true}`))
	toggle.Header.Set("Authorization", "Bearer "+credential)
	response = httptest.NewRecorder()
	c.Handler().ServeHTTP(response, toggle)
	if response.Code != http.StatusOK {
		t.Fatalf("toggle failed: %s", response.Body.String())
	}
	mapping := c.services[plan.ID].Ports[0]
	queued := c.jobs[mapping.RouteJob].Route
	if queued.Listen != spec.Listen || !queued.automaticCandidate(candidate) ||
		queued.automaticCandidate(published.Route.Candidates[3].Instance) {
		t.Fatalf("toggle changed another standby or the public listener: %+v", queued)
	}
}

func TestRoutePrefersPrimaryBeforeStandby(t *testing.T) {
	now := time.Now()
	spec := RouteSpec{ID: "service", Node: "entry", Listen: "127.0.0.1:8444", IntervalSeconds: 60, Policy: Latency, Optimize: true}
	for i := 0; i < 2*maxPathsPerTier; i++ {
		spec.Candidates = append(spec.Candidates, RouteCandidate{
			Instance: fmt.Sprintf("path-%d", i), Address: fmt.Sprintf("127.0.0.1:%d", 20000+i), Standby: i >= maxPathsPerTier,
		})
	}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	primary, alternate := spec.Candidates[0].Instance, spec.Candidates[maxPathsPerTier].Instance
	measure := func(id string, rtt float64) Measurement {
		return Measurement{CandidateID: id, Source: "entry", Destination: "exit", Workload: "probe", MeasuredAt: now,
			Verified: true, Sent: 24, Received: 24, P95RTTMS: rtt, UploadMbps: 100, DownloadMbps: 100}
	}
	r := &routeRuntime{spec: spec, failures: map[string]int{}, healthFailures: map[string]int{}, trials: map[string][]Trial{}}
	samples := []Measurement{measure(primary, 60), measure(alternate, 5)}
	r.evaluate(t.Context(), nil, samples, now, 0, nil)
	if r.status.Active != primary {
		t.Fatalf("startup selected %q instead of primary", r.status.Active)
	}
	later := now.Add(3 * time.Minute)
	for i := 0; i < 3; i++ {
		r.evaluate(t.Context(), nil, samples, later, 0, nil)
	}
	if r.status.Active != primary {
		t.Fatalf("optimization selected standby %q", r.status.Active)
	}
	for i := 0; i < 2; i++ {
		r.applyHealth(map[string]bool{primary: false, alternate: true}, 0, later, nil)
	}
	if r.status.Active != alternate {
		t.Fatalf("failed primary did not switch to standby: %q", r.status.Active)
	}
	disabled := spec
	disabled.Candidates = slices.Clone(spec.Candidates)
	disabled.Candidates[maxPathsPerTier].StandbyDisabled = true
	r.replace(disabled, nil)
	r.evaluate(t.Context(), nil, samples[1:], later, 1, nil)
	if r.status.Active != "" {
		t.Fatalf("disabled standby was selected after primary failure: %q", r.status.Active)
	}
}
