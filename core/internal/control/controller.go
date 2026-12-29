package control

import (
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"paqet/internal/buildinfo"
)

//go:embed web/index.html web/panel.js web/panel.css
var panelFiles embed.FS

const routeCheckHeader = "X-WildControl-Route-Check"
const routeStandbyHeader = "X-WildControl-Route-Standby"
const routeAutomationHeader = "X-WildControl-Standby-Automation"

type Job struct {
	ID          string       `json:"id"`
	Node        string       `json:"node"`
	Instance    string       `json:"instance"`
	Action      string       `json:"action"`
	State       string       `json:"state"`
	Error       string       `json:"error,omitempty"`
	Measurement *Measurement `json:"measurement,omitempty"`
	Deployment  *Deployment  `json:"deployment,omitempty"`
	Parent      string       `json:"parent,omitempty"`
	Route       *RouteSpec   `json:"route,omitempty"`
	Inspection  *Inspection  `json:"inspection,omitempty"`
	CreatedAt   time.Time    `json:"created_at"`
	CompletedAt *time.Time   `json:"completed_at,omitempty"`
	Protected   bool         `json:"protected,omitempty"`
}

type Report struct {
	Instances   []InstanceStatus `json:"instances"`
	Result      *Job             `json:"result,omitempty"`
	Engines     []Engine         `json:"engines,omitempty"`
	Routes      []RouteStatus    `json:"routes,omitempty"`
	Resources   *NodeResources   `json:"resources,omitempty"`
	EntryHealth bool             `json:"entry_health,omitempty"`
}

type NodeStatus struct {
	ID              string           `json:"id"`
	LastSeen        time.Time        `json:"last_seen"`
	Online          bool             `json:"online"`
	Instances       []InstanceStatus `json:"instances"`
	Engines         []Engine         `json:"engines,omitempty"`
	Routes          []RouteStatus    `json:"routes,omitempty"`
	Resources       *NodeResources   `json:"resources,omitempty"`
	PanelEnrolled   bool             `json:"panel_enrolled"`
	EntryHealth     bool             `json:"entry_health,omitempty"`
	RouteCheck      bool             `json:"route_check,omitempty"`
	TunnelHost      string           `json:"tunnel_host,omitempty"`
	CertificateHost string           `json:"certificate_host,omitempty"`
	DisplayName     string           `json:"display_name,omitempty"`
	ProbeConfigured bool             `json:"probe_configured,omitempty"`
	CoreVersion     string           `json:"core_version,omitempty"`
	BoundPorts      []uint16         `json:"bound_ports,omitempty"`
	RouteStandby    bool             `json:"route_standby,omitempty"`
	RouteAutomation bool             `json:"route_automation,omitempty"`
	Traffic         *trafficView     `json:"traffic"`
}

type Controller struct {
	mu                 sync.Mutex
	admin              string
	tokens             map[string]string
	configuredProfiles map[string]NodeProfile
	profiles           map[string]NodeProfile
	profileEdits       map[string]NodeProfileEdit
	onboarding         map[string]EnrollmentTicket
	enrolled           map[string]string
	revoked            map[string]bool
	detached           map[string]bool
	cleanups           map[string]bool
	cleanedStatic      map[string]bool
	nodes              map[string]NodeStatus
	jobs               map[string]Job
	tunnels            map[string]Tunnel
	metrics            map[string]map[string][]MetricSample
	traffic            map[string]nodeTraffic
	entryGroups        map[string]EntryGroup
	services           map[string]ServicePlan
	removals           map[string]Removal
	routeIncidents     []routeIncident
	telegram           *telegramState
	statePath          string
}

type controllerState struct {
	Jobs           map[string]Job                       `json:"jobs"`
	Tunnels        map[string]Tunnel                    `json:"tunnels"`
	Enrolled       map[string]string                    `json:"enrolled,omitempty"`
	Profiles       map[string]NodeProfile               `json:"enrolled_profiles,omitempty"`
	ProfileEdits   map[string]NodeProfileEdit           `json:"profile_edits,omitempty"`
	Onboarding     map[string]EnrollmentTicket          `json:"onboarding,omitempty"`
	Revoked        map[string]bool                      `json:"revoked,omitempty"`
	Detached       map[string]bool                      `json:"detached,omitempty"`
	Cleanups       map[string]bool                      `json:"node_cleanups,omitempty"`
	CleanedStatic  map[string]bool                      `json:"cleaned_static_nodes,omitempty"`
	Nodes          map[string]NodeStatus                `json:"nodes,omitempty"`
	Metrics        map[string]map[string][]MetricSample `json:"metrics,omitempty"`
	Traffic        map[string]nodeTraffic               `json:"traffic,omitempty"`
	EntryGroups    map[string]EntryGroup                `json:"entry_groups,omitempty"`
	Services       map[string]ServicePlan               `json:"services,omitempty"`
	Removals       map[string]Removal                   `json:"removals,omitempty"`
	RouteIncidents []routeIncident                      `json:"route_incidents,omitempty"`
	Telegram       *telegramState                       `json:"telegram,omitempty"`
}

func NewController(admin string, nodes map[string]string, profiles ...map[string]NodeProfile) (*Controller, error) {
	if !validCredential(admin) {
		return nil, fmt.Errorf("admin and node credentials must contain at least 32 characters")
	}
	c := &Controller{admin: admin, tokens: make(map[string]string), enrolled: make(map[string]string), revoked: make(map[string]bool), detached: make(map[string]bool), nodes: make(map[string]NodeStatus), jobs: make(map[string]Job), tunnels: make(map[string]Tunnel), metrics: make(map[string]map[string][]MetricSample), entryGroups: make(map[string]EntryGroup), services: make(map[string]ServicePlan), removals: make(map[string]Removal)}
	c.profiles = make(map[string]NodeProfile)
	c.traffic = make(map[string]nodeTraffic)
	c.profileEdits = make(map[string]NodeProfileEdit)
	c.onboarding = make(map[string]EnrollmentTicket)
	c.cleanups = make(map[string]bool)
	c.cleanedStatic = make(map[string]bool)
	seen := map[string]bool{admin: true}
	for id, token := range nodes {
		if !validID(id) || !validCredential(token) || seen[token] {
			return nil, fmt.Errorf("invalid or duplicate node credentials")
		}
		seen[token] = true
		c.tokens[id] = token
		c.nodes[id] = NodeStatus{ID: id}
	}
	if len(profiles) > 1 {
		return nil, fmt.Errorf("one node profile map is required")
	}
	if len(profiles) == 1 {
		c.profiles = make(map[string]NodeProfile, len(profiles[0]))
		for id, profile := range profiles[0] {
			if c.tokens[id] == "" || !validProfile(profile) || (profile.ProbeToken != "" && seen[profile.ProbeToken]) {
				return nil, fmt.Errorf("invalid or duplicate managed node profile")
			}
			if profile.ProbeToken != "" {
				seen[profile.ProbeToken] = true
			}
			c.profiles[id] = profile
		}
	}
	c.configuredProfiles = maps.Clone(c.profiles)
	return c, nil
}

func validCredential(token string) bool {
	if len(token) < 32 || len(token) > 256 || strings.HasPrefix(token, "REPLACE_WITH_") {
		return false
	}
	for _, char := range token {
		if char < 33 || char > 126 {
			return false
		}
	}
	return true
}

// NewPersistentController restores queued and completed operations before
// accepting agent traffic. Inventory is refreshed by agent heartbeats.
func NewPersistentController(admin string, nodes map[string]string, path string, profiles ...map[string]NodeProfile) (*Controller, error) {
	c, err := NewController(admin, nodes, profiles...)
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, fmt.Errorf("state file is required")
	}
	c.statePath = path
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		if err := c.saveJobs(); err != nil {
			return nil, err
		}
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := c.restoreState(data); err != nil {
		return nil, err
	}
	return c, nil
}

// restoreState is used once per shared-store transaction and during local
// recovery. A completed transition is replayed if a previous save was interrupted.
func (c *Controller) restoreState(data []byte) error {
	var saved controllerState
	if err := json.Unmarshal(data, &saved); err != nil {
		return err
	}
	if saved.Jobs != nil {
		c.jobs = saved.Jobs
		c.routeIncidents = saved.RouteIncidents
		c.telegram = saved.Telegram
		if saved.Tunnels != nil {
			c.tunnels = saved.Tunnels
		}
		if saved.EntryGroups != nil {
			c.entryGroups = saved.EntryGroups
		}
		if saved.Services != nil {
			c.services = saved.Services
		}
		if saved.Removals != nil {
			c.removals = saved.Removals
		}
		for id, digest := range saved.Enrolled {
			raw, err := hex.DecodeString(digest)
			if err != nil || len(raw) != 32 || !validID(id) || (c.tokens[id] != "" && !(saved.Detached[id] && saved.CleanedStatic[id])) {
				return fmt.Errorf("invalid enrollment state")
			}
			c.enrolled[id] = digest
			c.nodes[id] = NodeStatus{ID: id}
		}
		for id, profile := range saved.Profiles {
			if c.enrolled[id] == "" || !validProfile(profile) {
				return fmt.Errorf("invalid enrolled profile")
			}
			c.profiles[id] = profile
		}
		for id, edit := range saved.ProfileEdits {
			profile, exists := c.profiles[id]
			if !exists || !edit.Valid() {
				return fmt.Errorf("invalid saved node profile edit")
			}
			c.profiles[id] = edit.apply(profile)
			c.profileEdits[id] = edit
		}
		if saved.Onboarding != nil {
			c.onboarding = saved.Onboarding
		}
		for id, revoked := range saved.Revoked {
			if !validID(id) || !revoked || c.enrolled[id] != "" || (c.tokens[id] != "" && !saved.Detached[id]) {
				return fmt.Errorf("invalid revocation state")
			}
			c.revoked[id] = true
		}
		for id, detached := range saved.Detached {
			if !validID(id) || !detached || (c.enrolled[id] != "" && !saved.CleanedStatic[id]) {
				return fmt.Errorf("invalid detached node state")
			}
			c.detached[id] = true
			if c.enrolled[id] == "" {
				delete(c.nodes, id)
				delete(c.profiles, id)
				delete(c.profileEdits, id)
			}
		}
		for id, cleaned := range saved.CleanedStatic {
			if !validID(id) || !cleaned || !c.detached[id] {
				return fmt.Errorf("invalid cleaned static node state")
			}
			c.cleanedStatic[id] = true
		}
		for id, cleaning := range saved.Cleanups {
			if _, exists := c.nodes[id]; !validID(id) || !cleaning || exists || c.enrolled[id] != "" {
				return fmt.Errorf("invalid node cleanup state")
			}
			c.cleanups[id] = true
		}
		for id, node := range saved.Nodes {
			if _, ok := c.nodes[id]; ok && node.ID == id {
				c.nodes[id] = node
			}
		}
		for id, history := range saved.Metrics {
			if _, ok := c.nodes[id]; ok {
				c.metrics[id] = history
			}
		}
		c.restoreTraffic(saved.Traffic)
	} else if err := json.Unmarshal(data, &c.jobs); err != nil || c.jobs == nil {
		return fmt.Errorf("invalid controller state")
	}
	for id, job := range c.jobs {
		if id != job.ID || id == "" || job.Instance == "" || (job.Action != "start" && job.Action != "stop" && job.Action != "probe" && job.Action != "deploy" && job.Action != "remove" && job.Action != "route" && job.Action != "route-remove" && job.Action != "inspect" && job.Action != "replace" && job.Action != "edit-rollback" && job.Action != "edit-commit") || (job.State != "pending" && job.State != "succeeded" && job.State != "failed") {
			return fmt.Errorf("invalid stored job")
		}
	}
	for _, t := range c.tunnels {
		if t.CurrentJob != "" {
			job, ok := c.jobs[t.CurrentJob]
			if !ok {
				return fmt.Errorf("missing tunnel transition job")
			}
			if job.State != "pending" {
				if err := c.advanceTunnel(job); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (c *Controller) snapshotState(shared bool) controllerState {
	state := controllerState{Jobs: c.jobs, Tunnels: c.tunnels, Enrolled: c.enrolled, Revoked: c.revoked, Detached: c.detached, EntryGroups: c.entryGroups, Services: c.services, Removals: c.removals, RouteIncidents: c.routeIncidents}
	state.Onboarding = c.onboarding
	state.Telegram = c.telegram
	state.Cleanups = c.cleanups
	state.CleanedStatic = c.cleanedStatic
	state.ProfileEdits = c.profileEdits
	state.Profiles = make(map[string]NodeProfile)
	for id := range c.enrolled {
		if profile, ok := c.profiles[id]; ok {
			state.Profiles[id] = profile
		}
	}
	if shared {
		state.Nodes, state.Metrics = c.nodes, c.metrics
	} else {
		state.Traffic = c.traffic
	}
	return state
}

func (c *Controller) marshalState(shared bool) ([]byte, error) {
	return json.Marshal(c.snapshotState(shared))
}

func (c *Controller) saveJobs() error {
	if c.statePath == "" {
		return nil
	}
	state, err := c.marshalState(false)
	if err != nil {
		return err
	}
	return atomicFile(c.statePath, state)
}

func authorized(r *http.Request, token string) bool {
	if token == "" {
		return false
	}
	want := sha256.Sum256([]byte("Bearer " + token))
	got := sha256.Sum256([]byte(r.Header.Get("Authorization")))
	return subtle.ConstantTimeCompare(want[:], got[:]) == 1
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		http.Error(w, "invalid request", 400)
		return false
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		http.Error(w, "invalid request", 400)
		return false
	}
	return true
}

func respond(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(value)
}

func (c *Controller) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", servePanel("web/index.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /panel.js", servePanel("web/panel.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /panel.css", servePanel("web/panel.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("POST /v1/nodes/{id}/report", c.report)
	mux.HandleFunc("GET /v1/nodes", c.adminOnly(c.inventory))
	mux.HandleFunc("GET /v1/metrics", c.adminOnly(c.metricHistory))
	mux.HandleFunc("GET /v1/telegram", c.adminOnly(c.telegramSettings))
	mux.HandleFunc("POST /v1/telegram", c.adminOnly(c.configureTelegram))
	mux.HandleFunc("POST /v1/telegram/pair", c.adminOnly(c.resetTelegramPair))
	mux.HandleFunc("POST /v1/telegram/backup", c.adminOnly(c.setTelegramBackupSchedule))
	mux.HandleFunc("POST /v1/telegram/remove", c.adminOnly(c.removeTelegram))
	mux.HandleFunc("POST /v1/backup/export", c.panelBackupOnly(c.exportPanelBackup))
	mux.HandleFunc("POST /v1/backup/preview", c.panelBackupOnly(c.previewPanelBackup))
	mux.HandleFunc("POST /v1/backup/restore", c.panelBackupOnly(c.restorePanelBackup))
	mux.HandleFunc("POST /v1/traffic/reset", c.adminOnly(c.resetTraffic))
	mux.HandleFunc("POST /v1/nodes/enroll", c.adminOnly(c.enrollNode))
	mux.HandleFunc("POST /v1/onboarding", c.adminOnly(c.issueEnrollment))
	mux.HandleFunc("POST /v1/onboarding/inspect", c.adminOnly(c.inspectEnrollment))
	mux.HandleFunc("POST /v1/onboarding/claim", c.adminOnly(c.claimEnrollment))
	mux.HandleFunc("GET /v1/installations", c.adminOnly(c.installationStatus))
	mux.HandleFunc("POST /v1/installations/host-key", c.adminOnly(c.installationHostKey))
	mux.HandleFunc("POST /v1/installations", c.adminOnly(c.installServer))
	mux.HandleFunc("POST /v1/installations/remove", c.adminOnly(c.removeInstalledServer))
	mux.HandleFunc("POST /v1/installations/reconnect", c.adminOnly(c.reconnectInstalledServer))
	mux.HandleFunc("GET /v1/onboarding/pending", c.adminOnly(c.pendingEnrollments))
	mux.HandleFunc("POST /v1/nodes/{id}/cleanup/begin", c.adminOnly(c.beginNodeCleanup))
	mux.HandleFunc("POST /v1/nodes/{id}/cleanup/finish", c.adminOnly(c.finishNodeCleanup))
	mux.HandleFunc("GET /v1/updates", c.adminOnly(c.updateStatus))
	mux.HandleFunc("POST /v1/updates/check", c.adminOnly(c.checkUpdate))
	mux.HandleFunc("POST /v1/updates", c.adminOnly(c.startUpdate))
	mux.HandleFunc("POST /v1/nodes/{id}/revoke", c.adminOnly(c.revokeNode))
	mux.HandleFunc("POST /v1/nodes/{id}/profile", c.adminOnly(c.editNodeProfile))
	mux.HandleFunc("POST /v1/nodes/{id}/remove", c.adminOnly(c.removeNode))
	mux.HandleFunc("POST /v1/jobs", c.adminOnly(c.enqueue))
	mux.HandleFunc("GET /v1/jobs", c.adminOnly(c.listJobs))
	mux.HandleFunc("POST /v1/optimize", c.adminOnly(c.optimize))
	mux.HandleFunc("GET /v1/recommendations", c.adminOnly(c.recommend))
	mux.HandleFunc("POST /v1/tunnels", c.adminOnly(c.createTunnel))
	mux.HandleFunc("GET /v1/tunnels", c.adminOnly(c.listTunnels))
	mux.HandleFunc("POST /v1/tunnels/{id}/retry", c.adminOnly(c.retryTunnel))
	mux.HandleFunc("POST /v1/tunnels/{id}/action", c.adminOnly(c.tunnelAction))
	mux.HandleFunc("POST /v1/tunnels/{id}/edit", c.adminOnly(c.editManagedTunnel))
	mux.HandleFunc("POST /v1/tunnels/{id}/auto-failover", c.adminOnly(c.setTunnelAutoFailover))
	mux.HandleFunc("POST /v1/routes", c.adminOnly(c.createRoute))
	mux.HandleFunc("POST /v1/routes/{id}/recheck", c.adminOnly(c.recheckRoute))
	mux.HandleFunc("POST /v1/routes/{id}/remove", c.adminOnly(c.removeRoute))
	mux.HandleFunc("GET /v1/services", c.adminOnly(c.listServices))
	mux.HandleFunc("POST /v1/services/{id}/retry", c.adminOnly(c.retryService))
	mux.HandleFunc("POST /v1/services/{id}/standby-tunnels", c.adminOnly(c.addServiceBackup))
	mux.HandleFunc("POST /v1/services", c.adminOnly(c.createService))
	mux.HandleFunc("POST /v1/services/{id}/remove", c.adminOnly(c.removeService))
	mux.HandleFunc("GET /v1/removals", c.adminOnly(c.listRemovals))
	mux.HandleFunc("POST /v1/removals/{id}/retry", c.adminOnly(c.retryRemoval))
	mux.HandleFunc("POST /v1/jobs/{id}/remove", c.adminOnly(c.removeJobHistory))
	mux.HandleFunc("GET /v1/operations/route-incidents", c.adminOnly(c.listRouteIncidents))
	mux.HandleFunc("POST /v1/operations/clear-history", c.adminOnly(c.clearOperationHistory))
	mux.HandleFunc("GET /v1/entry-groups", c.adminOnly(c.listEntryGroups))
	mux.HandleFunc("POST /v1/entry-groups", c.adminOnly(c.createEntryGroup))
	mux.HandleFunc("POST /v1/entry-groups/{id}/remove", c.adminOnly(c.removeEntryGroup))
	mux.HandleFunc("POST /v1/standby/preview", c.adminOnly(c.previewStandby))
	mux.HandleFunc("POST /v1/standby", c.adminOnly(c.prepareStandby))
	mux.HandleFunc("POST /v1/standby/{id}/vrrp", c.adminOnly(c.exportStandbyVRRP))
	mux.HandleFunc("POST /v1/standby/{id}/auto-failover", c.adminOnly(c.setServerAutoFailover))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

func servePanel(path, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := panelFiles.ReadFile(path)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		_, _ = w.Write(data)
	}
}

func (c *Controller) adminOnly(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !authorized(r, c.admin) {
			http.Error(w, "unauthorized", 401)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path != "/v1/updates" && r.URL.Path != "/v1/updates/check" &&
			fleetUpdateInProgress(fleetUpdateGate) {
			http.Error(w, "fleet update in progress; wait for completion", http.StatusConflict)
			return
		}
		handler(w, r)
	}
}

func (c *Controller) report(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c.mu.Lock()
	allowed := c.authorizedNodeLocked(r, id)
	c.mu.Unlock()
	if !allowed {
		http.Error(w, "unauthorized", 401)
		return
	}
	var report Report
	if !decode(w, r, &report) {
		return
	}
	coreVersion := r.Header.Get("X-WildPaqet-Core-Version")
	if len(report.Instances) > 256 || len(report.Routes) > 128 || len(report.Engines) > 4 || len(coreVersion) > 128 {
		http.Error(w, "report exceeds inventory limits", 400)
		return
	}
	seen := make(map[string]bool)
	for _, i := range report.Instances {
		if !validID(i.ID) || seen[i.ID] || len(i.State) > 64 || len(i.Error) > 2048 || (i.Telemetry != nil && len(i.Telemetry.Carrier) > 128) || !validEngine(i.Engine) {
			http.Error(w, "invalid instance", 400)
			return
		}
		seen[i.ID] = true
	}
	clear(seen)
	for _, route := range report.Routes {
		if !validID(route.ID) || seen[route.ID] || len(route.Measurements) > 2*maxPathsPerTier || len(route.Health) > 2*maxPathsPerTier || len(route.Reason) > 2048 || (route.Spec != nil && (route.Spec.ID != route.ID || route.Spec.Node != id || route.Spec.Validate() != nil)) || (route.VirtualIP != "" && !validEntryIP(route.VirtualIP)) || (route.OwnsVirtualIP && route.VirtualIP == "") {
			http.Error(w, "invalid route status", 400)
			return
		}
		seen[route.ID] = true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.authorizedNodeLocked(r, id) {
		http.Error(w, "unauthorized", 401)
		return
	}
	if result := report.Result; result != nil {
		if !validID(result.ID) || len(result.Error) > 8192 || (result.Inspection != nil && (len(result.Inspection.Config) > 64<<10 || len(result.Inspection.Logs) > 64<<10)) {
			http.Error(w, "invalid job result", 400)
			return
		}
		job, ok := c.jobs[result.ID]
		if (ok && job.Node != id) || (result.State != "succeeded" && result.State != "failed") {
			http.Error(w, "invalid job result", 400)
			return
		}
		if ok && job.State == "pending" {
			if result.Measurement != nil && (job.Action != "probe" || result.Measurement.Source != id || result.Measurement.CandidateID != job.Instance) {
				http.Error(w, "invalid measurement", 400)
				return
			}
			if job.Action == "probe" && result.State == "succeeded" && (result.Measurement == nil || !result.Measurement.Verified) {
				http.Error(w, "missing verified measurement", 400)
				return
			}
			old := job
			job.State, job.Error = result.State, result.Error
			completed := time.Now().UTC()
			job.CompletedAt = &completed
			job.Measurement = result.Measurement
			if job.Action == "inspect" || (result.State == "failed" && (job.Action == "deploy" || job.Action == "replace" || job.Action == "start" || job.Action == "probe" || job.Action == "edit-rollback")) {
				job.Inspection = result.Inspection
			}
			if job.Action == "deploy" || job.Action == "replace" {
				job.Deployment = nil
			}
			c.jobs[job.ID] = job
			if err := c.saveJobs(); err != nil {
				c.jobs[job.ID] = old
				http.Error(w, "could not persist job result", 500)
				return
			}
		}
		if ok && job.Parent != "" {
			if err := c.advanceTunnel(c.jobs[job.ID]); err != nil {
				http.Error(w, "could not persist tunnel transition", 500)
				return
			}
		}
	}
	now := time.Now().UTC()
	c.recordMetrics(id, report.Instances, now)
	c.nodes[id] = NodeStatus{ID: id, LastSeen: now, Online: true, Instances: report.Instances, Engines: report.Engines, Routes: report.Routes, Resources: report.Resources,
		EntryHealth: report.EntryHealth, RouteCheck: r.Header.Get(routeCheckHeader) == "1", CoreVersion: coreVersion,
		BoundPorts: parseBoundPorts(r.Header.Get(boundPortsHeader)), RouteStandby: r.Header.Get(routeStandbyHeader) == "1",
		RouteAutomation: r.Header.Get(routeAutomationHeader) == "1"}
	if err := c.reconcileRemovals(); err != nil {
		http.Error(w, "could not persist removal", 500)
		return
	}
	if err := c.reconcileEntryGroupRemovals(); err != nil {
		http.Error(w, "could not persist entry group removal", 500)
		return
	}
	if err := c.reconcileServices(); err != nil {
		http.Error(w, "could not persist service route", 500)
		return
	}
	previousIncidents, previousTraffic := c.routeIncidents, c.traffic[id]
	incidentsChanged := c.updateRouteIncidents(id, report.Routes, now)
	trafficChanged := c.recordTraffic(id, report.Instances)
	if incidentsChanged || trafficChanged {
		if err := c.saveJobs(); err != nil {
			c.routeIncidents = previousIncidents
			if previousTraffic.Instances == nil {
				delete(c.traffic, id)
			} else {
				c.traffic[id] = previousTraffic
			}
			http.Error(w, "could not persist traffic and route diagnostics", 500)
			return
		}
	}
	respond(w, c.nextPendingJob(id))
}

func (c *Controller) nextPendingJob(node string) *Job {
	var next *Job
	// Prioritize cleanup and recovery, preserving FIFO order within each class.
	cleanup := func(action string) bool {
		switch action {
		case "remove", "route-remove", "stop", "edit-rollback", "edit-commit":
			return true
		}
		return false
	}
	for _, job := range c.jobs {
		if job.Node != node || job.State != "pending" {
			continue
		}
		if next == nil || (cleanup(job.Action) && !cleanup(next.Action)) ||
			(cleanup(job.Action) == cleanup(next.Action) && (job.CreatedAt.Before(next.CreatedAt) ||
				(job.CreatedAt.Equal(next.CreatedAt) && job.ID < next.ID))) {
			next = &job
		}
	}
	return next
}

func (c *Controller) inventory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-WildControl-Version", buildinfo.CurrentLabel())
	c.mu.Lock()
	defer c.mu.Unlock()
	nodes := make([]NodeStatus, 0, len(c.nodes))
	for _, node := range c.nodes {
		node.Online = !node.LastSeen.IsZero() && time.Since(node.LastSeen) < time.Minute
		node.PanelEnrolled = c.enrolled[node.ID] != ""
		node.TunnelHost = c.profiles[node.ID].TunnelHost
		node.CertificateHost = c.profiles[node.ID].CertificateHost
		if node.CertificateHost == "" {
			node.CertificateHost = node.TunnelHost
		}
		node.DisplayName = c.profiles[node.ID].DisplayName
		node.ProbeConfigured = c.profiles[node.ID].ProbeToken != ""
		node.BoundPorts = nil
		node.Traffic = c.traffic[node.ID].view()
		nodes = append(nodes, node)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	respond(w, nodes)
}

func (c *Controller) enqueue(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Node     string `json:"node"`
		Instance string `json:"instance"`
		Action   string `json:"action"`
	}
	if !decode(w, r, &request) {
		return
	}
	if request.Action != "start" && request.Action != "stop" && request.Action != "probe" && request.Action != "inspect" {
		http.Error(w, "unsupported job", 400)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	node, ok := c.nodes[request.Node]
	if !ok || node.LastSeen.IsZero() || time.Since(node.LastSeen) >= time.Minute {
		http.Error(w, "node unavailable", 409)
		return
	}
	known := false
	if c.tunnelRemoving(request.Instance) {
		http.Error(w, "tunnel deletion is in progress", 409)
		return
	}
	if t, exists := c.tunnels[request.Instance]; exists && t.EditSettings != nil && request.Action != "inspect" {
		http.Error(w, "wait for tunnel edit or recovery to finish", 409)
		return
	}
	for _, i := range node.Instances {
		if i.ID == request.Instance {
			if request.Action == "probe" && !i.ProbeAvailable {
				http.Error(w, "probe unavailable", 409)
				return
			}
			known = true
			break
		}
	}
	if !known {
		http.Error(w, "unknown instance", 404)
		return
	}
	for _, j := range c.jobs {
		if j.Node == request.Node && j.State == "pending" {
			http.Error(w, "node has a pending operation", 409)
			return
		}
	}
	job, err := c.newJob(request.Node, request.Instance, request.Action, "", nil)
	if err != nil {
		http.Error(w, "job ID unavailable", 500)
		return
	}
	c.jobs[job.ID] = job
	if err := c.saveJobs(); err != nil {
		delete(c.jobs, job.ID)
		http.Error(w, "could not persist job", 500)
		return
	}
	respond(w, job)
}

func (c *Controller) listJobs(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	jobs := make([]Job, 0, len(c.jobs))
	for _, job := range c.jobs {
		job.Deployment = nil
		job.Protected = c.jobProtected(job.ID)
		jobs = append(jobs, job)
	}
	sort.Slice(jobs, func(i, j int) bool {
		if !jobs[i].CreatedAt.Equal(jobs[j].CreatedAt) {
			return jobs[i].CreatedAt.After(jobs[j].CreatedAt)
		}
		return jobs[i].ID < jobs[j].ID
	})
	respond(w, jobs)
}

func (c *Controller) optimize(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Trials  []Trial `json:"trials"`
		Policy  Policy  `json:"policy"`
		Targets Targets `json:"targets"`
	}
	if !decode(w, r, &request) {
		return
	}
	decision, err := Optimize(request.Trials, request.Policy, request.Targets, time.Now())
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	respond(w, decision)
}

// recommend ranks the latest recorded common-workload probe for each
// candidate on a directed path. These initial policy targets are configurable
// in the optimizer API and will be calibrated by field trials.
func (c *Controller) recommend(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	source, destination := q.Get("source"), q.Get("destination")
	if source == "" || destination == "" || source == destination {
		http.Error(w, "select a directed path", 400)
		return
	}
	policy := Policy(q.Get("policy"))
	if policy == "" {
		policy = Balanced
	}
	latest := make(map[string]Measurement)
	c.mu.Lock()
	for _, job := range c.jobs {
		if m := job.Measurement; m != nil && m.Source == source && m.Destination == destination && m.Workload == ProbeWorkload {
			if old, ok := latest[m.CandidateID]; !ok || m.MeasuredAt.After(old.MeasuredAt) {
				latest[m.CandidateID] = *m
			}
		}
	}
	c.mu.Unlock()
	measurements := make([]Measurement, 0, len(latest))
	for _, m := range latest {
		measurements = append(measurements, m)
	}
	targets := Targets{MaxAge: 30 * time.Minute, MinSamples: 24, MaxLoss: .05, TargetRTTMS: 100, TargetJitterMS: 20, TargetMbps: 100}
	results, err := Rank(measurements, policy, targets, time.Now())
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	respond(w, results)
}
