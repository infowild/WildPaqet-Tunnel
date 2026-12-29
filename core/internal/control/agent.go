package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"paqet/internal/buildinfo"
)

type Agent struct {
	ID                  string            `json:"id"`
	Token               string            `json:"token"`
	Controller          string            `json:"controller"`
	Controllers         []string          `json:"controllers,omitempty"`
	ControllerCluster   string            `json:"controller_cluster,omitempty"`
	HealthListen        string            `json:"health_listen,omitempty"`
	EntryVIPs           map[string]string `json:"entry_vips,omitempty"`
	Instances           []Instance        `json:"instances"`
	ManagedRoot         string            `json:"managed_root,omitempty"`
	EngineBinaries      map[Engine]string `json:"engine_binaries,omitempty"`
	SyncIntervalSeconds int               `json:"sync_interval_seconds,omitempty"`
	managed             *managedRuntime
	routes              map[string]*routeRuntime
	routesMu            sync.RWMutex
	routeSpecs          map[string]RouteSpec
	cpu                 cpuSample
	result              *Job
	preferredController int
	coreVersion         string
	coreVersionTime     time.Time
	coreVersionSize     int64
}

func (a *Agent) installedCoreVersion(ctx context.Context) string {
	binary := a.EngineBinaries[WildPaqet]
	if binary == "" {
		for _, instance := range a.Instances {
			if instance.Engine == WildPaqet {
				binary = instance.Binary
				break
			}
		}
	}
	if binary == "" {
		return ""
	}
	path, err := exec.LookPath(binary)
	if err != nil {
		return ""
	}
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	if a.coreVersion != "" && info.Size() == a.coreVersionSize && info.ModTime().Equal(a.coreVersionTime) {
		return a.coreVersion
	}
	// Cache the installed executable's version, but notice in-place upgrades.
	a.coreVersion = ""
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return ""
	}
	var version, commit string
	var modified bool
	for _, line := range strings.Split(string(output), "\n") {
		name, value, _ := strings.Cut(line, ":")
		switch name {
		case "Version":
			version = strings.TrimSpace(value)
		case "Git Commit":
			commit = strings.TrimSpace(value)
		case "Build Modified":
			modified = strings.TrimSpace(value) == "true"
		}
	}
	if version != "" && len(version) <= 100 && len(commit) <= 64 {
		a.coreVersion = buildinfo.Label(version, commit)
		if modified {
			a.coreVersion += "-dirty"
		}
		a.coreVersionTime, a.coreVersionSize = info.ModTime(), info.Size()
	}
	return a.coreVersion
}

func (a *Agent) Validate() error {
	if (a.Controller == "" && len(a.Controllers) == 0) || (a.Controller != "" && len(a.Controllers) != 0) || len(a.Controllers) > 8 {
		return fmt.Errorf("configure one controller or up to eight controller replicas")
	}
	if (len(a.Controllers) > 0 || a.ControllerCluster != "") && !validID(a.ControllerCluster) {
		return fmt.Errorf("controller replica list requires the shared cluster ID")
	}
	seenURLs := make(map[string]bool)
	for _, endpoint := range a.controllerURLs() {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || seenURLs[endpoint] {
			return fmt.Errorf("controllers must be distinct HTTPS URLs")
		}
		seenURLs[endpoint] = true
	}
	if !validID(a.ID) || !validCredential(a.Token) {
		return fmt.Errorf("invalid node identity or token")
	}
	if a.HealthListen != "" && (!validHealthAddress(a.HealthListen) || a.ManagedRoot == "") {
		return fmt.Errorf("health listener requires a loopback IP and managed root")
	}
	for id, vip := range a.EntryVIPs {
		if !validID(id) || !validEntryIP(vip) || a.HealthListen == "" {
			return fmt.Errorf("entry virtual IPs require valid IPv4 addresses and local health")
		}
	}
	if a.SyncIntervalSeconds != 0 && (a.SyncIntervalSeconds < 2 || a.SyncIntervalSeconds > 30) {
		return fmt.Errorf("sync interval must be 2–30 seconds")
	}
	if a.ManagedRoot != "" {
		if !filepath.IsAbs(a.ManagedRoot) || len(a.EngineBinaries) == 0 {
			return fmt.Errorf("managed root and engine paths must be configured")
		}
		for engine, path := range a.EngineBinaries {
			if !validEngine(engine) || !filepath.IsAbs(path) {
				return fmt.Errorf("invalid managed engine binary")
			}
		}
	}
	seen := make(map[string]bool)
	for _, i := range a.Instances {
		if !validID(i.ID) || seen[i.ID] || i.Binary == "" || i.Config == "" || !validEngine(i.Engine) {
			return fmt.Errorf("invalid local instance")
		}
		seen[i.ID] = true
		if i.Probe != nil {
			if err := i.Probe.Validate(); err != nil || i.Probe.Source != a.ID || i.Probe.CandidateID != i.ID {
				return fmt.Errorf("invalid probe for instance %q", i.ID)
			}
		}
	}
	return nil
}

func (a *Agent) controllerURLs() []string {
	if len(a.Controllers) > 0 {
		return a.Controllers
	}
	return []string{a.Controller}
}

// Delivery is serial and sticky to the last working replica. An ambiguous
// response is safe to retry because the shared controller commits results
// before releasing jobs and the agent sends the same result until accepted.
func (a *Agent) exchangeReport(ctx context.Context, client *http.Client, data []byte, coreVersion string) (*Job, error) {
	endpoints := a.controllerURLs()
	boundPorts := formatBoundPorts(sampleBoundPorts())
	if a.preferredController >= len(endpoints) {
		a.preferredController = 0
	}
	for offset := 0; offset < len(endpoints); offset++ {
		index := (a.preferredController + offset) % len(endpoints)
		endpoint := strings.TrimRight(endpoints[index], "/") + "/v1/nodes/" + url.PathEscape(a.ID) + "/report"
		timeout := 20 * time.Second
		if len(endpoints) > 1 {
			timeout = 12 * time.Second
		}
		attempt, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(attempt, http.MethodPost, endpoint, bytes.NewReader(data))
		if err != nil {
			cancel()
			return nil, fmt.Errorf("invalid controller endpoint")
		}
		req.Header.Set("Authorization", "Bearer "+a.Token)
		req.Header.Set("Content-Type", "application/json")
		// A header is compatible with older Controllers during a rolling upgrade;
		// their strict JSON decoder would reject a new report field.
		if coreVersion != "" {
			req.Header.Set("X-WildPaqet-Core-Version", coreVersion)
		}
		req.Header.Set(routeCheckHeader, "1")
		req.Header.Set(routeStandbyHeader, "1")
		req.Header.Set(routeAutomationHeader, "1")
		if boundPorts != "" {
			req.Header.Set(boundPortsHeader, boundPorts)
		}
		response, err := client.Do(req)
		if err != nil {
			cancel()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		status := response.StatusCode
		if a.ControllerCluster != "" && response.Header.Get("X-WildControl-Cluster") != a.ControllerCluster {
			response.Body.Close()
			cancel()
			continue
		}
		if status != http.StatusOK {
			response.Body.Close()
			cancel()
			if status < 500 && status != http.StatusTooManyRequests {
				// Authentication/revocation and client errors are authoritative.
				return nil, fmt.Errorf("controller report: HTTP %d", status)
			}
			continue
		}
		var job *Job
		decoder := json.NewDecoder(http.MaxBytesReader(nil, response.Body, 1<<20))
		err = decoder.Decode(&job)
		if err == nil && decoder.Decode(new(any)) != io.EOF {
			err = fmt.Errorf("invalid controller response")
		}
		response.Body.Close()
		cancel()
		if err != nil {
			continue
		}
		if job != nil && (job.Node != a.ID || job.State != "pending" || !validID(job.ID) || !validID(job.Instance) || (job.Parent != "" && !validID(job.Parent))) {
			return nil, fmt.Errorf("invalid controller job")
		}
		a.preferredController = index
		return job, nil
	}
	return nil, fmt.Errorf("no controller replica available")
}

// Sync reports local observations and applies an allowlisted job. A lost
// response causes the result to be resent; start/stop themselves are idempotent.
// The agent loop must call Sync serially.
func (a *Agent) Sync(ctx context.Context, client *http.Client) error {
	if a.ManagedRoot != "" && a.managed == nil {
		var err error
		a.managed, err = openManaged(a.ManagedRoot, a.EngineBinaries)
		if err != nil {
			return err
		}
		for _, instance := range a.Instances {
			if a.managed.instances[instance.ID] != nil {
				a.managed = nil
				return fmt.Errorf("local and managed instance IDs conflict")
			}
		}
		if err := a.loadRoutes(ctx, client); err != nil {
			a.managed = nil
			return err
		}
	}
	coreVersion := a.installedCoreVersion(ctx)
	report := Report{Result: a.result, Instances: make([]InstanceStatus, 0, len(a.Instances)), EntryHealth: a.HealthListen != ""}
	report.Resources = sampleResources(&a.cpu)
	report.Instances = append(report.Instances, observeInstances(ctx, a.Instances)...)
	if a.managed != nil {
		report.Instances = append(report.Instances, a.managed.observe(ctx)...)
		report.Engines = make([]Engine, 0, len(a.EngineBinaries))
		for engine := range a.EngineBinaries {
			report.Engines = append(report.Engines, engine)
		}
	}
	a.routesMu.RLock()
	localIPs := localEntryIPs()
	for _, route := range a.routes {
		status := route.snapshot()
		status.VirtualIP = a.EntryVIPs[status.ID]
		status.OwnsVirtualIP = status.VirtualIP != "" && localIPs[status.VirtualIP]
		report.Routes = append(report.Routes, status)
	}
	a.routesMu.RUnlock()
	data, err := json.Marshal(report)
	if err != nil {
		return err
	}
	job, err := a.exchangeReport(ctx, client, data, coreVersion)
	if err != nil {
		return err
	}
	a.result = nil
	if job == nil {
		return nil
	}
	job.State = "failed"
	job.Error = "instance unavailable"
	if job.Action == "inspect" {
		var i *Instance
		logPath := ""
		if a.managed != nil {
			if installed := a.managed.instances[job.Instance]; installed != nil {
				i = &installed.Instance
				logPath = filepath.Join(filepath.Dir(installed.Config), "engine.log")
			}
		}
		if i == nil {
			for index := range a.Instances {
				if a.Instances[index].ID == job.Instance {
					i = &a.Instances[index]
					break
				}
			}
		}
		if i != nil {
			if inspection, err := i.inspect(logPath); err == nil {
				job.Inspection = inspection
				job.State = "succeeded"
				job.Error = ""
			} else {
				job.Error = "inspection unavailable"
			}
		}
		a.result = job
		return nil
	}
	if a.managed != nil && (job.Action == "route" || job.Action == "route-remove") {
		if job.Action == "route-remove" {
			if err := a.removeRoute(job.Instance); err == nil {
				job.State = "succeeded"
				job.Error = ""
			} else {
				job.Error = err.Error()
			}
			a.result = job
			return nil
		}
		if job.Route != nil {
			if err := a.installRoute(ctx, client, *job.Route); err == nil {
				job.State = "succeeded"
				job.Error = ""
			} else {
				job.Error = err.Error()
			}
		} else {
			a.routesMu.RLock()
			route := a.routes[job.Instance]
			if route != nil {
				route.requestCheck()
				job.State, job.Error = "succeeded", ""
			} else {
				job.Error = "published route is unavailable"
			}
			a.routesMu.RUnlock()
		}
		job.Route = nil
		a.result = job
		return nil
	}
	if a.managed != nil && (job.Action == "deploy" || job.Action == "remove" || job.Action == "replace" || job.Action == "edit-rollback" || job.Action == "edit-commit" || a.managed.instances[job.Instance] != nil) {
		var err error
		switch job.Action {
		case "deploy":
			if job.Deployment == nil {
				err = fmt.Errorf("missing deployment")
			} else {
				err = a.managed.deploy(ctx, job.Instance, *job.Deployment)
			}
		case "replace":
			if job.Deployment == nil {
				err = fmt.Errorf("missing replacement configuration")
			} else {
				a.routesMu.RLock()
				for _, route := range a.routes {
					route.editedCandidate(job.Instance, nil)
				}
				a.routesMu.RUnlock()
				err = a.managed.replace(ctx, job.Instance, *job.Deployment)
			}
		case "edit-rollback":
			a.routesMu.RLock()
			for _, route := range a.routes {
				route.editedCandidate(job.Instance, nil)
			}
			a.routesMu.RUnlock()
			err = a.managed.rollbackEdit(ctx, job.Instance)
		case "edit-commit":
			err = a.managed.commitEdit(job.Instance)
		case "probe":
			i := a.managed.instances[job.Instance]
			if i == nil || i.Probe == nil {
				err = fmt.Errorf("probe unavailable")
			} else {
				// Native status can become available before the authenticated
				// forwarding path has finished connecting or recovering.
				// Wait for the actual probe endpoint before measuring any pair.
				if job.Parent != "" {
					readyCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
					ready := false
					var lastProbeError error
					for readyCtx.Err() == nil {
						lastProbeError = checkProbeError(readyCtx, client, *i.Probe)
						if lastProbeError == nil {
							ready = true
							break
						}
						select {
						case <-readyCtx.Done():
						case <-time.After(500 * time.Millisecond):
						}
					}
					cancel()
					if !ready {
						if lastProbeError == nil {
							lastProbeError = readyCtx.Err()
						}
						err = fmt.Errorf("authenticated tunnel path did not become ready: %w", lastProbeError)
						break
					}
				}
				var m Measurement
				m, err = Measure(ctx, client, *i.Probe)
				job.Measurement = &m
				if err == nil && job.Parent != "" {
					a.routesMu.RLock()
					for _, route := range a.routes {
						route.editedCandidate(job.Instance, &m)
					}
					a.routesMu.RUnlock()
				}
			}
		default:
			if job.Action == "remove" {
				a.routesMu.RLock()
				for _, route := range a.routeSpecs {
					for _, candidate := range route.Candidates {
						if candidate.Instance == job.Instance {
							err = fmt.Errorf("instance is still referenced by route %s", route.ID)
						}
					}
				}
				a.routesMu.RUnlock()
			}
			if err == nil {
				err = a.managed.act(ctx, job.Instance, job.Action)
			}
		}
		job.Deployment = nil
		if err == nil {
			job.State = "succeeded"
			job.Error = ""
		} else {
			job.Error = err.Error()
			if instance := a.managed.instances[job.Instance]; instance != nil && (job.Action == "deploy" || job.Action == "replace" || job.Action == "start" || job.Action == "probe" || job.Action == "edit-rollback") {
				job.Inspection, _ = instance.inspect(filepath.Join(filepath.Dir(instance.Config), "engine.log"))
			}
		}
		a.result = job
		return nil
	}
	for _, i := range a.Instances {
		if i.ID == job.Instance {
			if job.Action == "probe" && i.Probe != nil {
				measurement, err := Measure(ctx, client, *i.Probe)
				job.Measurement = &measurement
				if err == nil {
					job.State = "succeeded"
					job.Error = ""
				} else {
					job.Error = err.Error()
				}
				break
			}
			if err := i.Act(ctx, job.Action); err == nil {
				job.State = "succeeded"
				job.Error = ""
			} else {
				job.Error = err.Error()
			}
			break
		}
	}
	a.result = job
	return nil
}

func (a *Agent) Run(ctx context.Context, client *http.Client, onError func(error)) error {
	stopHealth, err := a.startHealth()
	if err != nil {
		return err
	}
	defer func() {
		stopHealth()
		a.routesMu.Lock()
		for _, route := range a.routes {
			route.stop()
		}
		a.routes = nil
		a.routesMu.Unlock()
		if a.managed != nil {
			a.managed.close()
		}
	}()
	interval := 2 * time.Second
	if a.SyncIntervalSeconds > 0 {
		interval = time.Duration(a.SyncIntervalSeconds) * time.Second
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		if err := a.Sync(ctx, client); err != nil {
			onError(err)
		} else if a.result != nil {
			// Report the result and receive the next queued operation immediately.
			// Only idle or unsuccessful exchanges need the polling delay.
			continue
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
