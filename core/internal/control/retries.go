package control

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// A route job without a spec wakes that route's existing probes and never
// edits its configuration. An older Agent cannot apply it as a route change.
func (c *Controller) recheckRoute(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Node string `json:"node"`
	}
	if !decode(w, r, &request) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	id := r.PathValue("id")
	node := c.nodes[request.Node]
	if node.LastSeen.IsZero() || time.Since(node.LastSeen) >= time.Minute || c.revoked[request.Node] {
		http.Error(w, "entry Agent is offline", http.StatusConflict)
		return
	}
	if !node.RouteCheck {
		http.Error(w, "update the entry Agent to enable route rechecks", http.StatusConflict)
		return
	}
	if route := c.reportedRoute(request.Node, id); route.Spec == nil {
		http.Error(w, "published route unavailable", http.StatusNotFound)
		return
	}
	if !c.stableRoute(request.Node, id) {
		http.Error(w, "a route operation is already in progress", http.StatusConflict)
		return
	}
	job, err := c.newJob(request.Node, id, "route", "", nil)
	if err != nil {
		http.Error(w, "cannot allocate route check", http.StatusInternalServerError)
		return
	}
	c.jobs[job.ID] = job
	if err := c.saveJobs(); err != nil {
		delete(c.jobs, job.ID)
		http.Error(w, "could not save route check", http.StatusInternalServerError)
		return
	}
	respond(w, job)
}

// The normal planner checks that no old instance is reported and rebuilds
// private configuration from the enrolled profiles.
func (c *Controller) planTunnelRetry(old Tunnel) (Tunnel, Job, int, error) {
	if old.State != "failed" || old.CurrentJob != "" || old.EditSettings != nil || c.tunnelRemoving(old.ID) {
		return Tunnel{}, Job{}, http.StatusConflict, fmt.Errorf("tunnel has no idle failed deployment to retry")
	}
	for _, route := range c.nodes[old.Entry].Routes {
		if route.Active == old.ID {
			return Tunnel{}, Job{}, http.StatusConflict, fmt.Errorf("tunnel is still the active candidate of a published route")
		}
	}
	for _, job := range c.jobs {
		if job.State != "pending" {
			continue
		}
		if job.Route == nil && job.Instance == old.ID && (job.Node == old.Entry || job.Node == old.Exit) {
			return Tunnel{}, Job{}, http.StatusConflict, fmt.Errorf("an instance operation is pending for this tunnel")
		}
		if job.Route != nil && job.Node == old.Entry &&
			slices.ContainsFunc(job.Route.Candidates, func(candidate RouteCandidate) bool { return candidate.Instance == old.ID }) {
			return Tunnel{}, Job{}, http.StatusConflict, fmt.Errorf("a pending route operation uses this tunnel")
		}
	}
	if strings.HasPrefix(old.Error, "exit start failed") || strings.HasPrefix(old.Error, "entry start failed") ||
		strings.HasPrefix(old.Error, "verification after start failed") {
		for _, id := range []string{old.Entry, old.Exit} {
			node := c.nodes[id]
			if node.LastSeen.IsZero() || time.Since(node.LastSeen) >= time.Minute || !slices.ContainsFunc(node.Instances, func(instance InstanceStatus) bool {
				return instance.ID == old.ID && instance.Managed && instance.Engine == old.Engine
			}) {
				return Tunnel{}, Job{}, http.StatusConflict, fmt.Errorf("wait for %s to report its existing managed instance before retrying start", id)
			}
		}
		job, err := c.newJob(old.Exit, old.ID, "start", old.ID, nil)
		if err != nil {
			return Tunnel{}, Job{}, http.StatusInternalServerError, fmt.Errorf("cannot allocate job")
		}
		old.State, old.CurrentJob, old.Error = "starting_exit", job.ID, ""
		return old, job, http.StatusOK, nil
	}
	if old.Settings == nil || !old.Settings.AutoSetup || old.Advanced || old.TrialSpec != nil {
		return Tunnel{}, Job{}, http.StatusConflict, fmt.Errorf("retry requires a failed generated deployment outside a pool trial")
	}
	if strings.Contains(old.Error, "cleanup failed") || strings.Contains(old.Error, "removal failed") || strings.Contains(old.Error, "stop failed") {
		return Tunnel{}, Job{}, http.StatusConflict, fmt.Errorf("finish cleanup of the previous operation before deploying this tunnel again")
	}
	delete(c.tunnels, old.ID)
	defer func() { c.tunnels[old.ID] = old }()
	settings := *old.Settings
	if settings.TLSMode == "custom" && settings.DialHost == "" {
		// Older controllers saved the resolved address without an override.
		settings.DialHost = settings.ExitHost
		if settings.reverse() {
			settings.DialHost = settings.EntryHost
		}
	}
	return c.planTunnel(settings)
}

func (c *Controller) retryTunnel(w http.ResponseWriter, r *http.Request) {
	if !decode(w, r, &struct{}{}) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	id := r.PathValue("id")
	old, ok := c.tunnels[id]
	if !ok {
		http.Error(w, "unknown tunnel", http.StatusNotFound)
		return
	}
	tunnel, job, status, err := c.planTunnelRetry(old)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	c.tunnels[id], c.jobs[job.ID] = tunnel, job
	if err := c.saveJobs(); err != nil {
		c.tunnels[id] = old
		delete(c.jobs, job.ID)
		http.Error(w, "could not persist tunnel retry", http.StatusInternalServerError)
		return
	}
	tunnel.EntryDeployment = nil
	respond(w, tunnel)
}

func (c *Controller) retryService(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Port int `json:"port"`
	}
	if !decode(w, r, &request) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	id := r.PathValue("id")
	original, ok := c.services[id]
	if !ok {
		http.Error(w, "unknown service", http.StatusNotFound)
		return
	}
	plan := original
	plan.Ports = slices.Clone(original.Ports)
	for index, mapping := range plan.Ports {
		_, port, _ := splitEndpoint(mapping.Route.Listen)
		if port != request.Port {
			continue
		}
		if c.mappingRemoving(id, mapping.Route.ID) || mapping.State == "provisioning" ||
			(mapping.RouteJob != "" && c.jobs[mapping.RouteJob].State == "pending") {
			http.Error(w, "service port already has an operation in progress", http.StatusConflict)
			return
		}
		type reserved struct {
			tunnel Tunnel
			job    Job
		}
		queued := make(map[string]reserved)
		committed := false
		defer func() {
			if !committed {
				c.services[id] = original
				for tunnelID, entry := range queued {
					c.tunnels[tunnelID] = entry.tunnel
					delete(c.jobs, entry.job.ID)
				}
			}
		}()
		mapping.Route.Candidates = slices.Clone(mapping.Route.Candidates)
		for candidateIndex, candidate := range mapping.Route.Candidates {
			old := c.tunnels[candidate.Instance]
			if old.CurrentJob != "" || c.tunnelRemoving(candidate.Instance) {
				http.Error(w, "a candidate already has an operation in progress", http.StatusConflict)
				return
			}
			if old.State != "failed" {
				continue
			}
			tunnel, job, status, err := c.planTunnelRetry(old)
			if err != nil {
				http.Error(w, err.Error(), status)
				return
			}
			queued[old.ID] = reserved{tunnel: old, job: job}
			c.tunnels[old.ID], c.jobs[job.ID] = tunnel, job
			mapping.Route.Candidates[candidateIndex].Address = tunnel.Forward
		}
		var missingVerified bool
		for _, live := range c.nodes[plan.Entry].Routes {
			if live.ID != mapping.Route.ID || live.Spec == nil {
				continue
			}
			for _, desired := range mapping.Route.Candidates {
				if c.tunnels[desired.Instance].State == "active" && !slices.ContainsFunc(live.Spec.Candidates, func(current RouteCandidate) bool {
					return current.Instance == desired.Instance
				}) {
					missingVerified = true
				}
			}
		}
		if len(queued) == 0 && !missingVerified && mapping.State != "failed" && c.jobs[mapping.RouteJob].State != "failed" {
			http.Error(w, "service port has no failed operation to retry", http.StatusConflict)
			return
		}
		mapping.State, mapping.RouteJob, mapping.Error = "provisioning", "", ""
		plan.Ports[index] = mapping
		c.services[id] = plan
		if err := c.saveJobs(); err != nil {
			http.Error(w, "could not persist service retry", http.StatusInternalServerError)
			return
		}
		committed = true
		respond(w, plan)
		return
	}
	http.Error(w, "unknown service port", http.StatusNotFound)
}
