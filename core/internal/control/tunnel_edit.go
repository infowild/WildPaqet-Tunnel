package control

import (
	"fmt"
	"net/http"
	"time"
)

func (c *Controller) editManagedTunnel(w http.ResponseWriter, r *http.Request) {
	var request TunnelRequest
	if !decode(w, r, &request) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	id := r.PathValue("id")
	tunnel, ok := c.tunnels[id]
	if !ok {
		http.Error(w, "unknown tunnel", 404)
		return
	}
	if tunnel.State != "active" || tunnel.CurrentJob != "" || tunnel.EditSettings != nil || tunnel.Advanced || tunnel.Settings == nil || !tunnel.Settings.AutoSetup || c.tunnelRemoving(id) {
		http.Error(w, "select an active generated tunnel without a pending operation", 409)
		return
	}
	if request.ID != id || request.Entry != tunnel.Entry || request.Exit != tunnel.Exit || request.Protocol != tunnel.Protocol {
		http.Error(w, "in-place edit requires the same tunnel ID, servers and forwarding protocol", 400)
		return
	}
	for _, service := range c.services {
		for _, mapping := range service.Ports {
			for _, candidate := range mapping.Route.Candidates {
				if candidate.Instance == id && request.Target != tunnel.Target {
					http.Error(w, "this tunnel belongs to a service; its destination is shared by the service", 409)
					return
				}
			}
		}
	}
	for _, nodeID := range []string{tunnel.Entry, tunnel.Exit} {
		node := c.nodes[nodeID]
		if node.LastSeen.IsZero() || time.Since(node.LastSeen) >= time.Minute {
			http.Error(w, "both servers must be online", 409)
			return
		}
		supported := false
		for _, engine := range node.Engines {
			supported = supported || engine == request.Engine
		}
		if !supported {
			http.Error(w, "selected engine unavailable on one server", 409)
			return
		}
		for _, job := range c.jobs {
			if job.Node == nodeID && job.Instance == id && job.State == "pending" {
				http.Error(w, "an instance operation is pending", 409)
				return
			}
		}
	}
	request.AutoSetup = true
	request.TrialRoute, request.TrialBaseline = "", ""
	settings, err := c.managedTunnelRequest(request, tunnel.Settings)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	entry, exit, err := RenderPair(settings)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	settings.ProbeToken = ""
	job, err := c.newJob(tunnel.Exit, id, "replace", id, &exit)
	if err != nil {
		http.Error(w, "could not allocate edit operation", 500)
		return
	}
	old := tunnel
	tunnel.EditSettings, tunnel.EntryDeployment = &settings, &entry
	tunnel.State, tunnel.CurrentJob, tunnel.Error = "editing_exit", job.ID, ""
	c.tunnels[id], c.jobs[job.ID] = tunnel, job
	if err := c.saveJobs(); err != nil {
		c.tunnels[id] = old
		delete(c.jobs, job.ID)
		http.Error(w, "could not persist edit", 500)
		return
	}
	tunnel.EntryDeployment = nil
	respond(w, tunnel)
}

func editVerified(job Job) bool {
	return job.State == "succeeded" && job.Measurement != nil && job.Measurement.Verified && job.Measurement.Sent > 0 && job.Measurement.Received == job.Measurement.Sent
}

func (c *Controller) advanceTunnelEdit(tunnel Tunnel, completed Job) error {
	old := tunnel
	var next Job
	var err error
	queue := func(node, action, state string, deployment *Deployment) {
		next, err = c.newJob(node, tunnel.ID, action, tunnel.ID, deployment)
		tunnel.State = state
	}
	rollback := func(reason string) {
		tunnel.Error = reason
		tunnel.EntryDeployment = nil
		queue(tunnel.Exit, "edit-rollback", "editing_rollback_exit", nil)
	}
	finish := func(state string) {
		tunnel.State, tunnel.CurrentJob, tunnel.EntryDeployment = state, "", nil
		if state == "active" {
			tunnel.EditSettings = nil
		}
	}
	switch tunnel.State {
	case "editing_exit":
		if completed.State != "succeeded" {
			rollback("Exit replacement failed")
		} else {
			if tunnel.EntryDeployment == nil {
				return fmt.Errorf("missing staged entry edit")
			}
			queue(tunnel.Entry, "replace", "editing_entry", tunnel.EntryDeployment)
			tunnel.EntryDeployment = nil
		}
	case "editing_entry":
		if completed.State == "succeeded" {
			queue(tunnel.Entry, "probe", "editing_verify", nil)
		} else {
			rollback("Entry replacement failed")
		}
	case "editing_verify":
		if editVerified(completed) {
			tunnel.Settings = tunnel.EditSettings
			tunnel.Engine, tunnel.Carrier, tunnel.Target = tunnel.Settings.Engine, tunnel.Settings.Carrier, tunnel.Settings.Target
			queue(tunnel.Entry, "edit-commit", "editing_commit_entry", nil)
		} else {
			rollback("New configuration failed end-to-end verification")
		}
	case "editing_rollback_exit":
		if completed.State != "succeeded" {
			tunnel.Error += "; exit rollback failed"
		}
		queue(tunnel.Entry, "edit-rollback", "editing_rollback_entry", nil)
	case "editing_rollback_entry":
		if completed.State != "succeeded" {
			tunnel.Error += "; entry rollback failed"
		}
		queue(tunnel.Entry, "probe", "editing_rollback_verify", nil)
	case "editing_rollback_verify":
		if editVerified(completed) {
			tunnel.Error += "; previous configuration verified"
			finish("active")
		} else {
			tunnel.Error += "; previous configuration could not be verified"
			finish("edit_rollback_failed")
		}
	case "editing_commit_entry":
		if completed.State != "succeeded" {
			tunnel.Error = "New configuration verified; entry backup cleanup failed"
			finish("edit_cleanup_failed")
		} else {
			queue(tunnel.Exit, "edit-commit", "editing_commit_exit", nil)
		}
	case "editing_commit_exit":
		if completed.State != "succeeded" {
			tunnel.Error = "New configuration verified; exit backup cleanup failed"
			finish("edit_cleanup_failed")
		} else {
			tunnel.Error = ""
			finish("active")
		}
	default:
		return fmt.Errorf("invalid tunnel edit state")
	}
	if err != nil {
		return err
	}
	if next.ID != "" {
		tunnel.CurrentJob = next.ID
		c.jobs[next.ID] = next
	}
	c.tunnels[tunnel.ID] = tunnel
	if err := c.saveJobs(); err != nil {
		c.tunnels[tunnel.ID] = old
		delete(c.jobs, next.ID)
		return err
	}
	return nil
}
