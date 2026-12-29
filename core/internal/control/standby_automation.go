package control

import (
	"fmt"
	"net/http"
	"slices"
)

func (c *Controller) setTunnelAutoFailover(w http.ResponseWriter, r *http.Request) {
	c.setAutoFailover(w, r, false)
}

func (c *Controller) setServerAutoFailover(w http.ResponseWriter, r *http.Request) {
	c.setAutoFailover(w, r, true)
}

func (c *Controller) setAutoFailover(w http.ResponseWriter, r *http.Request, server bool) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Enabled == nil {
		http.Error(w, "Choose whether to enable automatic failover", http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	id := r.PathValue("id")
	for _, plan := range c.services {
		var ports []int
		for index, port := range plan.Ports {
			if (server && plan.ID == id && plan.Primary != "") || (!server && port.Route.isStandby(id)) {
				ports = append(ports, index)
			}
		}
		if len(ports) == 0 {
			continue
		}
		if server {
			id = ""
		}
		updated, status, err := c.updateAutoFailover(plan, ports, id, *req.Enabled)
		if err != nil {
			http.Error(w, err.Error(), status)
			return
		}
		respond(w, updated)
		return
	}
	http.Error(w, "Standby deployment not found", http.StatusNotFound)
}

// A server change is queued for all its published ports in one transaction.
// An empty tunnel ID refers to the server's external readiness gate.
func (c *Controller) updateAutoFailover(original ServicePlan, ports []int, tunnel string, enabled bool) (ServicePlan, int, error) {
	if !c.nodes[original.Entry].RouteAutomation {
		return ServicePlan{}, 409, fmt.Errorf("update the entry Agent before changing automatic failover")
	}
	if enabled && tunnel != "" && c.tunnels[tunnel].State != "active" {
		return ServicePlan{}, 409, fmt.Errorf("verify the standby tunnel before enabling automatic failover")
	}
	updated := original
	updated.Ports = slices.Clone(original.Ports)
	var jobs []Job
	for _, index := range ports {
		mapping := &updated.Ports[index]
		if mapping.State == "provisioning" || c.mappingRemoving(original.ID, mapping.Route.ID) || !c.stableRoute(original.Entry, mapping.Route.ID) {
			return ServicePlan{}, 409, fmt.Errorf("wait for the operation on %s to finish", mapping.Route.Listen)
		}
		if tunnel == "" {
			mapping.Route.EntryStandbyDisabled = !enabled
			continue
		}
		mapping.Route.Candidates = slices.Clone(mapping.Route.Candidates)
		for i := range mapping.Route.Candidates {
			if mapping.Route.Candidates[i].Instance == tunnel {
				mapping.Route.Candidates[i].StandbyDisabled = !enabled
			}
		}
	}
	c.services[original.ID] = updated
	committed := false
	defer func() {
		if !committed {
			c.services[original.ID] = original
			for _, job := range jobs {
				delete(c.jobs, job.ID)
			}
		}
	}()
	for _, index := range ports {
		mapping := &updated.Ports[index]
		live := c.reportedRoute(original.Entry, mapping.Route.ID).Spec
		if live == nil || live.Listen != mapping.Route.Listen || routeProtocol(*live) != routeProtocol(mapping.Route) {
			return ServicePlan{}, 409, fmt.Errorf("wait for a published listener report on %s", mapping.Route.Listen)
		}
		spec := *live
		spec.Candidates = slices.Clone(live.Candidates)
		if tunnel == "" && spec.EntryStandbyDisabled == !enabled {
			continue
		}
		if tunnel != "" {
			current := slices.IndexFunc(spec.Candidates, func(candidate RouteCandidate) bool { return candidate.Instance == tunnel })
			if current < 0 && enabled {
				for _, candidate := range mapping.Route.Candidates {
					if candidate.Instance == tunnel {
						spec.Candidates = append(spec.Candidates, candidate)
						break
					}
				}
			} else if current < 0 || spec.Candidates[current].StandbyDisabled == !enabled {
				continue
			}
		}
		job, status, err := c.planRouteUpdate(spec, true)
		if err != nil {
			return ServicePlan{}, status, err
		}
		jobs = append(jobs, job)
		c.jobs[job.ID] = job
		mapping.State, mapping.RouteJob, mapping.Error = "publishing", job.ID, ""
	}
	if err := c.saveJobs(); err != nil {
		return ServicePlan{}, 500, fmt.Errorf("could not persist automatic failover settings")
	}
	committed = true
	return updated, 200, nil
}
