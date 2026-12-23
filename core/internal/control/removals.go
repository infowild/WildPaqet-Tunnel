package control

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
)

// Removal tracks a destructive operation until every affected Agent has
// acknowledged the listener and engine changes. It is stored with controller
// state so a restart or a replica takeover cannot release reservations early.
type Removal struct {
	ID       string           `json:"id"`
	Kind     string           `json:"kind"`
	Target   string           `json:"target"`
	Port     int              `json:"port,omitempty"`
	State    string           `json:"state"`
	Error    string           `json:"error,omitempty"`
	Routes   []RemovalRoute   `json:"routes"`
	Tunnels  []RemovalTunnel  `json:"tunnels"`
	Mappings []RemovalMapping `json:"mappings"`
}

type RemovalRoute struct {
	Node   string     `json:"node"`
	ID     string     `json:"id"`
	Listen string     `json:"listen"`
	Spec   *RouteSpec `json:"replacement,omitempty"`
	Job    string     `json:"job,omitempty"`
}

type RemovalTunnel struct {
	ID      string `json:"id"`
	Entry   string `json:"entry,omitempty"`
	Exit    string `json:"exit,omitempty"`
	Started bool   `json:"started"`
}

type RemovalMapping struct {
	Service string `json:"service"`
	Route   string `json:"route"`
	Remove  bool   `json:"remove"`
}

func (c *Controller) tunnelRemoving(id string) bool {
	for _, plan := range c.removals {
		for _, tunnel := range plan.Tunnels {
			if tunnel.ID == id {
				return true
			}
		}
	}
	return false
}

func (c *Controller) routeRemoving(node, id string) bool {
	for _, plan := range c.removals {
		for _, route := range plan.Routes {
			if route.Node == node && route.ID == id {
				return true
			}
		}
	}
	return false
}

func (c *Controller) mappingRemoving(service, route string) bool {
	for _, plan := range c.removals {
		for _, mapping := range plan.Mappings {
			if mapping.Service == service && mapping.Route == route {
				return true
			}
		}
	}
	return false
}

func (c *Controller) listRemovals(w http.ResponseWriter, _ *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	result := make([]Removal, 0, len(c.removals))
	for _, plan := range c.removals {
		result = append(result, plan)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	respond(w, result)
}

func (c *Controller) removeService(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Port int `json:"port"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Port < 0 || req.Port > 65535 {
		http.Error(w, "invalid public port", 400)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	plan, status, err := c.beginRemoval("service", r.PathValue("id"), req.Port)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	respond(w, plan)
}

func (c *Controller) beginRemoval(kind, target string, port int) (Removal, int, error) {
	plan := Removal{Kind: kind, Target: target, Port: port, State: "pending", Routes: []RemovalRoute{}, Tunnels: []RemovalTunnel{}, Mappings: []RemovalMapping{}}
	ids := make(map[string]bool)
	if kind == "tunnel" {
		if _, ok := c.tunnels[target]; !ok {
			return plan, 404, fmt.Errorf("unknown tunnel")
		}
		ids[target] = true
	} else {
		service, ok := c.services[target]
		if !ok {
			return plan, 404, fmt.Errorf("unknown service")
		}
		found := false
		for _, mapping := range service.Ports {
			_, p, _ := splitEndpoint(mapping.Route.Listen)
			if port != 0 && p != port {
				continue
			}
			found = true
			for _, candidate := range mapping.Route.Candidates {
				ids[candidate.Instance] = true
			}
			// Pool trials generated specifically for this publication are owned
			// by the route as well as its initial multi-location candidates.
			for _, tunnel := range c.tunnels {
				if tunnel.Entry == service.Entry && tunnel.Settings != nil && tunnel.Settings.TrialRoute == mapping.Route.ID {
					ids[tunnel.ID] = true
				}
			}
		}
		if !found {
			return plan, 404, fmt.Errorf("public port not found")
		}
	}
	for id := range ids {
		if c.tunnelRemoving(id) {
			return plan, 409, fmt.Errorf("deletion already in progress for %s", id)
		}
		if t, ok := c.tunnels[id]; ok && t.State != "removed" {
			if t.State == "unmanaged" || c.revoked[t.Entry] || c.revoked[t.Exit] {
				return plan, 409, fmt.Errorf("tunnel %s has a revoked node; local cleanup required", id)
			}
			if t.TrialSpec != nil && t.CurrentJob != "" {
				return plan, 409, fmt.Errorf("wait for the pool trial on %s to finish", id)
			}
			if c.nodes[t.Entry].LastSeen.IsZero() {
				return plan, 409, fmt.Errorf("wait for an entry report from %s before removing %s", t.Entry, id)
			}
		}
		t := c.tunnels[id]
		plan.Tunnels = append(plan.Tunnels, RemovalTunnel{ID: id, Entry: t.Entry, Exit: t.Exit})
	}
	sort.Slice(plan.Tunnels, func(i, j int) bool { return plan.Tunnels[i].ID < plan.Tunnels[j].ID })
	// Find the service mappings that own these tunnel IDs. A last candidate
	// removes the port; otherwise the mapping and its remaining paths survive.
	type routeKey struct{ node, id string }
	routes := make(map[routeKey]RemovalRoute)
	for serviceID, service := range c.services {
		for _, mapping := range service.Ports {
			_, p, _ := splitEndpoint(mapping.Route.Listen)
			selected := kind == "service" && target == serviceID && (port == 0 || p == port)
			remaining := withoutCandidates(mapping.Route.Candidates, ids)
			if !selected && len(remaining) == len(mapping.Route.Candidates) {
				continue
			}
			if c.mappingRemoving(serviceID, mapping.Route.ID) {
				return plan, 409, fmt.Errorf("port %d already has a removal in progress", p)
			}
			remove := selected || len(remaining) == 0
			plan.Mappings = append(plan.Mappings, RemovalMapping{Service: serviceID, Route: mapping.Route.ID, Remove: remove})
			if remove {
				routes[routeKey{service.Entry, mapping.Route.ID}] = RemovalRoute{Node: service.Entry, ID: mapping.Route.ID, Listen: mapping.Route.Listen}
			}
		}
	}
	// The live entry reports are the authority for independent published routes,
	// including additional routes that reuse a candidate from a service.
	for node, status := range c.nodes {
		for _, route := range status.Routes {
			if route.Spec == nil {
				continue
			}
			key := routeKey{node, route.ID}
			if _, exists := routes[key]; exists {
				continue
			}
			remaining := withoutCandidates(route.Spec.Candidates, ids)
			if len(remaining) == len(route.Spec.Candidates) {
				continue
			}
			if group, exists := c.entryGroups[route.ID]; exists && group.hasMember(node) && (group.Removing || len(remaining) < 2) {
				return plan, 409, fmt.Errorf("entry group %s requires two candidates per member; remove the group or add another verified candidate first", group.ID)
			}
			step := RemovalRoute{Node: node, ID: route.ID, Listen: route.Spec.Listen}
			if len(remaining) > 0 {
				spec := *route.Spec
				spec.Candidates = remaining
				step.Spec = &spec
			}
			routes[key] = step
		}
	}
	for key, step := range routes {
		if c.routeRemoving(key.node, key.id) {
			return plan, 409, fmt.Errorf("route %s already has a removal in progress", key.id)
		}
		if c.revoked[key.node] {
			return plan, 409, fmt.Errorf("route %s requires local cleanup on a revoked node", key.id)
		}
		if group, exists := c.entryGroups[key.id]; exists && group.hasMember(key.node) && step.Spec == nil {
			return plan, 409, fmt.Errorf("remove entry group %s first", group.ID)
		}
		plan.Routes = append(plan.Routes, step)
	}
	sort.Slice(plan.Routes, func(i, j int) bool {
		a, b := plan.Routes[i], plan.Routes[j]
		if a.Node != b.Node {
			return a.Node < b.Node
		}
		return a.ID < b.ID
	})
	for _, job := range c.jobs {
		if job.State != "pending" || (job.Action != "route" && job.Action != "route-remove") {
			continue
		}
		_, affected := routes[routeKey{job.Node, job.Instance}]
		if job.Route != nil && len(withoutCandidates(job.Route.Candidates, ids)) != len(job.Route.Candidates) {
			affected = true
		}
		if affected {
			return plan, 409, fmt.Errorf("wait for pending route operation %s", job.Instance)
		}
	}
	for _, tunnel := range c.tunnels {
		if tunnel.TrialSpec != nil && tunnel.CurrentJob != "" {
			if _, affected := routes[routeKey{tunnel.TrialSpec.Node, tunnel.TrialSpec.ID}]; affected {
				return plan, 409, fmt.Errorf("wait for the pending pool trial")
			}
		}
	}
	job, err := c.newJob("", target, "", "", nil)
	if err != nil {
		return plan, 500, fmt.Errorf("cannot allocate removal ID")
	}
	plan.ID = job.ID
	// Stage the first cleanup operations in the same transaction as the plan.
	// A report from an idle Agent is no longer needed just to queue these jobs.
	oldJobs, oldTunnels, oldServices, oldGroups := maps.Clone(c.jobs), maps.Clone(c.tunnels), maps.Clone(c.services), maps.Clone(c.entryGroups)
	_, finished, err := c.stepRemoval(&plan)
	if err != nil {
		c.jobs, c.tunnels, c.services, c.entryGroups = oldJobs, oldTunnels, oldServices, oldGroups
		return plan, 409, err
	}
	if finished {
		plan.State = "succeeded"
		c.finishRemoval(plan)
	} else {
		c.removals[plan.ID] = plan
	}
	if err := c.saveJobs(); err != nil {
		c.jobs, c.tunnels, c.services, c.entryGroups = oldJobs, oldTunnels, oldServices, oldGroups
		delete(c.removals, plan.ID)
		return plan, 500, fmt.Errorf("could not persist removal")
	}
	if finished {
		for _, tunnel := range plan.Tunnels {
			delete(c.metrics[tunnel.Entry], tunnel.ID)
			delete(c.metrics[tunnel.Exit], tunnel.ID)
		}
	}
	return plan, 200, nil
}

func withoutCandidates(candidates []RouteCandidate, ids map[string]bool) []RouteCandidate {
	remaining := make([]RouteCandidate, 0, len(candidates))
	for _, candidate := range candidates {
		if !ids[candidate.Instance] {
			remaining = append(remaining, candidate)
		}
	}
	return remaining
}

func (c *Controller) retryRemoval(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old, ok := c.removals[r.PathValue("id")]
	if !ok {
		http.Error(w, "removal unavailable", 404)
		return
	}
	if old.State != "failed" {
		http.Error(w, "removal already pending", 409)
		return
	}
	plan := old
	plan.State, plan.Error = "pending", ""
	plan.Routes = slices.Clone(old.Routes)
	plan.Tunnels = slices.Clone(old.Tunnels)
	for i, step := range plan.Routes {
		if step.Job != "" && c.jobs[step.Job].State != "pending" {
			plan.Routes[i].Job = ""
		}
	}
	for i, tunnel := range plan.Tunnels {
		if c.tunnels[tunnel.ID].State != "removed" {
			plan.Tunnels[i].Started = false
		}
	}
	c.removals[plan.ID] = plan
	if err := c.saveJobs(); err != nil {
		c.removals[old.ID] = old
		http.Error(w, "could not persist retry", 500)
		return
	}
	respond(w, plan)
}

// A report acknowledging the job is also a fresh inventory. Confirm actual
// route absence (or the replacement specification) before removing engines.
func (c *Controller) routeRemovalAcknowledged(step RemovalRoute) bool {
	job := c.jobs[step.Job]
	node := c.nodes[step.Node]
	if job.State != "succeeded" || job.CompletedAt == nil || node.LastSeen.Before(*job.CompletedAt) {
		return false
	}
	for _, route := range node.Routes {
		if route.ID != step.ID {
			continue
		}
		return step.Spec != nil && route.Spec != nil && route.Spec.Listen == step.Spec.Listen && route.Spec.Protocol == step.Spec.Protocol && slices.Equal(route.Spec.Candidates, step.Spec.Candidates)
	}
	return step.Spec == nil
}

func (c *Controller) reconcileRemovals() error {
	for id, old := range c.removals {
		if old.State != "pending" {
			continue
		}
		plan := old
		plan.Routes = slices.Clone(old.Routes)
		plan.Tunnels = slices.Clone(old.Tunnels)
		oldJobs, oldTunnels, oldServices, oldGroups := maps.Clone(c.jobs), maps.Clone(c.tunnels), maps.Clone(c.services), maps.Clone(c.entryGroups)
		changed, finished, err := c.stepRemoval(&plan)
		if err != nil {
			plan.State, plan.Error = "failed", err.Error()
			changed = true
		}
		if !changed {
			continue
		}
		if finished {
			delete(c.removals, id)
			c.finishRemoval(plan)
		} else {
			c.removals[id] = plan
		}
		if err := c.saveJobs(); err != nil {
			c.jobs, c.tunnels, c.services, c.entryGroups = oldJobs, oldTunnels, oldServices, oldGroups
			c.removals[id] = old
			return err
		}
		if finished {
			for _, t := range plan.Tunnels {
				delete(c.metrics[t.Entry], t.ID)
				delete(c.metrics[t.Exit], t.ID)
			}
		}
	}
	return nil
}

func (c *Controller) stepRemoval(plan *Removal) (changed, finished bool, err error) {
	ready := true
	for i, step := range plan.Routes {
		if step.Job == "" {
			action := "route-remove"
			if step.Spec != nil {
				action = "route"
			}
			job, err := c.newJob(step.Node, step.ID, action, "", nil)
			if err != nil {
				return changed, false, err
			}
			job.Route = step.Spec
			c.jobs[job.ID] = job
			plan.Routes[i].Job = job.ID
			changed, ready = true, false
		} else if job, ok := c.jobs[step.Job]; !ok || job.State == "failed" {
			return changed, false, fmt.Errorf("could not remove or update route %s on %s: %s", step.ID, step.Node, job.Error)
		} else if !c.routeRemovalAcknowledged(step) {
			if job.State == "succeeded" && job.CompletedAt != nil && !c.nodes[step.Node].LastSeen.Before(*job.CompletedAt) {
				return changed, false, fmt.Errorf("route %s on %s still differs from the requested cleanup", step.ID, step.Node)
			}
			ready = false
		}
	}
	if !ready {
		return changed, false, nil
	}
	for i, item := range plan.Tunnels {
		t, ok := c.tunnels[item.ID]
		if !ok {
			continue
		}
		if t.State == "removed" {
			for _, node := range []string{t.Entry, t.Exit} {
				status := c.nodes[node]
				if status.LastSeen.IsZero() {
					ready = false
					continue
				}
				for _, instance := range status.Instances {
					if instance.ID == t.ID {
						return changed, false, fmt.Errorf("tunnel %s remains on %s after cleanup", t.ID, node)
					}
				}
			}
			continue
		}
		ready = false
		if t.CurrentJob != "" {
			continue
		}
		if item.Started {
			return changed, false, fmt.Errorf("tunnel %s cleanup failed: %s", t.ID, t.Error)
		}
		if t.State == "unmanaged" {
			return changed, false, fmt.Errorf("tunnel %s requires local cleanup", t.ID)
		}
		job, err := c.newJob(t.Entry, t.ID, "remove", t.ID, nil)
		if err != nil {
			return changed, false, err
		}
		t.State, t.CurrentJob, t.Error = "removing_entry", job.ID, ""
		t.EntryDeployment, t.TrialSpec = nil, nil
		c.tunnels[t.ID] = t
		c.jobs[job.ID] = job
		plan.Tunnels[i].Started = true
		changed = true
	}
	return changed || ready, ready, nil
}

func (c *Controller) finishRemoval(plan Removal) {
	ids := make(map[string]bool, len(plan.Tunnels))
	for _, t := range plan.Tunnels {
		ids[t.ID] = true
	}
	for _, change := range plan.Mappings {
		service, ok := c.services[change.Service]
		if !ok {
			continue
		}
		ports := make([]ServicePortPlan, 0, len(service.Ports))
		for _, port := range service.Ports {
			if port.Route.ID == change.Route {
				if change.Remove {
					continue
				}
				port.Route.Candidates = withoutCandidates(port.Route.Candidates, ids)
				for _, step := range plan.Routes {
					if step.Node == service.Entry && step.ID == port.Route.ID && step.Spec != nil {
						port.RouteJob = step.Job
					}
				}
			}
			ports = append(ports, port)
		}
		if len(ports) == 0 {
			delete(c.services, service.ID)
			continue
		}
		service.Ports = ports
		usedExits := make(map[string]bool)
		for _, port := range ports {
			for _, candidate := range port.Route.Candidates {
				if t, ok := c.tunnels[candidate.Instance]; ok {
					usedExits[t.Exit] = true
				}
			}
		}
		exits := make([]string, 0, len(service.Exits))
		for _, exit := range service.Exits {
			if usedExits[exit] {
				exits = append(exits, exit)
			}
		}
		service.Exits = exits
		c.services[service.ID] = service
	}
	for _, step := range plan.Routes {
		if group, ok := c.entryGroups[step.ID]; ok && group.hasMember(step.Node) && step.Spec != nil {
			group.Jobs = maps.Clone(group.Jobs)
			group.Jobs[step.Node] = step.Job
			c.entryGroups[group.ID] = group
		}
	}
	for _, item := range plan.Tunnels {
		delete(c.tunnels, item.ID)
	}
	for id, job := range c.jobs {
		if job.State == "pending" || c.jobProtected(id) {
			continue
		}
		remove := ids[job.Parent]
		for _, item := range plan.Tunnels {
			if job.Instance == item.ID && (job.Node == item.Entry || job.Node == item.Exit) {
				remove = true
			}
		}
		for _, step := range plan.Routes {
			if step.Spec == nil && job.Node == step.Node && job.Instance == step.ID && (job.Action == "route" || job.Action == "route-remove") {
				remove = true
			}
		}
		if job.Route != nil && len(withoutCandidates(job.Route.Candidates, ids)) != len(job.Route.Candidates) {
			remove = true
		}
		if remove {
			delete(c.jobs, id)
		}
	}
}

func (c *Controller) jobProtected(id string) bool {
	for _, t := range c.tunnels {
		if t.CurrentJob == id {
			return true
		}
	}
	for _, group := range c.entryGroups {
		for _, job := range group.Jobs {
			if job == id {
				return true
			}
		}
	}
	for _, service := range c.services {
		for _, port := range service.Ports {
			if port.RouteJob == id {
				return true
			}
		}
	}
	for _, plan := range c.removals {
		for _, step := range plan.Routes {
			if step.Job == id {
				return true
			}
		}
	}
	return false
}

func (c *Controller) removeJobHistory(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := r.PathValue("id")
	job, ok := c.jobs[id]
	if !ok {
		http.Error(w, "operation unavailable", 404)
		return
	}
	if job.State == "pending" || c.jobProtected(id) {
		http.Error(w, "operation is required by an active deployment or removal", 409)
		return
	}
	delete(c.jobs, id)
	if err := c.saveJobs(); err != nil {
		c.jobs[id] = job
		http.Error(w, "could not remove operation", 500)
		return
	}
	respond(w, map[string]string{"id": id})
}

func (c *Controller) reconcileEntryGroupRemovals() error {
	for id, group := range c.entryGroups {
		if !group.Removing {
			continue
		}
		done := true
		for _, node := range group.Members {
			if !c.routeRemovalAcknowledged(RemovalRoute{Node: node, ID: id, Job: group.Jobs[node]}) {
				done = false
				break
			}
		}
		if !done {
			continue
		}
		delete(c.entryGroups, id)
		oldJobs := maps.Clone(c.jobs)
		for jobID, job := range c.jobs {
			if group.hasMember(job.Node) && job.Instance == id && job.State != "pending" && (job.Action == "route" || job.Action == "route-remove") && !c.jobProtected(jobID) {
				delete(c.jobs, jobID)
			}
		}
		if err := c.saveJobs(); err != nil {
			c.entryGroups[id] = group
			c.jobs = oldJobs
			return err
		}
	}
	return nil
}

func (c *Controller) removalPortReserved(node string, port int) bool {
	for _, plan := range c.removals {
		for _, step := range plan.Routes {
			if step.Node == node {
				_, p, _ := splitEndpoint(step.Listen)
				if p == port {
					return true
				}
			}
		}
	}
	return false
}
