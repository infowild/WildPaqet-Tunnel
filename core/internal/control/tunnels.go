package control

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"time"
)

type Tunnel struct {
	ID              string         `json:"id"`
	Entry           string         `json:"entry"`
	Exit            string         `json:"exit"`
	Engine          Engine         `json:"engine"`
	Carrier         string         `json:"carrier"`
	Forward         string         `json:"forward"`
	Target          string         `json:"target"`
	Protocol        string         `json:"protocol"`
	State           string         `json:"state"`
	Error           string         `json:"error,omitempty"`
	CurrentJob      string         `json:"current_job,omitempty"`
	EntryDeployment *Deployment    `json:"entry_deployment,omitempty"`
	Settings        *TunnelRequest `json:"settings,omitempty"`
	EditSettings    *TunnelRequest `json:"edit_settings,omitempty"`
	TrialSpec       *RouteSpec     `json:"trial_spec,omitempty"`
	Advanced        bool           `json:"advanced"`
	Deleting        bool           `json:"deleting,omitempty"`
}

func (c *Controller) newJob(node, instance, action, parent string, spec *Deployment) (Job, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Job{}, err
	}
	job := Job{ID: hex.EncodeToString(id[:]), Node: node, Instance: instance, Action: action, State: "pending", Parent: parent, Deployment: spec, CreatedAt: time.Now().UTC()}
	return job, nil
}

func (c *Controller) createTunnel(w http.ResponseWriter, r *http.Request) {
	var req TunnelRequest
	if !decode(w, r, &req) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	t, job, status, err := c.planTunnel(req)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	c.tunnels[t.ID] = t
	c.jobs[job.ID] = job
	if err := c.saveJobs(); err != nil {
		delete(c.tunnels, t.ID)
		delete(c.jobs, job.ID)
		http.Error(w, "could not persist tunnel", 500)
		return
	}
	t.EntryDeployment = nil
	respond(w, t)
}

// planTunnel validates a prospective native pair without persisting state.
// The caller holds the controller lock and reserves the result before another
// pair is planned, so a service batch can commit all its work atomically.
func (c *Controller) planTunnel(req TunnelRequest) (Tunnel, Job, int, error) {
	return c.planTunnelWithPorts(req, nil)
}

func (c *Controller) planTunnelWithPorts(req TunnelRequest, used map[string]map[int]bool) (Tunnel, Job, int, error) {
	if req.AutoSetup {
		var err error
		if used == nil {
			used = c.reservedAndBoundPorts()
		}
		req, err = c.managedTunnelRequestWithPorts(req, used)
		if err != nil {
			return Tunnel{}, Job{}, 400, err
		}
	}
	var trialSpec *RouteSpec
	if req.TrialRoute != "" || req.TrialBaseline != "" {
		var err error
		req, trialSpec, err = c.preparePoolTrial(req)
		if err != nil {
			return Tunnel{}, Job{}, 400, err
		}
	}
	entry, exit, err := RenderPair(req)
	if err != nil {
		return Tunnel{}, Job{}, 400, err
	}
	if _, ok := c.tunnels[req.ID]; ok {
		return Tunnel{}, Job{}, 409, fmt.Errorf("tunnel ID already exists; use a new revision ID")
	}
	for _, id := range []string{req.Entry, req.Exit} {
		node, ok := c.nodes[id]
		if !ok || node.LastSeen.IsZero() || time.Since(node.LastSeen) >= time.Minute {
			return Tunnel{}, Job{}, 409, fmt.Errorf("node unavailable: %s", id)
		}
		supports := false
		for _, engine := range node.Engines {
			if engine == req.Engine {
				supports = true
			}
		}
		if !supports {
			return Tunnel{}, Job{}, 409, fmt.Errorf("node %s does not advertise this managed engine", id)
		}
		instances := make(map[string]bool)
		for _, instance := range node.Instances {
			if instance.ID == req.ID {
				return Tunnel{}, Job{}, 409, fmt.Errorf("instance ID already in use")
			}
			instances[instance.ID] = true
		}
		for _, tunnel := range c.tunnels {
			if tunnel.State != "removed" && (tunnel.Entry == id || tunnel.Exit == id) {
				instances[tunnel.ID] = true
			}
		}
		if len(instances) >= 256 {
			return Tunnel{}, Job{}, 409, fmt.Errorf("node %s has reached its managed instance limit", id)
		}
	}
	job, err := c.newJob(req.Exit, req.ID, "deploy", req.ID, &exit)
	if err != nil {
		return Tunnel{}, Job{}, 500, fmt.Errorf("cannot allocate job")
	}
	public := req
	public.ProbeToken, public.EntryConfig, public.ExitConfig = "", "", ""
	t := Tunnel{ID: req.ID, Entry: req.Entry, Exit: req.Exit, Engine: req.Engine, Carrier: req.Carrier, Forward: req.EntryForward, Target: req.Target, Protocol: req.Protocol, State: "deploying_exit", CurrentJob: job.ID, EntryDeployment: &entry, Settings: &public, TrialSpec: trialSpec, Advanced: req.EntryConfig != ""}
	return t, job, 200, nil
}

func (c *Controller) listTunnels(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	result := make([]Tunnel, 0, len(c.tunnels))
	for _, t := range c.tunnels {
		t.EntryDeployment = nil
		t.Deleting = c.tunnelRemoving(t.ID)
		result = append(result, t)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	respond(w, result)
}

func (c *Controller) createRoute(w http.ResponseWriter, r *http.Request) {
	var spec RouteSpec
	if !decode(w, r, &spec) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.standbyOwnsRoute(spec.Node, spec.ID) {
		http.Error(w, "this listener is managed by the standby plan; check its deployment in Failover & HA", http.StatusConflict)
		return
	}
	var serviceID string
	var servicePort int
	var oldService ServicePlan
	for id, service := range c.services {
		for index, mapping := range service.Ports {
			if service.Entry != spec.Node || mapping.Route.ID != spec.ID {
				continue
			}
			if mapping.State == "provisioning" {
				if hasStandbyPaths(mapping.Route.Candidates) {
					http.Error(w, "standby tunnel deployment is in progress", 409)
					return
				}
				if spec.Listen != mapping.Route.Listen || spec.Protocol != mapping.Route.Protocol {
					http.Error(w, "use the requested service listener and protocol to publish available locations", 409)
					return
				}
				serviceID, servicePort, oldService = id, index, service
			}
		}
	}
	job, status, err := c.planRoute(spec)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	c.jobs[job.ID] = job
	if serviceID != "" {
		updated := oldService
		updated.Ports = append([]ServicePortPlan(nil), oldService.Ports...)
		updated.Ports[servicePort].State = "publishing"
		updated.Ports[servicePort].RouteJob = job.ID
		c.services[serviceID] = updated
	}
	if err := c.saveJobs(); err != nil {
		delete(c.jobs, job.ID)
		if serviceID != "" {
			c.services[serviceID] = oldService
		}
		http.Error(w, "could not persist route", 500)
		return
	}
	respond(w, job)
}

// planRoute validates and allocates a job without mutating shared state. This
// lets an entry group queue all of its members in the same transaction.
func (c *Controller) planRoute(spec RouteSpec) (Job, int, error) {
	return c.planRouteUpdate(spec, false)
}

func (c *Controller) planRouteUpdate(spec RouteSpec, retainPublished bool) (Job, int, error) {
	if c.routeRemoving(spec.Node, spec.ID) {
		return Job{}, 409, fmt.Errorf("route deletion is in progress")
	}
	if spec.Protocol == "" {
		spec.Protocol = "tcp"
	}
	ids := c.routeIDs(spec.Node)
	if !ids[spec.ID] && len(ids) >= 128 {
		return Job{}, 409, fmt.Errorf("entry has reached its service route limit")
	}
	if _, port, err := splitEndpoint(spec.Listen); err == nil {
		for _, reserved := range c.profiles[spec.Node].ReservedPorts {
			if port == reserved {
				return Job{}, 409, fmt.Errorf("listener port is reserved for server management or certificate renewal")
			}
		}
		for _, service := range c.services {
			for _, mapping := range service.Ports {
				_, reserved, _ := splitEndpoint(mapping.Route.Listen)
				if service.Entry == spec.Node && reserved == port && (mapping.Route.ID != spec.ID || c.mappingRemoving(service.ID, mapping.Route.ID)) {
					return Job{}, 409, fmt.Errorf("listener port is reserved by a service")
				}
			}
		}
		if c.removalPortReserved(spec.Node, port) {
			return Job{}, 409, fmt.Errorf("listener port has a deletion in progress")
		}
	}
	for _, t := range c.tunnels {
		if t.TrialSpec != nil && t.TrialSpec.Node == spec.Node && t.TrialSpec.ID == spec.ID && t.CurrentJob != "" {
			return Job{}, 409, fmt.Errorf("pool trial is being provisioned")
		}
	}
	node, ok := c.nodes[spec.Node]
	if !ok || node.LastSeen.IsZero() || time.Since(node.LastSeen) >= time.Minute {
		return Job{}, 409, fmt.Errorf("node unavailable")
	}
	var owned RouteSpec
	live := c.reportedRoute(spec.Node, spec.ID).Spec
	for _, service := range c.services {
		if service.Entry != spec.Node {
			continue
		}
		for _, mapping := range service.Ports {
			if mapping.Route.ID == spec.ID {
				owned = mapping.Route
			}
		}
	}
	if owned.ID != "" {
		spec.EntryStandbyDisabled = owned.EntryStandbyDisabled
	}
	if spec.EntryStandbyDisabled && !node.RouteAutomation {
		return Job{}, 409, fmt.Errorf("update the entry Agent to control automatic server failover")
	}
	for index, candidate := range spec.Candidates {
		if c.tunnelRemoving(candidate.Instance) {
			return Job{}, 409, fmt.Errorf("candidate deletion is in progress")
		}
		t, ok := c.tunnels[candidate.Instance]
		compatible := t.Protocol == "both" || ((spec.Protocol == "" || spec.Protocol == "tcp") && t.Protocol == "tcp") || (spec.Protocol == "udp" && t.Protocol == "udp")
		retained := retainPublished && live != nil && t.State != "removed" && t.State != "unmanaged" &&
			slices.ContainsFunc(live.Candidates, func(old RouteCandidate) bool {
				return old.Instance == candidate.Instance && old.Address == t.Forward
			})
		if !ok || t.Entry != spec.Node || (t.State != "active" && !retained) || !compatible {
			return Job{}, 409, fmt.Errorf("candidate is not a verified tunnel on this entry node")
		}
		spec.Candidates[index].Address = t.Forward
		spec.Candidates[index].Standby = candidate.Standby || owned.isStandby(candidate.Instance) ||
			(live != nil && live.isStandby(candidate.Instance))
		if owned.isStandby(candidate.Instance) {
			spec.Candidates[index].StandbyDisabled = !owned.automaticCandidate(candidate.Instance)
		} else if live != nil && live.isStandby(candidate.Instance) {
			spec.Candidates[index].StandbyDisabled = !live.automaticCandidate(candidate.Instance)
		}
		if spec.Candidates[index].Standby && !node.RouteStandby {
			return Job{}, 409, fmt.Errorf("entry agent does not support standby tunnels")
		}
		if spec.Candidates[index].StandbyDisabled && !node.RouteAutomation {
			return Job{}, 409, fmt.Errorf("update the entry Agent to control automatic tunnel failover")
		}
	}
	if err := spec.Validate(); err != nil {
		return Job{}, 400, err
	}
	for _, group := range c.entryGroups {
		if group.ID == spec.ID && (group.Listen != spec.Listen || group.Protocol != spec.Protocol || !group.hasMember(spec.Node)) {
			return Job{}, 409, fmt.Errorf("route conflicts with an entry group")
		}
	}
	for _, j := range c.jobs {
		if (j.Action == "route" || j.Action == "route-remove") && j.Node == spec.Node && j.Instance == spec.ID && j.State == "pending" {
			return Job{}, 409, fmt.Errorf("route operation already pending")
		}
	}
	job, err := c.newJob(spec.Node, spec.ID, "route", "", nil)
	if err != nil {
		return Job{}, 500, fmt.Errorf("cannot allocate route job")
	}
	job.Route = &spec
	return job, 200, nil
}

func (c *Controller) removeRoute(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Node string `json:"node"`
	}
	if !decode(w, r, &request) {
		return
	}
	id := r.PathValue("id")
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.routeRemoving(request.Node, id) {
		http.Error(w, "route deletion is in progress", 409)
		return
	}
	if group, ok := c.entryGroups[id]; ok && group.hasMember(request.Node) {
		http.Error(w, "delete the redundant entry group to remove its listeners", 409)
		return
	}
	for _, service := range c.services {
		if service.Entry != request.Node {
			continue
		}
		for _, mapping := range service.Ports {
			if mapping.Route.ID == id {
				_, port, _ := splitEndpoint(mapping.Route.Listen)
				plan, status, err := c.beginRemoval("service", service.ID, port)
				if err != nil {
					http.Error(w, err.Error(), status)
					return
				}
				respond(w, plan)
				return
			}
		}
	}
	for _, t := range c.tunnels {
		if t.TrialSpec != nil && t.TrialSpec.Node == request.Node && t.TrialSpec.ID == id && t.CurrentJob != "" {
			http.Error(w, "pool trial is being provisioned", 409)
			return
		}
	}
	node, ok := c.nodes[request.Node]
	if !ok || time.Since(node.LastSeen) >= time.Minute {
		http.Error(w, "node unavailable", 409)
		return
	}
	found := false
	for _, route := range node.Routes {
		if route.ID == id {
			found = true
		}
	}
	if !found {
		http.Error(w, "route unavailable", 404)
		return
	}
	for _, job := range c.jobs {
		if job.Node == request.Node && job.Instance == id && job.State == "pending" {
			http.Error(w, "route operation pending", 409)
			return
		}
	}
	job, err := c.newJob(request.Node, id, "route-remove", "", nil)
	if err != nil {
		http.Error(w, "cannot allocate job", 500)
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

func (c *Controller) tunnelAction(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Action string `json:"action"`
	}
	if !decode(w, r, &request) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.tunnels[r.PathValue("id")]
	if !ok {
		http.Error(w, "unknown tunnel", 404)
		return
	}
	if request.Action == "cleanup-peer" {
		c.cleanupUnmanagedPeer(w, t)
		return
	}
	if request.Action == "remove" {
		plan, status, err := c.beginRemoval("tunnel", t.ID, 0)
		if err != nil {
			http.Error(w, err.Error(), status)
			return
		}
		respond(w, plan)
		return
	}
	if c.tunnelRemoving(t.ID) {
		http.Error(w, "tunnel deletion is in progress", 409)
		return
	}
	if t.CurrentJob != "" {
		http.Error(w, "tunnel operation pending", 409)
		return
	}
	old := t
	var node, state string
	switch request.Action {
	case "retry-edit":
		switch t.State {
		case "edit_rollback_failed":
			node, state, request.Action = t.Exit, "editing_rollback_exit", "edit-rollback"
		case "edit_cleanup_failed":
			node, state, request.Action = t.Entry, "editing_commit_entry", "edit-commit"
		default:
			http.Error(w, "no failed edit to retry", 409)
			return
		}
	case "start":
		if t.State != "stopped" {
			http.Error(w, "tunnel is not stopped", 409)
			return
		}
		node, state = t.Exit, "starting_exit"
	case "stop":
		if t.State != "active" && t.State != "stopped" && t.State != "failed" {
			http.Error(w, "invalid tunnel state", 409)
			return
		}
		for _, route := range c.nodes[t.Entry].Routes {
			if route.Spec != nil {
				for _, candidate := range route.Spec.Candidates {
					if candidate.Instance == t.ID {
						http.Error(w, "remove tunnel from failover route first", 409)
						return
					}
				}
			}
		}
		for _, job := range c.jobs {
			if job.Action == "route" && job.State == "pending" && job.Route != nil {
				for _, candidate := range job.Route.Candidates {
					if candidate.Instance == t.ID {
						http.Error(w, "route operation pending", 409)
						return
					}
				}
			}
		}
		node = t.Entry
		state = "stopping_entry"
	default:
		http.Error(w, "unsupported tunnel action", 400)
		return
	}
	job, err := c.newJob(node, t.ID, request.Action, t.ID, nil)
	if err != nil {
		http.Error(w, "cannot allocate job", 500)
		return
	}
	t.State, t.CurrentJob, t.Error = state, job.ID, ""
	c.tunnels[t.ID] = t
	c.jobs[job.ID] = job
	if err := c.saveJobs(); err != nil {
		delete(c.jobs, job.ID)
		c.tunnels[t.ID] = old
		http.Error(w, "could not persist action", 500)
		return
	}
	respond(w, t)
}

// A direct Agent removal keeps the unmanaged tunnel record and the revoked
// node reservation until the installer confirms the remote cleanup.
func (c *Controller) cleanupUnmanagedPeer(w http.ResponseWriter, t Tunnel) {
	revoked := t.Entry
	if !c.revoked[revoked] {
		revoked = t.Exit
	}
	peer, ok := c.unmanagedCleanupPeer(revoked, t)
	if !ok {
		http.Error(w, "wait for a fresh surviving peer report and remove dependent listeners and operations first", 409)
		return
	}
	for _, instance := range c.nodes[peer].Instances {
		if instance.ID != t.ID {
			continue
		}
		if !instance.Managed || instance.Engine != t.Engine {
			http.Error(w, "surviving instance does not match the managed tunnel", 409)
			return
		}
		job, err := c.newJob(peer, t.ID, "remove", t.ID, nil)
		if err != nil {
			http.Error(w, "cannot allocate cleanup job", 500)
			return
		}
		c.jobs[job.ID] = job
		if err := c.saveJobs(); err != nil {
			delete(c.jobs, job.ID)
			http.Error(w, "could not persist cleanup job", 500)
			return
		}
		respond(w, job)
		return
	}
	http.Error(w, "surviving instance is already absent; retry server cleanup", 409)
}

// advanceTunnel is idempotent: each transition references its completed job.
// Rollback removes only the new managed instances, never an existing candidate.
func (c *Controller) advanceTunnel(completed Job) error {
	t, ok := c.tunnels[completed.Parent]
	if !ok || t.CurrentJob != completed.ID || completed.State == "pending" {
		return nil
	}
	if t.EditSettings != nil {
		return c.advanceTunnelEdit(t, completed)
	}
	old := t
	var next Job
	var err error
	switch t.State {
	case "deploying_exit":
		if completed.State == "succeeded" {
			if t.EntryDeployment == nil {
				return fmt.Errorf("missing staged entry deployment")
			}
			next, err = c.newJob(t.Entry, t.ID, "deploy", t.ID, t.EntryDeployment)
			t.State = "deploying_entry"
			t.EntryDeployment = nil
		} else {
			t.State = "rolling_back_exit"
			t.Error = operationFailure("exit deployment failed", completed)
			next, err = c.newJob(t.Exit, t.ID, "remove", t.ID, nil)
		}
	case "deploying_entry":
		if completed.State == "succeeded" {
			next, err = c.newJob(t.Entry, t.ID, "probe", t.ID, nil)
			t.State = "verifying"
		} else {
			t.State = "rolling_back_entry"
			t.Error = operationFailure("entry deployment failed", completed)
			next, err = c.newJob(t.Entry, t.ID, "remove", t.ID, nil)
		}
	case "verifying":
		if completed.State == "succeeded" && completed.Measurement != nil && completed.Measurement.Verified && completed.Measurement.Received == completed.Measurement.Sent {
			if t.TrialSpec != nil {
				next, err = c.newJob(t.Entry, t.TrialSpec.ID, "route", t.ID, nil)
				next.Route = t.TrialSpec
				t.State = "attaching_trial"
			} else {
				t.State = "active"
				t.CurrentJob = ""
			}
		} else {
			t.State = "rolling_back_entry"
			t.Error = operationFailure("end-to-end verification failed", completed)
			next, err = c.newJob(t.Entry, t.ID, "remove", t.ID, nil)
		}
	case "attaching_trial":
		if completed.State == "succeeded" {
			t.State = "active"
			t.CurrentJob = ""
			t.TrialSpec = nil
		} else {
			t.State = "rolling_back_entry"
			t.Error = operationFailure("pool trial route attachment failed", completed)
			next, err = c.newJob(t.Entry, t.ID, "remove", t.ID, nil)
		}
	case "rolling_back_entry":
		if completed.State != "succeeded" {
			t.Error += "; " + operationFailure("entry cleanup failed", completed)
		}
		t.State = "rolling_back_exit"
		next, err = c.newJob(t.Exit, t.ID, "remove", t.ID, nil)
	case "rolling_back_exit":
		if completed.State != "succeeded" {
			t.Error += "; " + operationFailure("exit cleanup failed", completed)
		}
		t.State = "failed"
		t.CurrentJob = ""
		t.EntryDeployment = nil
	case "starting_exit":
		if completed.State == "succeeded" {
			t.State = "starting_entry"
			next, err = c.newJob(t.Entry, t.ID, "start", t.ID, nil)
		} else {
			t.State = "stopping_exit"
			t.Error = operationFailure("exit start failed", completed)
			next, err = c.newJob(t.Exit, t.ID, "stop", t.ID, nil)
		}
	case "starting_entry":
		if completed.State == "succeeded" {
			t.State = "reverifying"
			next, err = c.newJob(t.Entry, t.ID, "probe", t.ID, nil)
		} else {
			t.State = "stopping_entry"
			t.Error = operationFailure("entry start failed", completed)
			next, err = c.newJob(t.Entry, t.ID, "stop", t.ID, nil)
		}
	case "reverifying":
		if completed.State == "succeeded" && completed.Measurement != nil && completed.Measurement.Verified && completed.Measurement.Received == completed.Measurement.Sent {
			t.State = "active"
			t.CurrentJob = ""
		} else {
			t.State = "stopping_entry"
			t.Error = operationFailure("verification after start failed", completed)
			next, err = c.newJob(t.Entry, t.ID, "stop", t.ID, nil)
		}
	case "stopping_entry":
		if completed.State != "succeeded" {
			t.Error += "; " + operationFailure("entry stop failed", completed)
		}
		t.State = "stopping_exit"
		next, err = c.newJob(t.Exit, t.ID, "stop", t.ID, nil)
	case "stopping_exit":
		if completed.State != "succeeded" {
			t.Error += "; " + operationFailure("exit stop failed", completed)
		}
		t.State = "stopped"
		if t.Error != "" {
			t.State = "failed"
		}
		t.CurrentJob = ""
	case "removing_entry":
		if completed.State != "succeeded" {
			t.Error += "; " + operationFailure("entry removal failed", completed)
		}
		t.State = "removing_exit"
		next, err = c.newJob(t.Exit, t.ID, "remove", t.ID, nil)
	case "removing_exit":
		if completed.State != "succeeded" {
			t.Error += "; " + operationFailure("exit removal failed", completed)
		}
		t.State = "removed"
		if t.Error != "" {
			t.State = "failed"
		}
		t.CurrentJob = ""
	default:
		return nil
	}
	if err != nil {
		return err
	}
	if next.ID != "" {
		t.CurrentJob = next.ID
		c.jobs[next.ID] = next
	}
	c.tunnels[t.ID] = t
	if err := c.saveJobs(); err != nil {
		c.tunnels[t.ID] = old
		if next.ID != "" {
			delete(c.jobs, next.ID)
		}
		return err
	}
	return nil
}
