package control

import (
	"fmt"
	"net/http"
	"slices"
)

type serviceBackupRequest struct {
	Engine       Engine            `json:"engine"`
	Carrier      string            `json:"carrier"`
	Direction    string            `json:"direction,omitempty"`
	TLSMode      string            `json:"tls_mode,omitempty"`
	Certificate  string            `json:"certificate,omitempty"`
	KeyFile      string            `json:"key_file,omitempty"`
	CAFile       string            `json:"ca_file,omitempty"`
	TLSAddresses map[string]string `json:"tls_addresses,omitempty"`
	Pool         int               `json:"pool"`
	Exit         string            `json:"exit,omitempty"`
	Port         int               `json:"port,omitempty"`
	AutoFailover bool              `json:"auto_failover,omitempty"`
}

func (c *Controller) addServiceBackup(w http.ResponseWriter, r *http.Request) {
	var req serviceBackupRequest
	if !decode(w, r, &req) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	plan, status, err := c.planServiceBackup(r.PathValue("id"), req)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	respond(w, plan)
}

func (c *Controller) planServiceBackup(id string, req serviceBackupRequest) (ServicePlan, int, error) {
	original, ok := c.services[id]
	if !ok {
		return ServicePlan{}, 404, fmt.Errorf("unknown service")
	}
	if original.Primary != "" {
		return ServicePlan{}, 409, fmt.Errorf("select a service on the primary entry")
	}
	entry := c.nodes[original.Entry]
	if !entry.RouteStandby || (!req.AutoFailover && !entry.RouteAutomation) {
		return ServicePlan{}, 409, fmt.Errorf("update the entry agent and wait for it to report standby tunnel support")
	}
	exits := original.Exits
	if req.Exit != "" {
		if !slices.Contains(exits, req.Exit) {
			return ServicePlan{}, 400, fmt.Errorf("select an exit belonging to the service")
		}
		exits = []string{req.Exit}
	}
	reverse := (TunnelRequest{Engine: req.Engine, Direction: req.Direction}).reverse()
	if err := validateCustomTLSAddresses(req.TLSMode, req.TLSAddresses, original.Entry, exits, reverse); err != nil {
		return ServicePlan{}, 400, err
	}
	plan := original
	plan.Ports = slices.Clone(original.Ports)
	used := c.reservedAndBoundPorts()
	var created []Tunnel
	committed := false
	defer func() {
		if !committed {
			c.services[id] = original
			for _, tunnel := range created {
				delete(c.tunnels, tunnel.ID)
				delete(c.jobs, tunnel.CurrentJob)
			}
		}
	}()
	for index, mapping := range plan.Ports {
		_, port, _ := splitEndpoint(mapping.Route.Listen)
		if req.Port != 0 && req.Port != port {
			continue
		}
		live := c.reportedRoute(plan.Entry, mapping.Route.ID)
		if mapping.State == "provisioning" || c.mappingRemoving(id, mapping.Route.ID) || !c.stableRoute(plan.Entry, mapping.Route.ID) ||
			c.jobs[mapping.RouteJob].State == "pending" ||
			live.Spec == nil || live.Spec.Listen != mapping.Route.Listen ||
			routeProtocol(*live.Spec) != routeProtocol(mapping.Route) {
			return ServicePlan{}, 409, fmt.Errorf("public port %d needs a published listener with no deployment or deletion in progress", port)
		}
		mapping.Route.Candidates = slices.Clone(mapping.Route.Candidates)
		for _, exit := range exits {
			spec := TunnelRequest{Entry: plan.Entry, Exit: exit, Engine: req.Engine, Carrier: req.Carrier,
				Direction: req.Direction, TLSMode: req.TLSMode, Certificate: req.Certificate, KeyFile: req.KeyFile,
				CAFile: req.CAFile, Pool: req.Pool, Target: mapping.Target, Protocol: mapping.Route.Protocol, AutoSetup: true}
			for _, candidate := range mapping.Route.Candidates {
				old := c.tunnels[candidate.Instance]
				if candidate.Standby && old.Exit == exit && old.Engine == spec.Engine && old.Carrier == spec.Carrier &&
					old.Settings != nil && old.Settings.reverse() == spec.reverse() {
					return ServicePlan{}, 409, fmt.Errorf("port %d already has this standby on %s; use the service retry action if it failed", port, exit)
				}
			}
			listener := exit
			if reverse {
				listener = plan.Entry
			}
			spec.DialHost = req.TLSAddresses[listener]
			spec.TunnelPort = standbyNativePort(used[listener], 7100, 0, 0)
			if spec.TunnelPort == 0 {
				return ServicePlan{}, 409, fmt.Errorf("no spare native port on %s", listener)
			}
			for suffix := 1; ; suffix++ {
				spec.ID = fmt.Sprintf("%s-s%d", mapping.Route.ID, suffix)
				if _, exists := c.tunnels[spec.ID]; !exists {
					break
				}
			}
			tunnel, job, status, err := c.planTunnelWithPorts(spec, used)
			if err != nil {
				return ServicePlan{}, status, fmt.Errorf("port %d via %s: %w", port, exit, err)
			}
			c.tunnels[tunnel.ID], c.jobs[job.ID] = tunnel, job
			created = append(created, tunnel)
			mapping.Route.Candidates = append(mapping.Route.Candidates, RouteCandidate{Instance: tunnel.ID, Address: tunnel.Forward, Standby: true, StandbyDisabled: !req.AutoFailover})
		}
		combined := *live.Spec
		combined.Candidates = mergeRouteCandidates(live.Spec.Candidates, mapping.Route.Candidates)
		if err := combined.Validate(); err != nil {
			return ServicePlan{}, 409, fmt.Errorf("port %d: %w", port, err)
		}
		mapping.State, mapping.RouteJob, mapping.Error, mapping.AttachingStandby = "provisioning", "", "", true
		plan.Ports[index] = mapping
	}
	if len(created) == 0 {
		return ServicePlan{}, 404, fmt.Errorf("no matching public service port")
	}
	c.services[id] = plan
	if err := c.saveJobs(); err != nil {
		return ServicePlan{}, 500, fmt.Errorf("could not persist standby tunnel plan")
	}
	committed = true
	return plan, 200, nil
}

func mergeRouteCandidates(current, additions []RouteCandidate) []RouteCandidate {
	merged := slices.Clone(current)
	for _, candidate := range additions {
		index := slices.IndexFunc(merged, func(existing RouteCandidate) bool { return existing.Instance == candidate.Instance })
		if index >= 0 {
			merged[index] = candidate
		} else {
			merged = append(merged, candidate)
		}
	}
	return merged
}

func hasStandbyPaths(candidates []RouteCandidate) bool {
	return slices.ContainsFunc(candidates, func(candidate RouteCandidate) bool { return candidate.Standby })
}
