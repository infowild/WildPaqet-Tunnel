package control

import (
	"fmt"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

type ServiceMapping struct {
	Port     int    `json:"port"`
	Target   string `json:"target"`
	Protocol string `json:"protocol"`
}

type ServiceRequest struct {
	ID              string            `json:"id"`
	Entry           string            `json:"entry"`
	Exits           []string          `json:"exits"`
	Engine          Engine            `json:"engine"`
	Carrier         string            `json:"carrier"`
	Direction       string            `json:"direction,omitempty"`
	TLSMode         string            `json:"tls_mode,omitempty"`
	Certificate     string            `json:"certificate,omitempty"`
	KeyFile         string            `json:"key_file,omitempty"`
	CAFile          string            `json:"ca_file,omitempty"`
	TLSAddresses    map[string]string `json:"tls_addresses,omitempty"`
	Pool            int               `json:"pool"`
	TunnelPort      int               `json:"tunnel_port"`
	ListenHost      string            `json:"listen_host"`
	Policy          Policy            `json:"policy"`
	Optimize        bool              `json:"optimize"`
	IntervalSeconds int               `json:"interval_seconds"`
	Mappings        []ServiceMapping  `json:"mappings"`
}

type ServicePortPlan struct {
	Route            RouteSpec `json:"route"`
	Target           string    `json:"target"`
	SourceRoute      string    `json:"source_route,omitempty"`
	State            string    `json:"state"`
	RouteJob         string    `json:"route_job,omitempty"`
	Error            string    `json:"error,omitempty"`
	AttachingStandby bool      `json:"attaching_standby,omitempty"`
}

type ServicePlan struct {
	ID      string            `json:"id"`
	Entry   string            `json:"entry"`
	Exits   []string          `json:"exits"`
	Ports   []ServicePortPlan `json:"ports"`
	Primary string            `json:"primary,omitempty"`
}

func (c *Controller) standbyOwnsRoute(node, id string) bool {
	for _, service := range c.services {
		if service.Primary == "" || service.Entry != node {
			continue
		}
		for _, port := range service.Ports {
			if port.Route.ID == id {
				return true
			}
		}
	}
	return false
}

func (c *Controller) routeIDs(node string) map[string]bool {
	ids := make(map[string]bool)
	for _, route := range c.nodes[node].Routes {
		ids[route.ID] = true
	}
	for _, job := range c.jobs {
		if job.Node == node && job.State == "pending" && job.Route != nil {
			ids[job.Route.ID] = true
		}
	}
	for _, service := range c.services {
		if service.Entry == node {
			for _, mapping := range service.Ports {
				ids[mapping.Route.ID] = true
			}
		}
	}
	return ids
}

func (c *Controller) createService(w http.ResponseWriter, r *http.Request) {
	var req ServiceRequest
	if !decode(w, r, &req) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	plan, status, err := c.planService(req)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	respond(w, plan)
}

// planService reserves all requested listeners and creates the native pairs in
// one controller transaction. No partially accepted batch can escape on error.
func (c *Controller) planService(req ServiceRequest) (ServicePlan, int, error) {
	if !validID(req.ID) || len(req.ID) > 40 || !validID(req.Entry) || len(req.Exits) < 1 || len(req.Exits) > 8 || len(req.Mappings) < 1 || len(req.Mappings) > 16 {
		return ServicePlan{}, 400, fmt.Errorf("choose a service name, one entry, up to eight exits and up to sixteen ports")
	}
	if _, exists := c.services[req.ID]; exists {
		return ServicePlan{}, 409, fmt.Errorf("service ID already exists")
	}
	if req.ListenHost == "" {
		req.ListenHost = "0.0.0.0"
	}
	if net.ParseIP(req.ListenHost).To4() == nil || req.TunnelPort < 1 || req.TunnelPort > 65535-len(req.Exits)*len(req.Mappings)+1 {
		return ServicePlan{}, 400, fmt.Errorf("invalid IPv4 listener or tunnel port range")
	}
	if req.Policy == "" {
		req.Policy = Balanced
	}
	if req.IntervalSeconds == 0 {
		req.IntervalSeconds = 60
	}
	seen := map[string]bool{req.Entry: true}
	for _, exit := range req.Exits {
		if !validID(exit) || seen[exit] {
			return ServicePlan{}, 400, fmt.Errorf("exit locations must be distinct from each other and the entry")
		}
		seen[exit] = true
	}
	reverse := (TunnelRequest{Engine: req.Engine, Direction: req.Direction}).reverse()
	if err := validateCustomTLSAddresses(req.TLSMode, req.TLSAddresses, req.Entry, req.Exits, reverse); err != nil {
		return ServicePlan{}, 400, err
	}
	plan := ServicePlan{ID: req.ID, Entry: req.Entry, Exits: req.Exits, Ports: make([]ServicePortPlan, 0, len(req.Mappings))}
	routes := c.routeIDs(req.Entry)
	if len(routes)+len(req.Mappings) > 128 {
		return ServicePlan{}, 409, fmt.Errorf("entry does not have enough service route capacity")
	}
	used := c.reservedAndBoundPorts()
	ports := make(map[int]bool)
	for _, mapping := range req.Mappings {
		if mapping.Port < 1 || mapping.Port > 65535 {
			return ServicePlan{}, 400, fmt.Errorf("invalid public service port %d", mapping.Port)
		}
		if ports[mapping.Port] {
			return ServicePlan{}, 409, fmt.Errorf("public service port %d appears more than once in this request", mapping.Port)
		}
		if used[req.Entry][mapping.Port] {
			return ServicePlan{}, 409, c.servicePortConflict(req.Entry, mapping.Port)
		}
		if _, _, err := splitEndpoint(mapping.Target); err != nil {
			return ServicePlan{}, 400, fmt.Errorf("each service requires a valid destination endpoint")
		}
		if mapping.Protocol == "" {
			mapping.Protocol = "tcp"
		}
		ports[mapping.Port] = true
		routeID := fmt.Sprintf("%s-p%d", req.ID, mapping.Port)
		if routes[routeID] {
			return ServicePlan{}, 409, fmt.Errorf("route ID already in use")
		}
		plan.Ports = append(plan.Ports, ServicePortPlan{Target: mapping.Target, State: "provisioning", Route: RouteSpec{ID: routeID, Node: req.Entry, Listen: net.JoinHostPort(req.ListenHost, strconv.Itoa(mapping.Port)), Protocol: mapping.Protocol, Policy: req.Policy, Optimize: req.Optimize, IntervalSeconds: req.IntervalSeconds}})
	}
	c.services[plan.ID] = plan
	created := []Tunnel{}
	committed := false
	defer func() {
		if !committed {
			delete(c.services, plan.ID)
			for _, tunnel := range created {
				delete(c.tunnels, tunnel.ID)
				delete(c.jobs, tunnel.CurrentJob)
			}
		}
	}()
	for index := range plan.Ports {
		mapping := &plan.Ports[index]
		for location, exit := range req.Exits {
			identifier := fmt.Sprintf("%s-x%d", mapping.Route.ID, location+1)
			listener := exit
			if reverse {
				listener = req.Entry
			}
			tunnel, job, status, err := c.planTunnel(TunnelRequest{ID: identifier, Entry: req.Entry, Exit: exit, Engine: req.Engine, Carrier: req.Carrier, Direction: req.Direction, TLSMode: req.TLSMode, Certificate: req.Certificate, KeyFile: req.KeyFile, CAFile: req.CAFile, DialHost: req.TLSAddresses[listener], Pool: req.Pool, TunnelPort: req.TunnelPort + index*len(req.Exits) + location, Target: mapping.Target, Protocol: mapping.Route.Protocol, AutoSetup: true})
			if err != nil {
				return ServicePlan{}, status, fmt.Errorf("%s: %w", identifier, err)
			}
			c.tunnels[tunnel.ID], c.jobs[job.ID] = tunnel, job
			created = append(created, tunnel)
			mapping.Route.Candidates = append(mapping.Route.Candidates, RouteCandidate{Instance: tunnel.ID, Address: tunnel.Forward})
		}
		if err := mapping.Route.Validate(); err != nil {
			return ServicePlan{}, 400, err
		}
	}
	c.services[plan.ID] = plan
	if err := c.saveJobs(); err != nil {
		return ServicePlan{}, 500, fmt.Errorf("could not persist service plan")
	}
	committed = true
	return plan, 200, nil
}

func (c *Controller) servicePortConflict(node string, port int) error {
	for _, plan := range c.removals {
		for _, route := range plan.Routes {
			_, reserved, _ := splitEndpoint(route.Listen)
			if route.Node == node && reserved == port {
				return fmt.Errorf("public service port %d on %s is reserved by deletion of %s (%s); check Operations for cleanup status", port, node, plan.Target, plan.State)
			}
		}
	}
	for _, service := range c.services {
		if service.Entry != node {
			continue
		}
		for _, mapping := range service.Ports {
			_, reserved, _ := splitEndpoint(mapping.Route.Listen)
			if reserved == port {
				return fmt.Errorf("public service port %d on %s belongs to service %s (%s)", port, node, service.ID, mapping.State)
			}
		}
	}
	for _, route := range c.nodes[node].Routes {
		if route.Spec == nil {
			continue
		}
		_, reserved, _ := splitEndpoint(route.Spec.Listen)
		if reserved == port {
			return fmt.Errorf("public service port %d on %s belongs to listener %s", port, node, route.ID)
		}
	}
	return fmt.Errorf("public service port %d is already reserved on %s", port, node)
}

// Called while processing authenticated Agent reports. Each port is published
// only when its candidate deployments finish; unavailable locations stay visible
// and a verified subset can carry traffic. The operation survives restarts.
func (c *Controller) reconcileServices() error {
	for id, plan := range c.services {
		if node, ok := c.nodes[plan.Entry]; !ok || node.LastSeen.IsZero() || time.Since(node.LastSeen) >= time.Minute {
			continue
		}
		for index, mapping := range plan.Ports {
			if mapping.State != "provisioning" || c.mappingRemoving(id, mapping.Route.ID) {
				continue
			}
			live := c.reportedRoute(plan.Entry, mapping.Route.ID)
			if mapping.AttachingStandby && live.Spec == nil {
				continue
			}
			var verified []RouteCandidate
			var failed []string
			waiting := false
			for _, candidate := range mapping.Route.Candidates {
				tunnel := c.tunnels[candidate.Instance]
				if tunnel.State == "active" && tunnel.CurrentJob == "" {
					verified = append(verified, candidate)
				} else if tunnel.CurrentJob != "" {
					waiting = true
				} else if tunnel.ID == "" {
					failed = append(failed, candidate.Instance+": tunnel is missing")
				} else {
					reason := tunnel.Error
					if reason == "" {
						reason = "tunnel state " + tunnel.State
					}
					failed = append(failed, tunnel.Exit+" ("+candidate.Instance+"): "+reason)
				}
			}
			if waiting {
				continue
			}
			old := mapping
			var job Job
			if plan.Primary != "" && len(verified) != len(mapping.Route.Candidates) {
				mapping.State, mapping.Error = "failed", "Standby requires all of the source locations to complete verification"
			} else if len(verified) == 0 {
				mapping.State, mapping.Error = "failed", "No candidate completed end-to-end verification"
			} else {
				spec := mapping.Route
				spec.Candidates = verified
				if live.Spec != nil && hasStandbyPaths(mapping.Route.Candidates) {
					spec = *live.Spec
					if mapping.AttachingStandby {
						verified = slices.DeleteFunc(verified, func(candidate RouteCandidate) bool { return !candidate.Standby })
					}
					spec.Candidates = mergeRouteCandidates(live.Spec.Candidates, verified)
					if len(failed) != 0 && slices.Equal(spec.Candidates, live.Spec.Candidates) {
						mapping.State, mapping.Error = "failed", "No additional path completed end-to-end verification"
					}
				}
				var err error
				if mapping.State != "failed" {
					job, _, err = c.planRoute(spec)
					if err != nil {
						mapping.State, mapping.Error = "failed", err.Error()
					} else {
						mapping.State, mapping.RouteJob = "publishing", job.ID
						mapping.AttachingStandby = false
						c.jobs[job.ID] = job
					}
				}
			}
			if mapping.State == "failed" && len(failed) > 0 {
				mapping.Error = boundedDiagnostic(mapping.Error+"; "+strings.Join(failed, "; "), 4096)
			}
			plan.Ports[index] = mapping
			c.services[id] = plan
			if err := c.saveJobs(); err != nil {
				plan.Ports[index] = old
				c.services[id] = plan
				if job.ID != "" {
					delete(c.jobs, job.ID)
				}
				return err
			}
		}
	}
	return nil
}

func (c *Controller) listServices(w http.ResponseWriter, _ *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	result := make([]ServicePlan, 0, len(c.services))
	for _, plan := range c.services {
		result = append(result, plan)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	respond(w, result)
}
