package control

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

type standbyRequest struct {
	ID           string   `json:"id"`
	Primary      string   `json:"primary"`
	Standby      string   `json:"standby"`
	Routes       []string `json:"routes"`
	FirstPort    int      `json:"first_native_port"`
	LastPort     int      `json:"last_native_port"`
	PreviewHash  string   `json:"preview_hash,omitempty"`
	AutoFailover bool     `json:"auto_failover,omitempty"`
}

type standbyPath struct {
	SourceTunnel string `json:"source_tunnel"`
	Tunnel       string `json:"tunnel"`
	Exit         string `json:"exit"`
	Target       string `json:"target"`
	Engine       Engine `json:"engine"`
	Carrier      string `json:"carrier"`
	Direction    string `json:"direction"`
	Listener     string `json:"listener"`
	NativePort   int    `json:"native_port"`
}

type standbyPort struct {
	SourceRoute string        `json:"source_route"`
	Route       string        `json:"route"`
	Port        int           `json:"port"`
	Protocol    string        `json:"protocol"`
	Paths       []standbyPath `json:"paths"`
}

type standbyPreview struct {
	ID          string        `json:"id"`
	Primary     string        `json:"primary"`
	Standby     string        `json:"standby"`
	Ports       []standbyPort `json:"ports"`
	PreviewHash string        `json:"preview_hash"`
}

func (c *Controller) previewStandby(w http.ResponseWriter, r *http.Request) {
	c.handleStandby(w, r, false)
}

func (c *Controller) prepareStandby(w http.ResponseWriter, r *http.Request) {
	c.handleStandby(w, r, true)
}

func (c *Controller) handleStandby(w http.ResponseWriter, r *http.Request, commit bool) {
	var req standbyRequest
	if !decode(w, r, &req) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	preview, code, err := c.planStandby(req, commit)
	if err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	respond(w, preview)
}

func (c *Controller) availableEntry(id string) bool {
	node := c.nodes[id]
	return node.EntryHealth && !node.LastSeen.IsZero() && time.Since(node.LastSeen) < time.Minute && !c.revoked[id]
}

func (c *Controller) reportedRoute(node, id string) RouteStatus {
	for _, route := range c.nodes[node].Routes {
		if route.ID == id {
			return route
		}
	}
	return RouteStatus{}
}

func (c *Controller) stableRoute(node, id string) bool {
	if c.routeRemoving(node, id) {
		return false
	}
	for _, job := range c.jobs {
		if job.Node == node && job.Instance == id && job.State == "pending" && (job.Action == "route" || job.Action == "route-remove") {
			return false
		}
	}
	return true
}

func recentRouteReady(route RouteStatus) bool {
	return route.Ready && route.Spec != nil && !route.HealthCheckedAt.IsZero() && time.Since(route.HealthCheckedAt) < 45*time.Second
}

func routeProtocol(spec RouteSpec) string {
	if spec.Protocol == "" {
		return "tcp"
	}
	return spec.Protocol
}

func standbyNativePort(used map[int]bool, preferred, first, last int) int {
	free := func(start, end int) int {
		for port := start; port <= end; port++ {
			if !used[port] {
				return port
			}
		}
		return 0
	}
	if first != 0 {
		return free(first, last) // Keep explicitly requested ranges working for older clients.
	}
	if preferred > managedLoopbackLast && preferred <= 65535 && !used[preferred] {
		return preferred
	}
	if preferred < 1024 || preferred >= managedLoopbackFirst {
		preferred = 7000
	}
	if port := free(preferred, managedLoopbackFirst-1); port != 0 {
		return port
	}
	if port := free(1024, preferred-1); port != 0 {
		return port
	}
	return free(managedLoopbackLast+1, 65535)
}

// planStandby uses the normal tunnel planner with a separate set of
// reservations. Even a successful preview leaves controller state unchanged.
func (c *Controller) planStandby(req standbyRequest, commit bool) (standbyPreview, int, error) {
	var preview standbyPreview
	if !validID(req.Primary) || !validID(req.Standby) || req.Primary == req.Standby ||
		len(req.Routes) == 0 || len(req.Routes) > 16 {
		return preview, 400, fmt.Errorf("choose two distinct entries and up to sixteen source routes")
	}
	if (req.FirstPort != 0 || req.LastPort != 0) &&
		(req.FirstPort < 1024 || req.LastPort < req.FirstPort || req.LastPort > 65535) {
		return preview, 400, fmt.Errorf("invalid explicit native port range")
	}
	requested := slices.Clone(req.Routes)
	slices.Sort(requested)
	if count := len(requested); len(slices.Compact(requested)) != count {
		return preview, 400, fmt.Errorf("source routes must be distinct")
	}
	if req.ID == "" {
		identity := strings.Join(append([]string{req.Primary, req.Standby}, requested...), "/")
		digest := sha256.Sum256([]byte(identity))
		req.ID = fmt.Sprintf("standby-%x", digest[:8])
	}
	if !validID(req.ID) || len(req.ID) > 40 {
		return preview, 400, fmt.Errorf("invalid standby ID")
	}
	if _, exists := c.services[req.ID]; exists {
		return preview, 409, fmt.Errorf("service or standby ID already exists")
	}
	if !c.availableEntry(req.Primary) || !c.availableEntry(req.Standby) {
		return preview, 409, fmt.Errorf("both entries must be online with local route health enabled")
	}
	routeIDs := c.routeIDs(req.Standby)
	if len(routeIDs)+len(req.Routes) > 128 {
		return preview, 409, fmt.Errorf("standby does not have enough service route capacity")
	}
	used := c.reservedAndBoundPorts()
	sourceRoutes := make([]RouteSpec, 0, len(req.Routes))
	if !req.AutoFailover && !c.nodes[req.Standby].RouteAutomation {
		return preview, 409, fmt.Errorf("update the standby Agent before deploying a standby with automatic failover disabled")
	}
	plan := ServicePlan{ID: req.ID, Entry: req.Standby, Primary: req.Primary}
	for _, id := range requested {
		source := c.reportedRoute(req.Primary, id)
		if !validID(id) || !recentRouteReady(source) || !c.stableRoute(req.Primary, id) {
			return preview, 409, fmt.Errorf("source route %s is missing, changing or has no recent healthy path", id)
		}
		if hasStandbyPaths(source.Spec.Candidates) && !c.nodes[req.Standby].RouteStandby {
			return preview, 409, fmt.Errorf("update the standby entry agent before mirroring route %s with standby tunnels", id)
		}
		if slices.ContainsFunc(source.Spec.Candidates, func(candidate RouteCandidate) bool { return candidate.StandbyDisabled }) &&
			!c.nodes[req.Standby].RouteAutomation {
			return preview, 409, fmt.Errorf("update the standby Agent before mirroring disabled automatic tunnel failover")
		}
		if source.Spec.Node != req.Primary || source.Spec.ID != id || source.Spec.Validate() != nil {
			return preview, 409, fmt.Errorf("source route %s has an invalid published configuration", id)
		}
		host, port, _ := splitEndpoint(source.Spec.Listen)
		if host != "0.0.0.0" {
			return preview, 400, fmt.Errorf("source route %s requires an IPv4 wildcard listener to mirror", id)
		}
		if used[req.Standby][port] {
			return preview, 409, c.servicePortConflict(req.Standby, port)
		}
		routeID := fmt.Sprintf("%s-p%d", req.ID, port)
		if routeIDs[routeID] {
			return preview, 409, fmt.Errorf("standby route ID %s already exists", routeID)
		}
		if used[req.Standby] == nil {
			used[req.Standby] = make(map[int]bool)
		}
		used[req.Standby][port] = true
		for _, service := range c.services {
			for _, mapping := range service.Ports {
				if service.Primary == req.Primary && mapping.SourceRoute == id {
					return preview, 409, fmt.Errorf("source route %s already belongs to standby %s", id, service.ID)
				}
				if service.Entry == req.Primary && mapping.Route.ID == id {
					if service.Primary != "" || len(mapping.Route.Candidates) != len(source.Spec.Candidates) {
						return preview, 409, fmt.Errorf("source route %s must be a primary with all of its planned locations published", id)
					}
					for _, wanted := range mapping.Route.Candidates {
						if !slices.ContainsFunc(source.Spec.Candidates, func(actual RouteCandidate) bool { return actual.Instance == wanted.Instance }) {
							return preview, 409, fmt.Errorf("source route %s is missing a planned location", id)
						}
					}
				}
			}
		}
		spec := *source.Spec
		sourceRoutes = append(sourceRoutes, spec)
		spec.ID, spec.Node, spec.Protocol, spec.Candidates = routeID, req.Standby, routeProtocol(spec), nil
		spec.EntryStandbyDisabled = !req.AutoFailover
		plan.Ports = append(plan.Ports, ServicePortPlan{Route: spec, SourceRoute: id, State: "provisioning"})
	}

	c.services[plan.ID] = plan // Hold the public ports while allocating native and loopback ports.
	var created []Tunnel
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
	preview = standbyPreview{ID: req.ID, Primary: req.Primary, Standby: req.Standby}
	type reviewedPath struct {
		Source  TunnelRequest
		Standby TunnelRequest
	}
	var reviewedPaths []reviewedPath
	for i, source := range sourceRoutes {
		mapping := &plan.Ports[i]
		_, publicPort, _ := splitEndpoint(mapping.Route.Listen)
		port := standbyPort{SourceRoute: source.ID, Route: mapping.Route.ID, Port: publicPort, Protocol: mapping.Route.Protocol}
		for j, candidate := range source.Candidates {
			old := c.tunnels[candidate.Instance]
			settings := old.Settings
			if old.Entry != req.Primary || old.Exit == req.Standby || old.State != "active" || old.CurrentJob != "" ||
				old.Advanced || old.TrialSpec != nil || old.EditSettings != nil || c.tunnelRemoving(old.ID) ||
				settings == nil || !settings.AutoSetup || settings.TLSMode == "custom" || (settings.reverse() && settings.DialHost != "") {
				return preview, 409, fmt.Errorf("source tunnel %s requires a verified generated pair with compatible entry and TLS settings", candidate.Instance)
			}
			listener := old.Exit
			direction := "direct"
			if settings.reverse() {
				listener, direction = req.Standby, "reverse"
			}
			nativePort := standbyNativePort(used[listener], settings.TunnelPort, req.FirstPort, req.LastPort)
			if nativePort == 0 {
				return preview, 409, fmt.Errorf("no spare native port on %s", listener)
			}
			id := fmt.Sprintf("%s-x%d", mapping.Route.ID, j+1)
			req := TunnelRequest{ID: id, Entry: plan.Entry, Exit: old.Exit, Engine: old.Engine, Carrier: old.Carrier,
				Direction: direction, Pool: settings.Pool, TLSMode: settings.TLSMode, DialHost: settings.DialHost,
				TunnelPort: nativePort, Target: old.Target, Protocol: old.Protocol, AutoSetup: true}
			tunnel, job, code, err := c.planTunnelWithPorts(req, used)
			if err != nil {
				return preview, code, fmt.Errorf("standby path for %s via %s: %w", source.ID, old.Exit, err)
			}
			c.tunnels[tunnel.ID], c.jobs[job.ID] = tunnel, job
			created = append(created, tunnel)
			mapping.Route.Candidates = append(mapping.Route.Candidates, RouteCandidate{Instance: id, Address: tunnel.Forward, Standby: candidate.Standby, StandbyDisabled: candidate.StandbyDisabled})
			if !slices.Contains(plan.Exits, tunnel.Exit) {
				plan.Exits = append(plan.Exits, tunnel.Exit)
			}
			if j == 0 {
				mapping.Target = old.Target
			} else if mapping.Target != old.Target {
				mapping.Target = "Varies by exit"
			}
			port.Paths = append(port.Paths, standbyPath{
				SourceTunnel: old.ID, Tunnel: id, Exit: old.Exit, Target: old.Target, Engine: old.Engine,
				Carrier: old.Carrier, Direction: direction, Listener: listener, NativePort: nativePort,
			})
			reviewedPaths = append(reviewedPaths, reviewedPath{*settings, *tunnel.Settings})
		}
		if err := mapping.Route.Validate(); err != nil {
			return preview, 400, err
		}
		preview.Ports = append(preview.Ports, port)
	}
	// Commit only the configuration viewed by the operator, including route
	// policy and the profile-derived settings that aren't displayed as columns.
	review, err := json.Marshal(struct {
		Plan  ServicePlan
		Paths []reviewedPath
	}{plan, reviewedPaths})
	if err != nil {
		return preview, 500, fmt.Errorf("could not encode standby plan")
	}
	preview.PreviewHash = fmt.Sprintf("%x", sha256.Sum256(review))
	if commit {
		if req.PreviewHash != preview.PreviewHash {
			return preview, 409, fmt.Errorf("standby preview is missing or changed; preview the current plan again")
		}
		c.services[plan.ID] = plan
		if err := c.saveJobs(); err != nil {
			return preview, 500, fmt.Errorf("could not persist standby plan")
		}
		committed = true
	}
	return preview, 200, nil
}

type standbyVRRPHost struct {
	Interface     string `json:"interface"`
	SourceIP      string `json:"source_ip"`
	HealthAddress string `json:"health_address"`
}

func (c *Controller) exportStandbyVRRP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		VirtualIP string          `json:"virtual_ip"`
		RouterID  int             `json:"router_id"`
		Primary   standbyVRRPHost `json:"primary"`
		Standby   standbyVRRPHost `json:"standby"`
	}
	if !decode(w, r, &req) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	plan, ok := c.services[r.PathValue("id")]
	if !ok || plan.Primary == "" {
		http.Error(w, "unknown standby plan", 404)
		return
	}
	if !c.availableEntry(plan.Primary) || !c.availableEntry(plan.Entry) {
		http.Error(w, "both entries must report recent local route health", 409)
		return
	}
	var primaryIDs, standbyIDs []string
	for _, mapping := range plan.Ports {
		primary := c.reportedRoute(plan.Primary, mapping.SourceRoute)
		standby := c.reportedRoute(plan.Entry, mapping.Route.ID)
		if !recentRouteReady(primary) || !recentRouteReady(standby) ||
			!c.stableRoute(plan.Primary, mapping.SourceRoute) || !c.stableRoute(plan.Entry, mapping.Route.ID) ||
			primary.Spec.Listen != mapping.Route.Listen || standby.Spec.Listen != mapping.Route.Listen ||
			routeProtocol(*primary.Spec) != mapping.Route.Protocol || routeProtocol(*standby.Spec) != mapping.Route.Protocol ||
			!slices.Equal(standby.Spec.Candidates, mapping.Route.Candidates) || len(primary.Spec.Candidates) != len(mapping.Route.Candidates) {
			http.Error(w, fmt.Sprintf("wait for matching, ready routes for %s on both entries", mapping.Route.Listen), 409)
			return
		}
		for i, candidate := range primary.Spec.Candidates {
			old, cloned := c.tunnels[candidate.Instance], c.tunnels[mapping.Route.Candidates[i].Instance]
			if old.Entry != plan.Primary || cloned.Entry != plan.Entry || old.Exit != cloned.Exit || old.Target != cloned.Target ||
				old.Protocol != cloned.Protocol || c.tunnelRemoving(old.ID) || c.tunnelRemoving(cloned.ID) {
				http.Error(w, fmt.Sprintf("the location or destination mapping changed for %s", mapping.Route.Listen), 409)
				return
			}
		}
		primaryIDs, standbyIDs = append(primaryIDs, mapping.SourceRoute), append(standbyIDs, mapping.Route.ID)
	}
	config := func(host, peer standbyVRRPHost, priority int, routes []string) (string, error) {
		var out strings.Builder
		err := RenderVRRP(&out, VRRPConfig{Interface: host.Interface, SourceIP: host.SourceIP, Peers: []string{peer.SourceIP},
			VirtualIP: req.VirtualIP, RouterID: req.RouterID, Priority: priority, HealthAddress: host.HealthAddress,
			RouteIDs: routes, InstanceID: plan.ID})
		return out.String(), err
	}
	primary, err := config(req.Primary, req.Standby, 150, primaryIDs)
	if err != nil {
		http.Error(w, fmt.Sprintf("%s: %v", plan.Primary, err), 400)
		return
	}
	standby, err := config(req.Standby, req.Primary, 100, standbyIDs)
	if err != nil {
		http.Error(w, fmt.Sprintf("%s: %v", plan.Entry, err), 400)
		return
	}
	respond(w, map[string]string{"primary": primary, "standby": standby})
}
