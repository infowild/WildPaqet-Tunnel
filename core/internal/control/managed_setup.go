package control

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
)

// NodeProfile is provided by the fleet installer and remains server-side. The
// probe credential is never returned as part of the node inventory.
type NodeProfile struct {
	TunnelHost    string `json:"tunnel_host"`
	ProbePort     int    `json:"probe_port,omitempty"`
	ProbeToken    string `json:"probe_token,omitempty"`
	ReservedPorts []int  `json:"reserved_ports,omitempty"`
}

var profileHost = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

func validProfile(p NodeProfile) bool {
	if !profileHost.MatchString(p.TunnelHost) {
		return false
	}
	seen := make(map[int]bool)
	for _, port := range p.ReservedPorts {
		if port < 1 || port > 65535 || seen[port] {
			return false
		}
		seen[port] = true
	}
	if p.ProbeToken == "" {
		return p.ProbePort == 0
	}
	return validCredential(p.ProbeToken) && p.ProbePort >= 1 && p.ProbePort <= 65535
}

// managedTunnelRequest fills only the generated configuration workflow. The
// caller holds the controller lock, so pending deployments and reservations
// are visible to simultaneous requests, including shared-controller replicas.
func (c *Controller) managedTunnelRequest(r TunnelRequest) (TunnelRequest, error) {
	if r.EntryConfig != "" || r.ExitConfig != "" {
		return r, fmt.Errorf("automatic setup requires generated configurations")
	}
	if r.TrialBaseline != "" {
		baseline, ok := c.tunnels[r.TrialBaseline]
		if !ok || baseline.Settings == nil || baseline.Advanced {
			return r, fmt.Errorf("managed pool trial requires a generated baseline")
		}
		r.Entry, r.Exit, r.Engine, r.Carrier, r.Protocol, r.Target = baseline.Entry, baseline.Exit, baseline.Engine, baseline.Carrier, baseline.Protocol, baseline.Target
	}
	entry, entryOK := c.profiles[r.Entry]
	exit, exitOK := c.profiles[r.Exit]
	if !entryOK || !exitOK || exit.ProbeToken == "" || r.Entry == r.Exit {
		return r, fmt.Errorf("select different installed nodes with an exit probe configured")
	}
	if r.TunnelPort < 1 || r.TunnelPort > 65535 {
		return r, fmt.Errorf("choose a valid tunnel port")
	}
	if r.Pool == 0 {
		r.Pool = 2
	}
	if r.Protocol == "" {
		r.Protocol = "tcp"
	}
	used := c.reservedPorts()
	listener := r.Exit
	if r.Engine == WildBack {
		listener = r.Entry
	}
	if used[listener][r.TunnelPort] {
		return r, fmt.Errorf("the selected tunnel port is already reserved on the listening node")
	}
	used[listener][r.TunnelPort] = true
	allocate := func(node string) (string, error) {
		for port := 20000; port <= 29999; port++ {
			if used[node][port] {
				continue
			}
			used[node][port] = true
			return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil
		}
		return "", fmt.Errorf("no available managed loopback port on %s", node)
	}
	var err error
	r.EntryForward, err = allocate(r.Entry)
	if err != nil {
		return r, err
	}
	r.ProbeForward, err = allocate(r.Entry)
	if err != nil {
		return r, err
	}
	if r.Engine == WildGuard {
		r.EntryMetrics, err = allocate(r.Entry)
		if err != nil {
			return r, err
		}
		r.ExitMetrics, err = allocate(r.Exit)
		if err != nil {
			return r, err
		}
	}
	r.EntryHost, r.ExitHost = entry.TunnelHost, exit.TunnelHost
	r.EntryBind, r.ExitBind = "0.0.0.0", "0.0.0.0"
	r.ProbeTarget = net.JoinHostPort("127.0.0.1", strconv.Itoa(exit.ProbePort))
	r.ProbeURL, r.ProbeToken = "https://"+r.ProbeForward, exit.ProbeToken
	if r.Engine == WildPaqet || r.Engine == WildBack {
		r.Certificate, r.KeyFile, r.CAFile = "/etc/wildcontrol/engine.crt", "/etc/wildcontrol/engine.key", "/etc/wildcontrol/fleet-ca.crt"
		r.ServerName = exit.TunnelHost
	}
	return r, nil
}

func (c *Controller) reservedPorts() map[string]map[int]bool {
	used := make(map[string]map[int]bool)
	reservePort := func(node string, port int) {
		if used[node] == nil {
			used[node] = make(map[int]bool)
		}
		if port > 0 {
			used[node][port] = true
		}
	}
	reserveAddress := func(node, address string) {
		if _, port, err := splitEndpoint(address); err == nil {
			reservePort(node, port)
		}
	}
	for node, p := range c.profiles {
		reservePort(node, p.ProbePort)
		reservePort(node, 26000) // installed local entry health endpoint
		for _, port := range p.ReservedPorts {
			reservePort(node, port)
		}
	}
	for _, tunnel := range c.tunnels {
		if (tunnel.State == "removed" && !c.tunnelRemoving(tunnel.ID)) || tunnel.Settings == nil {
			continue
		}
		s := tunnel.Settings
		listener := s.Exit
		if s.Engine == WildBack {
			listener = s.Entry
		}
		reservePort(listener, s.TunnelPort)
		reserveAddress(s.Entry, s.EntryForward)
		reserveAddress(s.Entry, s.ProbeForward)
		reserveAddress(s.Entry, s.EntryMetrics)
		reserveAddress(s.Exit, s.ExitMetrics)
		if tunnel.TrialSpec != nil {
			reserveAddress(tunnel.TrialSpec.Node, tunnel.TrialSpec.Listen)
		}
	}
	for id, node := range c.nodes {
		for _, route := range node.Routes {
			if route.Spec != nil {
				reserveAddress(id, route.Spec.Listen)
			}
		}
	}
	for _, job := range c.jobs {
		if job.State == "pending" && job.Route != nil {
			reserveAddress(job.Node, job.Route.Listen)
		}
	}
	for _, service := range c.services {
		for _, mapping := range service.Ports {
			reserveAddress(service.Entry, mapping.Route.Listen)
		}
	}
	for _, plan := range c.removals {
		for _, step := range plan.Routes {
			reserveAddress(step.Node, step.Listen)
		}
	}
	return used
}
