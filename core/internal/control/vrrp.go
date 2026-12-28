package control

import (
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// VRRPConfig describes an IPv4 floating address on a shared private L2
// network. The generated configuration is installed by the server operator.
type VRRPConfig struct {
	Interface     string   `json:"interface"`
	SourceIP      string   `json:"source_ip"`
	Peers         []string `json:"peers"`
	VirtualIP     string   `json:"virtual_ip"`
	RouterID      int      `json:"router_id"`
	Priority      int      `json:"priority"`
	HealthAddress string   `json:"health_address"`
	RouteID       string   `json:"route_id,omitempty"`
	RouteIDs      []string `json:"route_ids,omitempty"`
	InstanceID    string   `json:"instance_id,omitempty"`
}

// RenderVRRP emits a single keepalived instance with a mandatory unweighted
// route check. All members start in BACKUP and recovery does not preempt a
// healthy current owner. Only the operator can install the resulting file.
func RenderVRRP(w io.Writer, cfg VRRPConfig) error {
	if !validID(strings.ReplaceAll(cfg.Interface, ".", "_")) || cfg.Interface == "." || cfg.Interface == ".." || len(cfg.Interface) > 15 || !validHealthAddress(cfg.HealthAddress) || cfg.RouterID < 1 || cfg.RouterID > 255 || cfg.Priority < 1 || cfg.Priority > 254 || len(cfg.Peers) < 1 || len(cfg.Peers) > 7 {
		return fmt.Errorf("invalid VRRP interface, route, priority, ID, health or peers")
	}
	instanceID, routes := cfg.InstanceID, cfg.RouteIDs
	if len(routes) == 0 && instanceID == "" {
		instanceID, routes = cfg.RouteID, []string{cfg.RouteID}
	} else if cfg.RouteID != "" || len(routes) == 0 || len(routes) > 16 {
		return fmt.Errorf("choose a single route ID or an instance ID with up to sixteen routes")
	}
	if !validID(instanceID) {
		return fmt.Errorf("invalid VRRP instance ID")
	}
	routeSeen := make(map[string]bool)
	for _, route := range routes {
		if !validID(route) || routeSeen[route] {
			return fmt.Errorf("VRRP route IDs must be valid and distinct")
		}
		routeSeen[route] = true
	}
	vip, err := netip.ParsePrefix(cfg.VirtualIP)
	if err != nil || !validEntryIP(vip.Addr().String()) || vip.Bits() < 8 || vip.Bits() > 30 || vip.Masked().Addr() == vip.Addr() {
		return fmt.Errorf("virtual IP must be a usable IPv4 host with shared subnet prefix")
	}
	// Reject the subnet broadcast address as well as subnet and VIP reuse.
	first := vip.Masked().Addr().As4()
	last := [4]byte{first[0], first[1], first[2], first[3]}
	for bit := vip.Bits(); bit < 32; bit++ {
		last[bit/8] |= 1 << (7 - bit%8)
	}
	broadcast := netip.AddrFrom4(last)
	if vip.Addr() == broadcast {
		return fmt.Errorf("virtual IP must not be the subnet broadcast address")
	}
	seen := map[netip.Addr]bool{vip.Addr(): true, vip.Masked().Addr(): true, broadcast: true}
	addresses := append([]string{cfg.SourceIP}, cfg.Peers...)
	for _, value := range addresses {
		ip, err := netip.ParseAddr(value)
		if err != nil || !validEntryIP(value) || !vip.Contains(ip) || seen[ip] {
			return fmt.Errorf("VRRP source and peers must be unique usable IPv4 hosts on the VIP subnet")
		}
		seen[ip] = true
	}
	name := "wildv4_" + instanceID
	var out strings.Builder
	fmt.Fprintln(&out, "global_defs {\n    enable_script_security\n    script_user wildcontrol-agent\n}")
	var scripts []string
	for i, route := range routes {
		script := name + "_ready"
		if cfg.RouteID == "" {
			script = fmt.Sprintf("%s_%d", script, i+1)
		}
		scripts = append(scripts, script)
		fmt.Fprintf(&out, "vrrp_script %s {\n    script \"/usr/local/libexec/wildpaqet/wildcontrol route-ready -health %s -route %s\"\n    interval 2\n    timeout 2\n    fall 2\n    rise 2\n    weight 0\n    init_fail\n    user wildcontrol-agent\n}\n", script, cfg.HealthAddress, route)
	}
	fmt.Fprintf(&out, "vrrp_instance %s {\n    state BACKUP\n    interface %s\n    version 3\n    virtual_router_id %d\n    priority %d\n    advert_int 1\n    nopreempt\n    unicast_src_ip %s\n    check_unicast_src\n    unicast_ttl 255\n    unicast_peer {\n", name, cfg.Interface, cfg.RouterID, cfg.Priority, cfg.SourceIP)
	for _, peer := range cfg.Peers {
		fmt.Fprintf(&out, "        %s min_ttl 255 max_ttl 255\n", peer)
	}
	fmt.Fprintf(&out, "    }\n    track_script {\n        %s\n    }\n    virtual_ipaddress {\n        %s dev %s\n    }\n}\n", strings.Join(scripts, "\n        "), vip.String(), cfg.Interface)
	_, err = io.WriteString(w, out.String())
	return err
}
