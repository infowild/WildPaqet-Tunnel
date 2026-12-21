package control

import (
	"fmt"
	"net"
	"strings"
)

// WildBack's patched executable is managed with fixed pools, private status
// files and no autonomous kernel tuning, public monitoring or profiling.
func validateWildBack(config map[string]any) error {
	if direct, ok := config["direct"].(map[string]any); ok {
		if len(config) != 1 {
			return fmt.Errorf("WildBack direct configuration must not include reverse roles")
		}
		role, _ := direct["role"].(string)
		carrier, _ := direct["transport"].(string)
		address, _ := direct["endpoint"].(string)
		host, _, err := splitEndpoint(address)
		if err != nil || (role != "entry" && role != "exit") || (role == "exit" && net.ParseIP(host) == nil) {
			return fmt.Errorf("invalid WildBack direct role or endpoint")
		}
		switch carrier {
		case "tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux":
		default:
			return fmt.Errorf("unsupported WildBack direct transport")
		}
		forwards, ok := direct["forwards"].([]any)
		if !ok || len(forwards) == 0 || len(forwards) > 128 {
			return fmt.Errorf("WildBack direct requires explicit forward mappings")
		}
		for _, value := range forwards {
			forward, ok := value.(map[string]any)
			if !ok {
				return fmt.Errorf("invalid WildBack direct forward")
			}
			listen, _ := forward["listen"].(string)
			target, _ := forward["target"].(string)
			protocol, _ := forward["protocol"].(string)
			listenHost, _, err := splitEndpoint(listen)
			if err != nil || listenHost != "127.0.0.1" || (protocol != "tcp" && (protocol != "udp" || carrier != "tcp")) {
				return fmt.Errorf("invalid WildBack direct loopback forward")
			}
			if _, _, err := splitEndpoint(target); err != nil {
				return fmt.Errorf("invalid WildBack direct target")
			}
		}
		return nil
	}
	server, hasServer := config["server"].(map[string]any)
	client, hasClient := config["client"].(map[string]any)
	if hasServer == hasClient {
		return fmt.Errorf("WildBack requires exactly one native role")
	}
	role := client
	if hasServer {
		role = server
	}
	if role["skip_optz"] != true || role["pprof"] == true || role["sniffer"] == true || role["aggressive_pool"] == true {
		return fmt.Errorf("WildBack managed mode requires fixed pools and disabled host tuning and diagnostics")
	}
	if v, ok := role["web_port"]; ok && fmt.Sprint(v) != "0" {
		return fmt.Errorf("WildBack native web listener must be disabled")
	}
	carrier, _ := role["transport"].(string)
	switch carrier {
	case "tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux":
	default:
		return fmt.Errorf("unsupported managed WildBack transport")
	}
	if hasServer {
		bind, _ := role["bind_addr"].(string)
		host, _, err := splitEndpoint(bind)
		if err != nil || net.ParseIP(host) == nil {
			return fmt.Errorf("invalid WildBack bind address")
		}
		if role["accept_udp"] == true && carrier != "tcp" {
			return fmt.Errorf("WildBack UDP forwarding requires TCP carrier")
		}
		ports, ok := server["ports"].([]any)
		if !ok || len(ports) == 0 {
			return fmt.Errorf("WildBack requires explicit forward mappings")
		}
		for _, v := range ports {
			mapping, ok := v.(string)
			if !ok {
				return fmt.Errorf("invalid WildBack forward")
			}
			local, target, ok := strings.Cut(mapping, "=")
			if !ok {
				return fmt.Errorf("invalid WildBack mapping")
			}
			host, _, err := splitEndpoint(local)
			if err != nil || host != "127.0.0.1" {
				return fmt.Errorf("WildBack forwarding must bind IPv4 loopback")
			}
			if _, _, err := splitEndpoint(target); err != nil {
				return fmt.Errorf("invalid WildBack destination")
			}
		}
	} else {
		remote, _ := role["remote_addr"].(string)
		if _, _, err := splitEndpoint(remote); err != nil {
			return fmt.Errorf("invalid WildBack remote address")
		}
	}
	return nil
}
