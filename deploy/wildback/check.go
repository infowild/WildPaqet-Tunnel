package cmd

import (
	"crypto/tls"
	"fmt"
	"github.com/BurntSushi/toml"
	"github.com/musix/backhaul/config"
	"github.com/musix/backhaul/internal/wildauth"
	"net"
	"strings"
)

// CheckManaged intentionally accepts only the documented managed modes.
func CheckManaged(path string) (string, int, bool, error) {
	var cfg config.Config
	meta, err := toml.DecodeFile(path, &cfg)
	if err != nil || len(meta.Undecoded()) != 0 {
		return "", 0, false, fmt.Errorf("invalid or unknown WildBack configuration field")
	}
	server := cfg.Server.BindAddr != ""
	if server == (cfg.Client.RemoteAddr != "") {
		return "", 0, false, fmt.Errorf("exactly one WildBack role is required")
	}
	carrier, pool, token, address := string(cfg.Client.Transport), cfg.Client.ConnectionPool, cfg.Client.Token, cfg.Client.RemoteAddr
	if server {
		carrier, pool, token, address = string(cfg.Server.Transport), cfg.Server.WildPool, cfg.Server.Token, cfg.Server.BindAddr
	}
	if len(token) < 32 || len(token) > 256 || strings.HasPrefix(token, "REPLACE_WITH_") || strings.ContainsAny(token, " \r\n\t") || pool < 1 || pool > 256 {
		return "", 0, false, fmt.Errorf("invalid WildBack credential or pool")
	}
	if _, _, err := net.SplitHostPort(address); err != nil {
		return "", 0, false, fmt.Errorf("invalid WildBack endpoint")
	}
	switch carrier {
	case "tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux":
	default:
		return "", 0, false, fmt.Errorf("unsupported managed WildBack carrier")
	}
	if server {
		if !cfg.Server.SkipOptz || cfg.Server.WebPort != 0 || cfg.Server.Sniffer || cfg.Server.PPROF || (cfg.Server.AcceptUDP && carrier != "tcp") {
			return "", 0, false, fmt.Errorf("invalid managed WildBack server settings")
		}
		if len(cfg.Server.Ports) == 0 {
			return "", 0, false, fmt.Errorf("missing forward mapping")
		}
		if carrier == "wss" || carrier == "wssmux" {
			if _, err := tls.LoadX509KeyPair(cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile); err != nil {
				return "", 0, false, fmt.Errorf("invalid WildBack TLS key pair")
			}
		}
		for _, mapping := range cfg.Server.Ports {
			local, remote, ok := strings.Cut(mapping, "=")
			host, _, e := net.SplitHostPort(local)
			_, _, e2 := net.SplitHostPort(remote)
			if !ok || e != nil || e2 != nil || host != "127.0.0.1" {
				return "", 0, false, fmt.Errorf("invalid loopback forward mapping")
			}
		}
	} else {
		if !cfg.Client.SkipOptz || cfg.Client.WebPort != 0 || cfg.Client.Sniffer || cfg.Client.PPROF || cfg.Client.AggressivePool {
			return "", 0, false, fmt.Errorf("invalid managed WildBack client settings")
		}
		if err := wildauth.ConfigureCA(cfg.Client.WildCAFile); err != nil {
			return "", 0, false, fmt.Errorf("invalid WildBack CA file")
		}
	}
	return carrier, pool, server, nil
}
