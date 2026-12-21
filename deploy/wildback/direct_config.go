// WildBack direct-mode overlay, distributed under the upstream AGPL license.
package wilddirect

import (
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/musix/backhaul/internal/wildauth"
)

type Forward struct {
	Listen   string `toml:"listen"`
	Target   string `toml:"target"`
	Protocol string `toml:"protocol"`
}

type Config struct {
	Role      string    `toml:"role"`
	Transport string    `toml:"transport"`
	Endpoint  string    `toml:"endpoint"`
	Token     string    `toml:"token"`
	Pool      int       `toml:"pool"`
	Cert      string    `toml:"tls_cert"`
	Key       string    `toml:"tls_key"`
	CAFile    string    `toml:"ca_file"`
	Forwards  []Forward `toml:"forwards"`
}

func endpoint(value string) (string, error) {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" {
		return "", fmt.Errorf("invalid direct endpoint")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("invalid direct port")
	}
	return host, nil
}

// Load recognizes the new direct configuration without changing the existing
// Backhaul-derived reverse configuration format.
func Load(path string) (*Config, error) {
	var file struct {
		Direct *Config `toml:"direct"`
	}
	meta, err := toml.DecodeFile(path, &file)
	if err != nil || file.Direct == nil {
		return nil, err
	}
	if len(meta.Undecoded()) != 0 {
		return nil, fmt.Errorf("unknown WildBack direct configuration field")
	}
	return file.Direct, file.Direct.validate()
}

func (c *Config) mux() bool { return strings.HasSuffix(c.Transport, "mux") }
func (c *Config) ws() bool  { return strings.HasPrefix(c.Transport, "ws") }
func (c *Config) wss() bool { return strings.HasPrefix(c.Transport, "wss") }

func (c *Config) validate() error {
	if c.Role != "entry" && c.Role != "exit" {
		return fmt.Errorf("invalid WildBack direct role")
	}
	if c.Pool < 1 || c.Pool > 256 || len(c.Token) < 32 || len(c.Token) > 256 || strings.ContainsAny(c.Token, " \r\n\t") || strings.HasPrefix(c.Token, "REPLACE_WITH_") {
		return fmt.Errorf("invalid WildBack direct pool or credential")
	}
	switch c.Transport {
	case "tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux":
	default:
		return fmt.Errorf("invalid WildBack direct transport")
	}
	host, err := endpoint(c.Endpoint)
	if err != nil || (c.Role == "exit" && net.ParseIP(host) == nil) {
		return fmt.Errorf("invalid WildBack direct carrier endpoint")
	}
	if c.wss() {
		if c.Role == "exit" {
			if _, err := tls.LoadX509KeyPair(c.Cert, c.Key); err != nil {
				return fmt.Errorf("invalid WildBack direct TLS certificate")
			}
		} else if err := wildauth.ConfigureCA(c.CAFile); err != nil {
			return fmt.Errorf("invalid WildBack direct CA")
		}
	}
	if len(c.Forwards) == 0 || len(c.Forwards) > 128 {
		return fmt.Errorf("invalid WildBack direct forwards")
	}
	seen := make(map[string]bool)
	for _, forward := range c.Forwards {
		host, err := endpoint(forward.Listen)
		if err != nil || host != "127.0.0.1" {
			return fmt.Errorf("WildBack direct forwards must bind IPv4 loopback")
		}
		if _, err := endpoint(forward.Target); err != nil {
			return err
		}
		if forward.Protocol != "tcp" && (forward.Protocol != "udp" || c.Transport != "tcp") {
			return fmt.Errorf("invalid WildBack direct forward protocol")
		}
		key := forward.Protocol + "/" + forward.Listen
		if seen[key] {
			return fmt.Errorf("duplicate WildBack direct listener")
		}
		seen[key] = true
	}
	return nil
}
