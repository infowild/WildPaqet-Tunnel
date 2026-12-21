package control

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"paqet/internal/conf"
)

type localPort struct{ network, address string }

func (i Instance) preflightPorts(ctx context.Context) error {
	var ports []localPort
	add := func(network, address string) {
		if address != "" {
			ports = append(ports, localPort{network, address})
		}
	}
	switch i.Engine {
	case WildPaqet:
		cfg, err := conf.LoadFromFile(i.Config)
		if err != nil {
			return err
		}
		if cfg.Role == "server" && cfg.Transport.Protocol == "tls" {
			for _, address := range cfg.Listen.Endpoints {
				add("tcp", address)
			}
		}
		for _, f := range cfg.Forward {
			add(f.Protocol, f.Listen_)
		}
	case WildGuard:
		var cfg struct {
			Role       string `toml:"role"`
			Mode       string `toml:"mode"`
			Bind       string `toml:"bind_ip"`
			Metrics    string `toml:"metrics_addr"`
			Transports []struct {
				Port int `toml:"port"`
			} `toml:"transports"`
			Forwards []struct {
				Port  int    `toml:"listen_port"`
				Proto string `toml:"proto"`
			} `toml:"forwards"`
		}
		data, err := os.ReadFile(i.Config)
		if err != nil {
			return err
		}
		if err := toml.Unmarshal(data, &cfg); err != nil {
			return err
		}
		bind := cfg.Bind
		if bind == "" {
			bind = "0.0.0.0"
		}
		address := func(port int) string { return net.JoinHostPort(bind, strconv.Itoa(port)) }
		add("tcp", cfg.Metrics)
		if (cfg.Role == "exit" && cfg.Mode != "reverse") || (cfg.Role == "entry" && cfg.Mode == "reverse") {
			for _, t := range cfg.Transports {
				add("tcp", address(t.Port))
			}
		}
		if cfg.Role == "entry" {
			for _, f := range cfg.Forwards {
				if f.Proto != "udp" {
					add("tcp", address(f.Port))
				}
				if f.Proto == "udp" || f.Proto == "both" {
					add("udp", address(f.Port))
				}
			}
		}
	case WildSpeed:
		var cfg struct {
			Carrier  string `toml:"carrier"`
			Listen   string `toml:"tunnel_listen"`
			Forwards []struct {
				Listen string `toml:"listen"`
				UDP    bool   `toml:"udp"`
			} `toml:"forward"`
		}
		data, err := os.ReadFile(i.Config)
		if err != nil {
			return err
		}
		if err := toml.Unmarshal(data, &cfg); err != nil {
			return err
		}
		if cfg.Carrier == "quic" || cfg.Carrier == "quicv2" || cfg.Carrier == "kcp" || cfg.Carrier == "shabdiz-udp" {
			add("udp", cfg.Listen)
		} else if !strings.HasPrefix(cfg.Carrier, "shabdiz-") && cfg.Carrier != "faketcp" && cfg.Carrier != "l2tcp" && cfg.Carrier != "icmp" && cfg.Carrier != "spoof" {
			add("tcp", cfg.Listen)
		}
		for _, f := range cfg.Forwards {
			network := "tcp"
			if f.UDP {
				network = "udp"
			}
			add(network, f.Listen)
		}
	case WildBack:
		data, err := os.ReadFile(i.Config)
		if err != nil {
			return err
		}
		var cfg struct {
			Direct struct {
				Role     string `toml:"role"`
				Endpoint string `toml:"endpoint"`
				Forwards []struct {
					Listen   string `toml:"listen"`
					Protocol string `toml:"protocol"`
				} `toml:"forwards"`
			} `toml:"direct"`
			Server struct {
				Bind  string   `toml:"bind_addr"`
				Ports []string `toml:"ports"`
				UDP   bool     `toml:"accept_udp"`
			} `toml:"server"`
		}
		if err := toml.Unmarshal(data, &cfg); err != nil {
			return err
		}
		if cfg.Direct.Role == "exit" {
			add("tcp", cfg.Direct.Endpoint)
		} else if cfg.Direct.Role == "entry" {
			for _, forward := range cfg.Direct.Forwards {
				add(forward.Protocol, forward.Listen)
			}
		}
		add("tcp", cfg.Server.Bind)
		for _, mapping := range cfg.Server.Ports {
			local, _, _ := strings.Cut(mapping, "=")
			add("tcp", local)
			if cfg.Server.UDP {
				add("udp", local)
			}
		}
	}
	var reserved []io.Closer
	defer func() {
		for _, socket := range reserved {
			_ = socket.Close()
		}
	}()
	for _, port := range ports {
		var listener io.Closer
		var err error
		var lc net.ListenConfig
		if port.network == "udp" {
			listener, err = lc.ListenPacket(ctx, "udp", port.address)
		} else if port.network == "tcp" {
			listener, err = lc.Listen(ctx, "tcp", port.address)
		} else {
			return fmt.Errorf("unsupported local forward protocol")
		}
		if err != nil {
			return fmt.Errorf("local port unavailable: %s %s", port.network, port.address)
		}
		reserved = append(reserved, listener)
	}
	return nil
}
