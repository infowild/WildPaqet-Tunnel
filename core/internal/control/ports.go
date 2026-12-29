package control

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"paqet/internal/conf"
)

type localPort struct{ network, address string }

const boundPortsHeader = "X-WildControl-Bound-Ports"
const boundPortsHeaderLimit = 4096

func formatBoundPorts(ports []uint16) string {
	var header strings.Builder
	for _, port := range ports {
		value := strconv.Itoa(int(port))
		if header.Len()+len(value)+1 > boundPortsHeaderLimit {
			break // Low-numbered ports are considered first for automatic allocation.
		}
		if header.Len() > 0 {
			header.WriteByte(',')
		}
		header.WriteString(value)
	}
	return header.String()
}

func parseBoundPorts(header string) []uint16 {
	if header == "" || len(header) > boundPortsHeaderLimit {
		return nil
	}
	var ports []uint16
	for value := range strings.SplitSeq(header, ",") {
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 {
			return nil
		}
		ports = append(ports, uint16(port))
	}
	return ports
}

// Include local listeners outside WildControl's managed inventory. Keep this
// advisory snapshot separate from the Agent's bind check at deployment time.
func sampleBoundPorts() []uint16 {
	occupied := make(map[uint16]bool)
	for _, table := range []string{"tcp", "tcp6", "udp", "udp6"} {
		file, err := os.Open("/proc/net/" + table)
		if err != nil {
			continue
		}
		readBoundPorts(file, strings.HasPrefix(table, "tcp"), occupied)
		file.Close()
	}
	ports := make([]uint16, 0, len(occupied))
	for port := range occupied {
		ports = append(ports, port)
	}
	slices.Sort(ports)
	return ports
}

func readBoundPorts(table io.Reader, tcp bool, occupied map[uint16]bool) {
	lines := bufio.NewScanner(table)
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) < 4 || (tcp && fields[3] != "0A") {
			continue
		}
		_, hexPort, found := strings.Cut(fields[1], ":")
		port, err := strconv.ParseUint(hexPort, 16, 16)
		if found && err == nil && port != 0 {
			occupied[uint16(port)] = true
		}
	}
}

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
