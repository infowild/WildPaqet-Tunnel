package control

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/pelletier/go-toml/v2"
)

// TunnelRequest describes a pair of native engine instances. Advanced native
// configuration is accepted as a matched pair for carriers needing NIC-specific
// settings. Generated configs support the mainstream authenticated carriers.
type TunnelRequest struct {
	AutoSetup      bool   `json:"auto_setup,omitempty"`
	ID             string `json:"id"`
	Entry          string `json:"entry"`
	Exit           string `json:"exit"`
	Engine         Engine `json:"engine"`
	Carrier        string `json:"carrier"`
	Direction      string `json:"direction,omitempty"`
	Pool           int    `json:"pool"`
	ExitHost       string `json:"exit_host"`
	ExitBind       string `json:"exit_bind"`
	EntryHost      string `json:"entry_host,omitempty"`
	EntryBind      string `json:"entry_bind,omitempty"`
	TunnelPort     int    `json:"tunnel_port"`
	EntryForward   string `json:"entry_forward"`
	Target         string `json:"target"`
	Protocol       string `json:"protocol"`
	ProbeForward   string `json:"probe_forward"`
	ProbeTarget    string `json:"probe_target"`
	ProbeURL       string `json:"probe_url"`
	ProbeToken     string `json:"probe_token"`
	EntryMetrics   string `json:"entry_metrics,omitempty"`
	ExitMetrics    string `json:"exit_metrics,omitempty"`
	EntryTransport string `json:"entry_transport,omitempty"`
	ServerName     string `json:"server_name,omitempty"`
	DialHost       string `json:"dial_host,omitempty"`
	TLSMode        string `json:"tls_mode,omitempty"`
	Certificate    string `json:"certificate,omitempty"`
	KeyFile        string `json:"key_file,omitempty"`
	CAFile         string `json:"ca_file,omitempty"`
	EntryConfig    string `json:"entry_config,omitempty"`
	ExitConfig     string `json:"exit_config,omitempty"`
	TrialRoute     string `json:"trial_route,omitempty"`
	TrialBaseline  string `json:"trial_baseline,omitempty"`
}

type Deployment struct {
	Engine            Engine          `json:"engine"`
	Config            string          `json:"config"`
	Probe             *ProbeConfig    `json:"probe,omitempty"`
	Proxy             *TransportProxy `json:"transport_proxy,omitempty"`
	CertificateDomain string          `json:"certificate_domain,omitempty"`
}

func (r TunnelRequest) reverse() bool {
	return r.Direction == "reverse" || (r.Engine == WildBack && r.Direction == "")
}

func validID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func splitEndpoint(s string) (string, int, error) {
	host, p, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(p)
	if err != nil || port < 1 || port > 65535 || host == "" {
		return "", 0, fmt.Errorf("invalid endpoint")
	}
	return host, port, nil
}

func RenderPair(r TunnelRequest) (Deployment, Deployment, error) {
	var entry, exit Deployment
	if !validID(r.ID) || !validID(r.Entry) || !validID(r.Exit) || r.Entry == r.Exit {
		return entry, exit, fmt.Errorf("invalid tunnel or node identity")
	}
	if !validEngine(r.Engine) {
		return entry, exit, fmt.Errorf("unsupported engine")
	}
	if r.Direction != "" && r.Direction != "direct" && r.Direction != "reverse" {
		return entry, exit, fmt.Errorf("invalid tunnel direction")
	}
	probe := &ProbeConfig{URL: r.ProbeURL, Token: r.ProbeToken, CandidateID: r.ID, Source: r.Entry, Destination: r.Exit}
	if err := probe.Validate(); err != nil {
		return entry, exit, err
	}
	probeURL, _ := url.Parse(r.ProbeURL)
	if host := net.ParseIP(probeURL.Hostname()); !host.IsLoopback() {
		return entry, exit, fmt.Errorf("managed probes must target a local tunnel forward")
	}
	entry = Deployment{Engine: r.Engine, Probe: probe}
	exit = Deployment{Engine: r.Engine}
	if r.EntryConfig != "" || r.ExitConfig != "" {
		if r.EntryConfig == "" || r.ExitConfig == "" {
			return entry, exit, fmt.Errorf("both native configurations are required")
		}
		if r.Engine == WildPaqet {
			roles := []string{"client", "server"}
			if r.reverse() {
				roles[0], roles[1] = roles[1], roles[0]
			}
			for index, value := range []string{r.EntryConfig, r.ExitConfig} {
				var native struct {
					Role    string `yaml:"role"`
					Reverse bool   `yaml:"reverse"`
				}
				if err := yaml.Unmarshal([]byte(value), &native); err != nil {
					return entry, exit, err
				}
				if native.Role != roles[index] || native.Reverse != r.reverse() {
					return entry, exit, fmt.Errorf("native WildPaqet roles and reverse flag must match the selected direction")
				}
			}
		}
		if r.Engine == WildBack {
			for index, native := range []string{r.EntryConfig, r.ExitConfig} {
				var config map[string]any
				if err := toml.Unmarshal([]byte(native), &config); err != nil {
					return entry, exit, err
				}
				if err := validateWildBack(config); err != nil {
					return entry, exit, err
				}
				if !r.reverse() {
					direct, _ := config["direct"].(map[string]any)
					if (index == 0 && direct["role"] != "entry") || (index == 1 && direct["role"] != "exit") {
						return entry, exit, fmt.Errorf("WildBack direct requires an entry dialer and exit listener")
					}
				} else if (index == 0 && config["server"] == nil) || (index == 1 && config["client"] == nil) {
					return entry, exit, fmt.Errorf("WildBack reverse requires an entry server and exit client")
				}
			}
		}
		entry.Config, exit.Config = r.EntryConfig, r.ExitConfig
		return entry, exit, nil
	}
	maxPool := 256
	if r.Engine == WildGuard {
		maxPool = 16
	}
	if r.Pool < 1 || r.Pool > maxPool {
		return entry, exit, fmt.Errorf("%s pool must be between 1 and %d", r.Engine, maxPool)
	}
	listenerHost, listenerBind := r.ExitHost, r.ExitBind
	if r.reverse() {
		listenerHost, listenerBind = r.EntryHost, r.EntryBind
	}
	if r.TunnelPort < 1 || r.TunnelPort > 65535 || listenerHost == "" || net.ParseIP(listenerBind) == nil {
		return entry, exit, fmt.Errorf("invalid tunnel endpoint")
	}
	if strings.ContainsAny(listenerHost, " /\t\r\n") {
		return entry, exit, fmt.Errorf("invalid tunnel host")
	}
	if r.TLSMode == "acme" {
		cert, key := tunnelCertificatePaths(r.ServerName)
		if !r.AutoSetup || !validTunnelCertificateDomain(r.ServerName) ||
			!strings.EqualFold(r.ServerName, listenerHost) || r.Certificate != cert || r.KeyFile != key || r.CAFile != "" {
			return entry, exit, fmt.Errorf("invalid automatic tunnel certificate configuration")
		}
		if r.reverse() {
			entry.CertificateDomain = r.ServerName
		} else {
			exit.CertificateDomain = r.ServerName
		}
	}
	if r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "both" {
		return entry, exit, fmt.Errorf("invalid forward protocol")
	}
	for _, address := range []string{r.EntryForward, r.Target, r.ProbeForward, r.ProbeTarget} {
		if _, _, err := splitEndpoint(address); err != nil {
			return entry, exit, fmt.Errorf("invalid forward endpoint")
		}
	}
	entryHost, entryPort, _ := splitEndpoint(r.EntryForward)
	probeHost, probePort, _ := splitEndpoint(r.ProbeForward)
	if net.ParseIP(entryHost) == nil || net.ParseIP(probeHost) == nil || entryPort == probePort {
		return entry, exit, fmt.Errorf("forward listeners require distinct IP:port endpoints")
	}
	if !net.ParseIP(probeHost).IsLoopback() || probeURL.Hostname() != probeHost || probeURL.Port() != strconv.Itoa(probePort) {
		return entry, exit, fmt.Errorf("probe URL must address the declared loopback probe forward")
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return entry, exit, err
	}
	secret := hex.EncodeToString(key[:])
	endpoint := net.JoinHostPort(r.ExitHost, strconv.Itoa(r.TunnelPort))
	bind := net.JoinHostPort(r.ExitBind, strconv.Itoa(r.TunnelPort))
	forward := []map[string]any{{"listen": r.EntryForward, "target": r.Target, "protocol": r.Protocol}, {"listen": r.ProbeForward, "target": r.ProbeTarget, "protocol": "tcp"}}
	var e, x map[string]any
	marshal := toml.Marshal
	switch r.Engine {
	case WildBack:
		if r.Carrier != "tcp" && r.Carrier != "tcpmux" && r.Carrier != "ws" && r.Carrier != "wsmux" && r.Carrier != "wss" && r.Carrier != "wssmux" {
			return entry, exit, fmt.Errorf("unsupported WildBack carrier")
		}
		if r.Protocol != "tcp" && (r.Carrier != "tcp" || r.Protocol != "both") {
			return entry, exit, fmt.Errorf("WildBack UDP requires TCP carrier with both protocol")
		}
		if entryHost != "127.0.0.1" || probeHost != "127.0.0.1" {
			return entry, exit, fmt.Errorf("WildBack forwards require explicit IPv4 loopback listeners")
		}
		if !r.reverse() {
			if r.Protocol == "both" {
				forward[0]["protocol"] = "tcp"
				forward = append(forward, map[string]any{"listen": r.EntryForward, "target": r.Target, "protocol": "udp"})
			}
			dial := map[string]any{"role": "entry", "transport": r.Carrier, "endpoint": endpoint, "token": secret, "pool": r.Pool, "forwards": forward}
			listen := map[string]any{"role": "exit", "transport": r.Carrier, "endpoint": bind, "token": secret, "pool": r.Pool, "forwards": forward}
			if r.Carrier == "wss" || r.Carrier == "wssmux" {
				if r.Certificate == "" || r.KeyFile == "" {
					return entry, exit, fmt.Errorf("WildBack direct WSS requires exit TLS certificate and key")
				}
				listen["tls_cert"], listen["tls_key"] = r.Certificate, r.KeyFile
				if r.CAFile != "" {
					dial["ca_file"] = r.CAFile
				}
			}
			e, x = map[string]any{"direct": dial}, map[string]any{"direct": listen}
			break
		}
		server := map[string]any{"bind_addr": net.JoinHostPort(r.EntryBind, strconv.Itoa(r.TunnelPort)), "transport": r.Carrier, "token": secret, "ports": []string{r.EntryForward + "=" + r.Target, r.ProbeForward + "=" + r.ProbeTarget}, "accept_udp": r.Protocol == "both", "skip_optz": true, "wild_pool": r.Pool, "web_port": 0, "sniffer": false, "pprof": false, "heartbeat": 10, "nodelay": true}
		client := map[string]any{"remote_addr": net.JoinHostPort(r.EntryHost, strconv.Itoa(r.TunnelPort)), "transport": r.Carrier, "token": secret, "connection_pool": r.Pool, "aggressive_pool": false, "skip_optz": true, "web_port": 0, "sniffer": false, "pprof": false, "retry_interval": 2, "nodelay": true}
		if r.Carrier == "wss" || r.Carrier == "wssmux" {
			if r.Certificate == "" || r.KeyFile == "" {
				return entry, exit, fmt.Errorf("WildBack WSS requires entry TLS certificate and key")
			}
			server["tls_cert"], server["tls_key"] = r.Certificate, r.KeyFile
			if r.CAFile != "" {
				client["wild_ca_file"] = r.CAFile
			}
		}
		e, x = map[string]any{"server": server}, map[string]any{"client": client}
	case WildPaqet:
		if r.Carrier != "h2" && r.Carrier != "direct" && r.Carrier != "stealth" {
			return entry, exit, fmt.Errorf("raw KCP requires matched native configurations")
		}
		dialTLS := map[string]any{"mode": r.Carrier, "secret": secret}
		listenTLS := map[string]any{"mode": r.Carrier, "secret": secret}
		if r.Carrier != "stealth" {
			if r.ServerName == "" || r.Certificate == "" || r.KeyFile == "" {
				return entry, exit, fmt.Errorf("TLS name and exit certificate/key required")
			}
			dialTLS["server_name"], dialTLS["send_server_name"] = r.ServerName, true
			listenTLS["server_name"], listenTLS["cert_file"], listenTLS["key_file"] = r.ServerName, r.Certificate, r.KeyFile
			if r.CAFile != "" {
				dialTLS["ca_file"] = r.CAFile
			}
		}
		if r.Protocol == "both" {
			forward[0]["protocol"] = "tcp"
			forward = append(forward, map[string]any{"listen": r.EntryForward, "target": r.Target, "protocol": "udp"})
		}
		dial := map[string]any{"role": "client", "log": map[string]any{"level": "warn"}, "server": map[string]any{"addr": net.JoinHostPort(listenerHost, strconv.Itoa(r.TunnelPort))}, "transport": map[string]any{"protocol": "tls", "conn": r.Pool, "tls": dialTLS}}
		listen := map[string]any{"role": "server", "log": map[string]any{"level": "warn"}, "listen": map[string]any{"addr": net.JoinHostPort(listenerBind, strconv.Itoa(r.TunnelPort))}, "transport": map[string]any{"protocol": "tls", "conn": r.Pool, "tls": listenTLS}}
		if r.reverse() {
			dial["reverse"], listen["reverse"] = true, true
			e, x = listen, dial
		} else {
			e, x = dial, listen
		}
		e["forward"] = forward
		marshal = yaml.Marshal
	case WildGuard:
		if r.Carrier != "tcp-mux" && r.Carrier != "tcp-tls" && r.Carrier != "ws-mux" && r.Carrier != "wss" {
			return entry, exit, fmt.Errorf("unsupported WildGuard carrier")
		}
		if entryHost != probeHost {
			return entry, exit, fmt.Errorf("WildGuard forwards must share a bind IP")
		}
		for _, address := range []string{r.EntryMetrics, r.ExitMetrics} {
			host, _, err := splitEndpoint(address)
			if err != nil || !net.ParseIP(host).IsLoopback() {
				return entry, exit, fmt.Errorf("WildGuard requires loopback metrics endpoints")
			}
		}
		transports := []map[string]any{{"kind": r.Carrier, "port": r.TunnelPort}}
		if r.ServerName != "" {
			transports[0]["sni"] = r.ServerName
		}
		var forwards []map[string]any
		for _, f := range forward {
			_, p, _ := splitEndpoint(f["listen"].(string))
			h, t, _ := splitEndpoint(f["target"].(string))
			forwards = append(forwards, map[string]any{"listen_port": p, "target_host": h, "target_port": t, "proto": f["protocol"]})
		}
		e = map[string]any{"role": "entry", "mode": "direct", "psk": secret, "exit_host": r.ExitHost, "bind_ip": entryHost, "transports": transports, "forwards": forwards, "pool": map[string]any{"size": r.Pool}, "metrics_addr": r.EntryMetrics}
		x = map[string]any{"role": "exit", "mode": "direct", "psk": secret, "exit_host": r.ExitHost, "bind_ip": r.ExitBind, "transports": transports, "forwards": forwards, "pool": map[string]any{"size": r.Pool}, "metrics_addr": r.ExitMetrics}
		if r.reverse() {
			host, port, err := splitEndpoint(r.EntryTransport)
			if err != nil || host != entryHost || !net.ParseIP(host).IsLoopback() || port == entryPort || port == probePort || port == r.TunnelPort {
				return entry, exit, fmt.Errorf("WildGuard reverse requires a distinct private transport listener on the forward bind IP")
			}
			// HopGuard v1 uses a shared bind_ip for its transport and forwards.
			// Keep all native listeners private and expose only the carrier.
			private := map[string]any{"kind": r.Carrier, "port": port}
			if r.ServerName != "" {
				private["sni"] = r.ServerName
			}
			e["transports"] = []map[string]any{private}
			for _, cfg := range []map[string]any{e, x} {
				cfg["mode"], cfg["entry_host"] = "reverse", r.EntryHost
				delete(cfg, "exit_host")
			}
			entry.Proxy = &TransportProxy{Listen: net.JoinHostPort(r.EntryBind, strconv.Itoa(r.TunnelPort)), Target: r.EntryTransport}
		}
	case WildSpeed:
		if r.Carrier != "tcp" && r.Carrier != "tls" && r.Carrier != "ws" && r.Carrier != "wss" && r.Carrier != "quic" && r.Carrier != "quicv2" && r.Carrier != "kcp" {
			return entry, exit, fmt.Errorf("raw carrier requires matched native configurations")
		}
		if r.Protocol == "both" {
			forward[0]["protocol"] = "tcp"
			forward = append(forward, map[string]any{"listen": r.EntryForward, "target": r.Target, "protocol": "udp"})
		}
		curve := ecdh.X25519()
		a, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return entry, exit, err
		}
		b, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return entry, exit, err
		}
		enc := base64.StdEncoding.EncodeToString
		var forwards []map[string]any
		for _, f := range forward {
			forwards = append(forwards, map[string]any{"listen": f["listen"], "target": f["target"], "udp": f["protocol"] == "udp"})
		}
		e = map[string]any{"role": "entry", "carrier": r.Carrier, "token": secret, "static_secret": enc(a.Bytes()), "peer_public": enc(b.PublicKey().Bytes()), "encryption": "full", "lanes": r.Pool, "forward": forwards}
		x = map[string]any{"role": "exit", "carrier": r.Carrier, "token": secret, "static_secret": enc(b.Bytes()), "peer_public": enc(a.PublicKey().Bytes()), "encryption": "full", "lanes": r.Pool}
		listener := x
		if r.Direction == "reverse" {
			if !profileHost.MatchString(r.EntryHost) || net.ParseIP(r.EntryBind) == nil {
				return entry, exit, fmt.Errorf("WildSpeed reverse requires a reachable entry host and entry bind IP")
			}
			e["dial"], x["dial"] = "exit", "exit"
			e["tunnel_listen"] = net.JoinHostPort(r.EntryBind, strconv.Itoa(r.TunnelPort))
			x["tunnel_connect"] = net.JoinHostPort(r.EntryHost, strconv.Itoa(r.TunnelPort))
			listener = e
		} else {
			e["dial"], x["dial"] = "entry", "entry"
			e["tunnel_connect"], x["tunnel_listen"] = endpoint, bind
		}
		if r.Carrier != "tcp" && r.ServerName != "" {
			e["sni"], x["sni"] = r.ServerName, r.ServerName
		}
		if r.Carrier == "ws" || r.Carrier == "wss" {
			e["ws_path"], x["ws_path"] = "/"+secret[:12], "/"+secret[:12]
			e["ws_credential"], x["ws_credential"] = secret[12:44], secret[12:44]
		}
		if r.Certificate != "" && r.KeyFile != "" {
			listener["cert_path"], listener["key_path"] = r.Certificate, r.KeyFile
		}
	}
	data, err := marshal(e)
	if err != nil {
		return entry, exit, err
	}
	entry.Config = string(data)
	data, err = marshal(x)
	if err != nil {
		return entry, exit, err
	}
	exit.Config = string(data)
	return entry, exit, nil
}
