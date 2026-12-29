package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/pelletier/go-toml/v2"
)

type Engine string

var errStaleNativeTelemetry = errors.New("stale native telemetry")

const (
	WildPaqet Engine = "wildpaqet"
	WildGuard Engine = "wildguard"
	WildSpeed Engine = "wildspeed"
	WildBack  Engine = "wildback"
)

func validEngine(engine Engine) bool {
	return engine == WildPaqet || engine == WildGuard || engine == WildSpeed || engine == WildBack
}

// Instance is local agent configuration. Paths and service names never come
// from controller requests.
type Instance struct {
	ID             string       `json:"id"`
	Engine         Engine       `json:"engine"`
	Binary         string       `json:"binary"`
	Config         string       `json:"config"`
	Unit           string       `json:"unit,omitempty"`
	StatusEndpoint string       `json:"status_endpoint,omitempty"`
	Probe          *ProbeConfig `json:"probe,omitempty"`
}

type InstanceStatus struct {
	ID             string     `json:"id"`
	Engine         Engine     `json:"engine"`
	Pool           int        `json:"pool,omitempty"`
	Installed      bool       `json:"installed"`
	Managed        bool       `json:"managed"`
	ProbeAvailable bool       `json:"probe_available"`
	State          string     `json:"state"`
	Error          string     `json:"error,omitempty"`
	Telemetry      *Telemetry `json:"telemetry,omitempty"`
}

// Telemetry contains only allowlisted native fields, never pairing tokens,
// forwards, keys, or other engine configuration.
type Telemetry struct {
	Carrier       string `json:"carrier"`
	HealthyPool   int    `json:"healthy_pool"`
	TotalPool     int    `json:"total_pool"`
	ActiveStreams uint64 `json:"active_streams"`
	TXBytes       uint64 `json:"tx_bytes"`
	RXBytes       uint64 `json:"rx_bytes"`
}

func (i Instance) Observe(ctx context.Context) InstanceStatus {
	s := InstanceStatus{ID: i.ID, Engine: i.Engine, State: "unknown", Managed: i.Unit != "", ProbeAvailable: i.Probe != nil}
	if _, err := exec.LookPath(i.Binary); err != nil {
		s.Error = "engine executable unavailable"
		return s
	}
	s.Installed = true
	d, err := os.ReadFile(i.Config)
	if err != nil {
		s.Error = "configuration unavailable"
		return s
	}
	s.Pool, err = PoolSize(i.Engine, d)
	if err != nil {
		s.Error = "invalid pool configuration"
		return s
	}
	if i.Unit != "" {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "systemctl", "is-active", "--", i.Unit).Output()
		if err == nil && string(out) == "active\n" {
			s.State = "active"
		} else if string(out) == "inactive\n" {
			s.State = "inactive"
		} else if string(out) == "failed\n" {
			s.State = "failed"
			s.Error = "engine service failed"
			if detail := systemdFailureDetails(ctx, i.Unit); detail != "" {
				s.Error += ": " + detail
			}
		}
	}
	if i.StatusEndpoint != "" {
		telemetry, err := i.nativeStatus(ctx)
		if err != nil && s.Error == "" && s.State != "inactive" {
			s.Error = "native telemetry unavailable"
			if os.IsNotExist(err) {
				s.Error = "native telemetry file is missing"
			} else if os.IsPermission(err) {
				s.Error = "permission denied reading native telemetry"
			} else if errors.Is(err, errStaleNativeTelemetry) {
				s.Error = err.Error()
			}
		} else if err == nil {
			s.Telemetry = telemetry
		}
	}
	return s
}

// Poll independent engine statuses concurrently, with a bounded number of
// readers so a slow metrics endpoint cannot delay every subsequent instance.
func observeInstances(ctx context.Context, instances []Instance) []InstanceStatus {
	if len(instances) == 1 {
		return []InstanceStatus{instances[0].Observe(ctx)}
	}
	statuses := make([]InstanceStatus, len(instances))
	var wg sync.WaitGroup
	limit := make(chan struct{}, 8)
	for index, instance := range instances {
		limit <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-limit }()
			statuses[index] = instance.Observe(ctx)
		}()
	}
	wg.Wait()
	return statuses
}

func (i Instance) nativeStatus(ctx context.Context) (*Telemetry, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if i.Engine == WildPaqet || i.Engine == WildBack {
		info, err := os.Stat(i.StatusEndpoint)
		if err != nil {
			return nil, err
		}
		if time.Since(info.ModTime()) > 10*time.Second {
			return nil, errStaleNativeTelemetry
		}
		f, err := os.Open(i.StatusEndpoint)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		var status Telemetry
		if err := json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&status); err != nil {
			return nil, err
		}
		return &status, nil
	}
	if i.Engine == WildGuard {
		host, _, err := net.SplitHostPort(i.StatusEndpoint)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			return nil, fmt.Errorf("WildGuard metrics must use loopback IP and port")
		}
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+i.StatusEndpoint+"/status", nil)
		if err != nil {
			return nil, err
		}
		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("native status HTTP %d", res.StatusCode)
		}
		var native struct {
			Carrier string `json:"active_transport"`
			Healthy int    `json:"pool_healthy"`
			Size    int    `json:"pool_size"`
			Active  uint64 `json:"active_conns"`
			TX      uint64 `json:"bytes_tx"`
			RX      uint64 `json:"bytes_rx"`
		}
		if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&native); err != nil {
			return nil, err
		}
		return &Telemetry{native.Carrier, native.Healthy, native.Size, native.Active, native.TX, native.RX}, nil
	}
	if i.Engine == WildSpeed {
		out, err := exec.CommandContext(ctx, i.Binary, "status", "--socket", i.StatusEndpoint, "--json").Output()
		if err != nil {
			return nil, err
		}
		var native struct {
			Carrier string `json:"carrier"`
			Healthy int    `json:"lanes_up"`
			Size    int    `json:"target_lanes"`
			Active  uint64 `json:"streams"`
			TX      uint64 `json:"tx_total"`
			RX      uint64 `json:"rx_total"`
		}
		if err := json.Unmarshal(out, &native); err != nil {
			return nil, err
		}
		return &Telemetry{native.Carrier, native.Healthy, native.Size, native.Active, native.TX, native.RX}, nil
	}
	return nil, fmt.Errorf("native telemetry unavailable")
}

// PoolSize normalizes the explicit native pool settings. Zero means the
// configuration leaves the engine's version/role-specific default in effect.
func PoolSize(engine Engine, data []byte) (int, error) {
	var size, max int
	switch engine {
	case WildPaqet:
		var cfg struct {
			Transport struct {
				Conn int `yaml:"conn"`
			} `yaml:"transport"`
		}
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return 0, err
		}
		size, max = cfg.Transport.Conn, 256
	case WildGuard:
		var cfg struct {
			Pool struct {
				Size int `toml:"size"`
			} `toml:"pool"`
		}
		if err := toml.Unmarshal(data, &cfg); err != nil {
			return 0, err
		}
		size, max = cfg.Pool.Size, 16
	case WildSpeed:
		var cfg struct {
			Lanes int `toml:"lanes"`
		}
		if err := toml.Unmarshal(data, &cfg); err != nil {
			return 0, err
		}
		size, max = cfg.Lanes, 0
	case WildBack:
		var cfg struct {
			Direct struct {
				Pool int `toml:"pool"`
			} `toml:"direct"`
			Server struct {
				Pool int `toml:"wild_pool"`
			} `toml:"server"`
			Client struct {
				Pool int `toml:"connection_pool"`
			} `toml:"client"`
		}
		if err := toml.Unmarshal(data, &cfg); err != nil {
			return 0, err
		}
		size, max = cfg.Client.Pool, 256
		if cfg.Server.Pool > size {
			size = cfg.Server.Pool
		}
		if cfg.Direct.Pool > size {
			size = cfg.Direct.Pool
		}
	default:
		return 0, fmt.Errorf("unknown engine %q", engine)
	}
	if size < 0 || (max > 0 && size > max) {
		return 0, fmt.Errorf("pool size outside engine range")
	}
	return size, nil
}

// RenderPool produces a candidate native configuration without changing the
// running instance. All other parsed fields are preserved; the engine must
// still validate the candidate before it is applied.
func RenderPool(engine Engine, data []byte, size int) ([]byte, error) {
	if size < 1 {
		return nil, fmt.Errorf("pool size must be positive")
	}
	if _, err := PoolSize(engine, data); err != nil {
		return nil, err
	}
	var cfg map[string]any
	if engine == WildPaqet {
		if size > 256 {
			return nil, fmt.Errorf("WildPaqet pool limit is 256")
		}
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return nil, err
		}
		transport, ok := cfg["transport"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("missing transport configuration")
		}
		transport["conn"] = size
		return yaml.Marshal(cfg)
	}
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, fmt.Errorf("empty configuration")
	}
	if engine == WildGuard {
		if size > 16 {
			return nil, fmt.Errorf("WildGuard pool limit is 16")
		}
		pool, ok := cfg["pool"].(map[string]any)
		if !ok {
			pool = make(map[string]any)
			cfg["pool"] = pool
		}
		pool["size"] = size
	} else if engine == WildBack {
		if size > 256 {
			return nil, fmt.Errorf("WildBack pool limit is 256")
		}
		if direct, ok := cfg["direct"].(map[string]any); ok {
			direct["pool"] = size
		} else if client, ok := cfg["client"].(map[string]any); ok {
			client["connection_pool"] = size
		} else if server, ok := cfg["server"].(map[string]any); ok {
			server["wild_pool"] = size
		} else {
			return nil, fmt.Errorf("missing WildBack role")
		}
	} else {
		cfg["lanes"] = size
	}
	return toml.Marshal(cfg)
}

// Act operates on a locally allowlisted service. Start/stop are idempotent,
// permitting safe retries if a response is lost.
func (i Instance) Act(ctx context.Context, action string) error {
	if i.Unit == "" || (action != "start" && action != "stop") {
		return fmt.Errorf("unsupported service operation")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "systemctl", action, "--", i.Unit).Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("systemctl %s %s: %w", action, i.Unit, ctx.Err())
		}
		if detail := systemdFailureDetails(ctx, i.Unit); detail != "" {
			return fmt.Errorf("systemctl %s %s: %w (%s)", action, i.Unit, err, detail)
		}
		return fmt.Errorf("systemctl %s %s: %w", action, i.Unit, err)
	}
	return nil
}

func systemdFailureDetails(ctx context.Context, unit string) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "show", "--property=ActiveState,Result,ExecMainStatus", "--", unit).Output()
	if err != nil {
		return ""
	}
	var details []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok && value != "" && len(value) <= 32 && (key == "ActiveState" || key == "Result" || key == "ExecMainStatus") {
			details = append(details, line)
		}
	}
	return strings.Join(details, ", ")
}
