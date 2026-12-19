package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"time"

	"github.com/pelletier/go-toml/v2"
	"paqet/internal/conf"
)

type managedManifest struct {
	Spec    Deployment `json:"spec"`
	Running bool       `json:"running"`
}
type managedInstance struct {
	Instance
	manifest    managedManifest
	cmd         *exec.Cmd
	done        chan struct{}
	lastAttempt time.Time
}
type managedRuntime struct {
	root      string
	binaries  map[Engine]string
	instances map[string]*managedInstance
}

func atomicFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".wildcontrol-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func openManaged(root string, binaries map[Engine]string) (*managedRuntime, error) {
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("managed root must be absolute")
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	r := &managedRuntime{root: root, binaries: binaries, instances: make(map[string]*managedInstance)}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() || !validID(e.Name()) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, e.Name(), "manifest.json"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var m managedManifest
		if err := json.Unmarshal(data, &m); err != nil {
			return nil, err
		}
		i, err := r.prepare(e.Name(), m.Spec)
		if err != nil {
			return nil, err
		}
		i.manifest = m
		r.instances[e.Name()] = i
	}
	return r, nil
}

func (r *managedRuntime) prepare(id string, spec Deployment) (*managedInstance, error) {
	if !validID(id) || len(spec.Config) == 0 {
		return nil, fmt.Errorf("invalid managed instance")
	}
	binary := r.binaries[spec.Engine]
	if binary == "" || !filepath.IsAbs(binary) {
		return nil, fmt.Errorf("engine is not locally allowlisted")
	}
	if _, err := exec.LookPath(binary); err != nil {
		return nil, fmt.Errorf("engine executable unavailable")
	}
	dir := filepath.Join(r.root, id)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	i := &managedInstance{Instance: Instance{ID: id, Engine: spec.Engine, Binary: binary, Config: filepath.Join(dir, "native.conf"), Probe: spec.Probe}, manifest: managedManifest{Spec: spec, Running: true}}
	data := []byte(spec.Config)
	switch spec.Engine {
	case WildPaqet:
		i.StatusEndpoint = filepath.Join(dir, "status.json")
	case WildBack:
		var config map[string]any
		if err := toml.Unmarshal(data, &config); err != nil {
			return nil, fmt.Errorf("invalid WildBack TOML")
		}
		if err := validateWildBack(config); err != nil {
			return nil, err
		}
		i.StatusEndpoint = filepath.Join(dir, "status.json")
	case WildGuard, WildSpeed:
		var config map[string]any
		if err := toml.Unmarshal(data, &config); err != nil {
			return nil, fmt.Errorf("invalid native TOML configuration")
		}
		if config == nil {
			return nil, fmt.Errorf("empty native configuration")
		}
		if spec.Engine == WildGuard {
			endpoint, ok := config["metrics_addr"].(string)
			if !ok {
				return nil, fmt.Errorf("WildGuard metrics address required")
			}
			host, _, err := splitEndpoint(endpoint)
			if err != nil || !net.ParseIP(host).IsLoopback() {
				return nil, fmt.Errorf("WildGuard metrics must bind loopback")
			}
			i.StatusEndpoint = endpoint
		} else {
			i.StatusEndpoint = filepath.Join(dir, "control.sock")
			config["control_socket"] = i.StatusEndpoint
			var err error
			data, err = toml.Marshal(config)
			if err != nil {
				return nil, err
			}
		}
	default:
		return nil, fmt.Errorf("unsupported engine")
	}
	if _, err := PoolSize(spec.Engine, data); err != nil {
		return nil, fmt.Errorf("invalid native pool configuration")
	}
	if err := atomicFile(i.Config, data); err != nil {
		return nil, err
	}
	if spec.Engine == WildPaqet {
		if _, err := conf.LoadFromFile(i.Config); err != nil {
			return nil, fmt.Errorf("WildPaqet configuration rejected")
		}
	}
	if spec.Engine == WildSpeed {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := exec.CommandContext(ctx, binary, "check", "-c", i.Config).Run(); err != nil {
			return nil, fmt.Errorf("WildSpeed configuration rejected")
		}
	}
	if spec.Engine == WildBack {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := exec.CommandContext(ctx, binary, "-check", "-c", i.Config).Run(); err != nil {
			return nil, fmt.Errorf("WildBack configuration rejected")
		}
	}
	return i, nil
}

func (i *managedInstance) save() error {
	data, err := json.Marshal(i.manifest)
	if err != nil {
		return err
	}
	return atomicFile(filepath.Join(filepath.Dir(i.Config), "manifest.json"), data)
}
func (i *managedInstance) alive() bool {
	if i.done == nil {
		return false
	}
	select {
	case <-i.done:
		return false
	default:
		return true
	}
}

func (i *managedInstance) start(ctx context.Context) error {
	if i.alive() {
		return nil
	}
	i.lastAttempt = time.Now()
	if err := i.preflightPorts(ctx); err != nil {
		return err
	}
	args := []string{"run", "-c", i.Config}
	if i.Engine == WildPaqet {
		args = append(args, "--status-file", i.StatusEndpoint)
		_ = os.Remove(i.StatusEndpoint)
	}
	if i.Engine == WildBack {
		args = []string{"-c", i.Config, "-status-file", i.StatusEndpoint}
		_ = os.Remove(i.StatusEndpoint)
	}
	log, err := os.OpenFile(filepath.Join(filepath.Dir(i.Config), "engine.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, i.Binary, args...)
	configureManagedProcess(cmd)
	writer := &boundedLog{file: log}
	cmd.Stdout, cmd.Stderr = writer, writer
	if err := cmd.Start(); err != nil {
		log.Close()
		return err
	}
	i.cmd = cmd
	i.done = make(chan struct{})
	done := i.done
	go func() { _ = cmd.Wait(); _ = log.Close(); close(done) }()
	return nil
}

func (i *managedInstance) stop() {
	if i.alive() {
		_ = i.cmd.Process.Kill()
		<-i.done
	}
}
func (i *managedInstance) ready(ctx context.Context) error {
	deadline := time.NewTimer(20 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if !i.alive() {
			return fmt.Errorf("engine exited")
		}
		if _, err := i.nativeStatus(ctx); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("engine readiness timeout")
		case <-ticker.C:
		}
	}
}
func (r *managedRuntime) deploy(ctx context.Context, id string, spec Deployment) error {
	if old, ok := r.instances[id]; ok {
		if !reflect.DeepEqual(old.manifest.Spec, spec) {
			return fmt.Errorf("instance already exists with different configuration")
		}
		old.manifest.Running = true
		if err := old.save(); err != nil {
			return err
		}
		if err := old.start(ctx); err != nil {
			return err
		}
		if err := old.ready(ctx); err != nil {
			old.stop()
			old.manifest.Running = false
			_ = old.save()
			return err
		}
		return nil
	}
	i, err := r.prepare(id, spec)
	if err != nil {
		return err
	}
	if err := i.save(); err != nil {
		return err
	}
	r.instances[id] = i
	if err := i.start(ctx); err != nil {
		return err
	}
	if err := i.ready(ctx); err != nil {
		i.stop()
		i.manifest.Running = false
		_ = i.save()
		return err
	}
	return nil
}
func (r *managedRuntime) act(ctx context.Context, id, action string) error {
	i := r.instances[id]
	if i == nil {
		if action == "remove" {
			return r.clean(id)
		}
		return fmt.Errorf("managed instance not found")
	}
	switch action {
	case "start":
		i.manifest.Running = true
		if err := i.save(); err != nil {
			return err
		}
		if err := i.start(ctx); err != nil {
			return err
		}
		if err := i.ready(ctx); err != nil {
			i.stop()
			i.manifest.Running = false
			_ = i.save()
			return err
		}
		return nil
	case "stop", "remove":
		i.manifest.Running = false
		if err := i.save(); err != nil {
			return err
		}
		i.stop()
		if action == "remove" {
			if err := r.clean(id); err != nil {
				return err
			}
			delete(r.instances, id)
		}
		return nil
	default:
		return fmt.Errorf("unsupported managed operation")
	}
}
func (r *managedRuntime) clean(id string) error {
	if !validID(id) {
		return fmt.Errorf("invalid managed instance")
	}
	dir := filepath.Join(r.root, id)
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("invalid managed directory")
	}
	for _, name := range []string{"native.conf", "status.json", "control.sock", "engine.log", "manifest.json"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return os.Remove(dir)
}
func (r *managedRuntime) observe(ctx context.Context) []InstanceStatus {
	var result []InstanceStatus
	for _, i := range r.instances {
		if i.manifest.Running && !i.alive() && time.Since(i.lastAttempt) > 10*time.Second {
			_ = i.start(ctx)
		}
		s := i.Observe(ctx)
		s.Managed = true
		s.State = "inactive"
		if i.alive() {
			s.State = "active"
		}
		result = append(result, s)
	}
	return result
}
func (r *managedRuntime) close() {
	for _, i := range r.instances {
		i.stop()
	}
}
