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
	"sync"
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
	root           string
	binaries       map[Engine]string
	instances      map[string]*managedInstance
	certbotMu      sync.Mutex
	certCheckAfter map[string]time.Time
	certRenewal    <-chan tunnelCertificateRenewal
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
	r := &managedRuntime{root: root, binaries: binaries, instances: make(map[string]*managedInstance), certCheckAfter: make(map[string]time.Time)}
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
	if err := validateTransportProxy(spec); err != nil {
		return nil, err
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
	closeProxy := func() {}
	if i.manifest.Spec.Proxy != nil {
		closeProxy, err = startTransportProxy(ctx, *i.manifest.Spec.Proxy)
		if err != nil {
			log.Close()
			return err
		}
	}
	if err := cmd.Start(); err != nil {
		closeProxy()
		log.Close()
		return err
	}
	i.cmd = cmd
	i.done = make(chan struct{})
	done := i.done
	go func() { _ = cmd.Wait(); closeProxy(); _ = log.Close(); close(done) }()
	return nil
}

func (i *managedInstance) stop() {
	if i.alive() {
		_ = i.cmd.Process.Kill()
		<-i.done
	}
}
func (i *managedInstance) ready(ctx context.Context) error {
	deadline := time.NewTimer(45 * time.Second)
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
			return fmt.Errorf("%s engine readiness timeout: native status unavailable after 45s; inspect the instance log and check the listener, carrier and peer reachability", i.Engine)
		case <-ticker.C:
		}
	}
}
func (r *managedRuntime) deploy(ctx context.Context, id string, spec Deployment) error {
	if !validID(id) {
		return fmt.Errorf("invalid managed instance")
	}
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
	if _, err := r.ensureTunnelCertificate(ctx, spec.CertificateDomain, false); err != nil {
		return err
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

// An edit keeps the previous manifest on disk until the Controller has
// verified the complete pair. Replayed jobs are safe after an Agent restart.
func (r *managedRuntime) replace(ctx context.Context, id string, spec Deployment) error {
	old := r.instances[id]
	if old == nil {
		return fmt.Errorf("managed instance unavailable for edit")
	}
	backup := filepath.Join(r.root, id, "edit-backup.json")
	if _, err := os.Stat(backup); os.IsNotExist(err) {
		data, err := json.Marshal(old.manifest)
		if err != nil {
			return err
		}
		if err := atomicFile(backup, data); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return r.applyEdit(ctx, id, managedManifest{Spec: spec, Running: true})
}

func (r *managedRuntime) applyEdit(ctx context.Context, id string, manifest managedManifest) error {
	if _, err := r.ensureTunnelCertificate(ctx, manifest.Spec.CertificateDomain, false); err != nil {
		return err
	}
	old := r.instances[id]
	if old != nil {
		if reflect.DeepEqual(old.manifest, manifest) && old.alive() {
			return old.ready(ctx)
		}
		old.stop()
	}
	instance, err := r.prepare(id, manifest.Spec)
	if err != nil {
		if old != nil {
			if restored, restoreErr := r.prepare(id, old.manifest.Spec); restoreErr == nil {
				restored.manifest = old.manifest
				r.instances[id] = restored
				if restored.manifest.Running {
					_ = restored.start(ctx)
				}
			}
		}
		return err
	}
	instance.manifest = manifest
	if err := instance.save(); err != nil {
		return err
	}
	r.instances[id] = instance
	if !manifest.Running {
		return nil
	}
	if err := instance.start(ctx); err != nil {
		return err
	}
	return instance.ready(ctx)
}

func (r *managedRuntime) rollbackEdit(ctx context.Context, id string) error {
	if !validID(id) {
		return fmt.Errorf("invalid managed instance")
	}
	// Restart both peers during recovery, including an unchanged peer whose
	// previous transport sessions may have been invalidated by the failed edit.
	if instance := r.instances[id]; instance != nil {
		instance.stop()
	}
	backup := filepath.Join(r.root, id, "edit-backup.json")
	raw, err := os.ReadFile(backup)
	if os.IsNotExist(err) {
		instance := r.instances[id]
		if instance == nil {
			return fmt.Errorf("original instance unavailable")
		}
		return r.applyEdit(ctx, id, instance.manifest)
	}
	if err != nil {
		return err
	}
	var manifest managedManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return err
	}
	if err := r.applyEdit(ctx, id, manifest); err != nil {
		return err
	}
	return r.commitEdit(id)
}

func (r *managedRuntime) commitEdit(id string) error {
	if !validID(id) {
		return fmt.Errorf("invalid managed instance")
	}
	if err := os.Remove(filepath.Join(r.root, id, "edit-backup.json")); err != nil && !os.IsNotExist(err) {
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
		if _, err := r.ensureTunnelCertificate(ctx, i.manifest.Spec.CertificateDomain, false); err != nil {
			return err
		}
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
	// This directory is owned exclusively by the managed instance. Remove all
	// engine-created files, including partial writes and nested log artifacts.
	return os.RemoveAll(dir)
}
func (r *managedRuntime) observe(ctx context.Context) []InstanceStatus {
	r.renewTunnelCertificates(ctx)
	instances := make([]Instance, 0, len(r.instances))
	managed := make([]*managedInstance, 0, len(r.instances))
	for _, i := range r.instances {
		if i.manifest.Running && !i.alive() && time.Since(i.lastAttempt) > 10*time.Second {
			_ = i.start(ctx)
		}
		instances = append(instances, i.Instance)
		managed = append(managed, i)
	}
	result := observeInstances(ctx, instances)
	for index, i := range managed {
		s := &result[index]
		s.Managed = true
		s.State = "inactive"
		if i.alive() {
			s.State = "active"
		}
	}
	return result
}
func (r *managedRuntime) close() {
	for _, i := range r.instances {
		i.stop()
	}
}
