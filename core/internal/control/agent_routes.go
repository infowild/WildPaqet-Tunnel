package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
)

func (a *Agent) loadRoutes(ctx context.Context, client *http.Client) error {
	a.routesMu.Lock()
	defer a.routesMu.Unlock()
	a.routes = make(map[string]*routeRuntime)
	a.routeSpecs = make(map[string]RouteSpec)
	data, err := os.ReadFile(filepath.Join(a.ManagedRoot, "routes.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, &a.routeSpecs); err != nil || a.routeSpecs == nil {
		return fmt.Errorf("invalid local route state")
	}
	for id, spec := range a.routeSpecs {
		if id != spec.ID {
			return fmt.Errorf("invalid local route ID")
		}
		r, err := a.launchRoute(ctx, client, spec)
		if err != nil {
			for _, old := range a.routes {
				old.stop()
			}
			return err
		}
		a.routes[id] = r
	}
	return nil
}

func (a *Agent) launchRoute(ctx context.Context, client *http.Client, spec RouteSpec) (*routeRuntime, error) {
	probes, err := a.routeProbes(spec)
	if err != nil {
		return nil, err
	}
	return startRoute(ctx, spec, probes, client)
}

func (a *Agent) routeProbes(spec RouteSpec) (map[string]ProbeConfig, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if spec.Node != a.ID {
		return nil, fmt.Errorf("route belongs to another node")
	}
	probes := make(map[string]ProbeConfig)
	for _, c := range spec.Candidates {
		instance := a.managed.instances[c.Instance]
		if instance == nil || instance.Probe == nil {
			return nil, fmt.Errorf("missing managed candidate probe")
		}
		probes[c.Instance] = *instance.Probe
	}
	return probes, nil
}

func (a *Agent) installRoute(ctx context.Context, client *http.Client, spec RouteSpec) error {
	a.routesMu.Lock()
	defer a.routesMu.Unlock()
	if old, ok := a.routeSpecs[spec.ID]; ok {
		if reflect.DeepEqual(old, spec) {
			return nil
		}
		oldProtocol, newProtocol := old.Protocol, spec.Protocol
		if oldProtocol == "" {
			oldProtocol = "tcp"
		}
		if newProtocol == "" {
			newProtocol = "tcp"
		}
		if old.Listen != spec.Listen || oldProtocol != newProtocol {
			return fmt.Errorf("changing listener requires a new route ID")
		}
		route := a.routes[spec.ID]
		_, probes, _ := route.settings()
		if !onlyStandbyAutomationChanged(old, spec) {
			var err error
			probes, err = a.routeProbes(spec)
			if err != nil {
				return err
			}
		}
		a.routeSpecs[spec.ID] = spec
		data, err := json.Marshal(a.routeSpecs)
		if err == nil {
			err = atomicFile(filepath.Join(a.ManagedRoot, "routes.json"), data)
		}
		if err != nil {
			a.routeSpecs[spec.ID] = old
			return err
		}
		route.replace(spec, probes)
		return nil
	}
	route, err := a.launchRoute(ctx, client, spec)
	if err != nil {
		return err
	}
	a.routeSpecs[spec.ID] = spec
	data, err := json.Marshal(a.routeSpecs)
	if err == nil {
		err = atomicFile(filepath.Join(a.ManagedRoot, "routes.json"), data)
	}
	if err != nil {
		delete(a.routeSpecs, spec.ID)
		route.stop()
		return err
	}
	a.routes[spec.ID] = route
	return nil
}

func onlyStandbyAutomationChanged(a, b RouteSpec) bool {
	if len(a.Candidates) != len(b.Candidates) {
		return false
	}
	changed := a.EntryStandbyDisabled != b.EntryStandbyDisabled
	a.EntryStandbyDisabled = b.EntryStandbyDisabled
	a.Candidates = slices.Clone(a.Candidates)
	for index := range a.Candidates {
		disabled := b.Candidates[index].StandbyDisabled
		changed = changed || a.Candidates[index].StandbyDisabled != disabled
		a.Candidates[index].StandbyDisabled = disabled
	}
	return changed && reflect.DeepEqual(a, b) && b.Validate() == nil
}

func (a *Agent) removeRoute(id string) error {
	a.routesMu.Lock()
	defer a.routesMu.Unlock()
	old, ok := a.routeSpecs[id]
	if !ok {
		return nil
	}
	delete(a.routeSpecs, id)
	var err error
	if len(a.routeSpecs) == 0 {
		err = os.Remove(filepath.Join(a.ManagedRoot, "routes.json"))
		if os.IsNotExist(err) {
			err = nil
		}
	} else {
		var data []byte
		data, err = json.Marshal(a.routeSpecs)
		if err == nil {
			err = atomicFile(filepath.Join(a.ManagedRoot, "routes.json"), data)
		}
	}
	if err != nil {
		a.routeSpecs[id] = old
		return err
	}
	if r := a.routes[id]; r != nil {
		r.stop()
	}
	delete(a.routes, id)
	return nil
}
