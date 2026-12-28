package control

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// Local entry readiness is independent of controller connectivity. It is
// consumed by keepalived or an authorized local health-check proxy.
func validHealthAddress(address string) bool {
	host, _, err := splitEndpoint(address)
	return err == nil && net.ParseIP(host).IsLoopback()
}

func validEntryIP(address string) bool {
	ip, err := netip.ParseAddr(address)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast()
}

func localEntryIPs() map[string]bool {
	result := make(map[string]bool)
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return result
	}
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil && prefix.Addr().Is4() {
			result[prefix.Addr().String()] = true
		}
	}
	return result
}

func (r *routeRuntime) readyLocked(now time.Time) bool {
	if r.status.Active == "" || !r.status.Health[r.status.Active] || r.status.HealthCheckedAt.IsZero() || now.Sub(r.status.HealthCheckedAt) > 20*time.Second {
		return false
	}
	if r.spec.Protocol != "udp" && !r.tcpReady.Load() {
		return false
	}
	if (r.spec.Protocol == "udp" || r.spec.Protocol == "both") && !r.udpReady.Load() {
		return false
	}
	for _, m := range r.status.Measurements {
		if m.CandidateID == r.status.Active && m.Verified && !m.MeasuredAt.After(now) && now.Sub(m.MeasuredAt) <= routeTargets(r.spec.IntervalSeconds).MaxAge {
			return true
		}
	}
	return false
}

func (a *Agent) healthHandler() http.Handler {
	mux := http.NewServeMux()
	writeReadiness := func(w http.ResponseWriter, ids []string) {
		w.Header().Set("Cache-Control", "no-store")
		if len(ids) == 0 || len(ids) > 16 {
			http.Error(w, "choose up to sixteen routes", http.StatusBadRequest)
			return
		}
		seen := make(map[string]bool, len(ids))
		for _, id := range ids {
			if !validID(id) || seen[id] {
				http.Error(w, "route IDs must be valid and distinct", http.StatusBadRequest)
				return
			}
			seen[id] = true
		}
		a.routesMu.RLock()
		defer a.routesMu.RUnlock()
		for _, id := range ids {
			route := a.routes[id]
			if route != nil {
				route.mu.RLock()
				ready := route.readyLocked(time.Now())
				route.mu.RUnlock()
				if ready {
					continue
				}
			}
			http.Error(w, "route unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
	mux.HandleFunc("GET /ready/{route}", func(w http.ResponseWriter, req *http.Request) {
		writeReadiness(w, []string{req.PathValue("route")})
	})
	mux.HandleFunc("GET /ready-set", func(w http.ResponseWriter, req *http.Request) {
		writeReadiness(w, req.URL.Query()["route"])
	})
	return mux
}

func (a *Agent) startHealth() (func(), error) {
	if a.HealthListen == "" {
		return func() {}, nil
	}
	if !validHealthAddress(a.HealthListen) {
		return nil, fmt.Errorf("entry health endpoint must bind a loopback IP")
	}
	listener, err := net.Listen("tcp", a.HealthListen)
	if err != nil {
		return nil, fmt.Errorf("could not bind entry health listener: %w", err)
	}
	server := &http.Server{Handler: a.healthHandler(), ReadHeaderTimeout: time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: 4 << 10}
	go func() { _ = server.Serve(listener) }()
	return func() { _ = server.Close() }, nil
}

// CheckRouteReady is intentionally loopback-only and never follows redirects
// or uses environment proxies. It is suitable for an unprivileged VRRP check.
func CheckRouteReady(healthAddress, routeID string) error {
	if !validHealthAddress(healthAddress) || !validID(routeID) {
		return fmt.Errorf("invalid local route health check")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+healthAddress+"/ready/"+routeID, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("entry route health unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("entry route is not ready")
	}
	return nil
}
