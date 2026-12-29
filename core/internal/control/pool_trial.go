package control

import (
	"fmt"
	"math"
	"time"
)

// proposePool changes one variable by one connection. The new configuration
// is staged in parallel, and the route optimizer decides using measured trials.
// This is an exploratory policy, not an assumption that increasing pool helps.
func proposePool(current, limit int, m Measurement, cpu *float64) (int, error) {
	if current < 1 || current > limit || !m.Verified || m.Sent < 24 || m.Received <= 0 || m.Received > m.Sent || !positive(m.P95RTTMS) || !positive(m.UploadMbps) || !positive(m.DownloadMbps) {
		return 0, fmt.Errorf("baseline lacks a valid quality measurement")
	}
	loss := float64(m.Sent-m.Received) / float64(m.Sent)
	if loss > .01 || m.JitterMS > 20 || (cpu != nil && *cpu > 85) {
		if current > 1 {
			return current - 1, nil
		}
		return 0, fmt.Errorf("pool already minimal; investigate path quality")
	}
	if math.Min(m.UploadMbps, m.DownloadMbps) < 100 && current < limit {
		return current + 1, nil
	}
	return 0, fmt.Errorf("current measurements do not justify a pool trial")
}

func (c *Controller) preparePoolTrial(input TunnelRequest) (TunnelRequest, *RouteSpec, error) {
	baseline, ok := c.tunnels[input.TrialBaseline]
	if !ok || baseline.State != "active" || baseline.Settings == nil || baseline.Advanced || c.tunnelRemoving(baseline.ID) || c.routeRemoving(baseline.Entry, input.TrialRoute) {
		return input, nil, fmt.Errorf("select an active generated baseline tunnel")
	}
	if c.standbyOwnsRoute(baseline.Entry, input.TrialRoute) {
		return input, nil, fmt.Errorf("the standby plan manages this route's candidates")
	}
	for _, t := range c.tunnels {
		if t.CurrentJob != "" && t.TrialSpec != nil && t.TrialSpec.Node == baseline.Entry && t.TrialSpec.ID == input.TrialRoute {
			return input, nil, fmt.Errorf("another pool trial is pending")
		}
	}
	node := c.nodes[baseline.Entry]
	if !node.Online || time.Since(node.LastSeen) >= time.Minute {
		return input, nil, fmt.Errorf("baseline node unavailable")
	}
	var route *RouteStatus
	for index := range node.Routes {
		if node.Routes[index].ID == input.TrialRoute {
			route = &node.Routes[index]
			break
		}
	}
	if route == nil || route.Spec == nil || !route.Spec.Optimize || route.Active != baseline.ID {
		return input, nil, fmt.Errorf("select the active candidate of an optimization-enabled route with spare capacity")
	}
	for _, job := range c.jobs {
		if job.Node == baseline.Entry && job.Instance == route.ID && job.State == "pending" {
			return input, nil, fmt.Errorf("route operation already pending")
		}
	}
	var sample Measurement
	for _, m := range route.Measurements {
		if m.CandidateID == baseline.ID {
			sample = m
			break
		}
	}
	if sample.MeasuredAt.IsZero() || time.Since(sample.MeasuredAt) > routeTargets(route.Spec.IntervalSeconds).MaxAge {
		return input, nil, fmt.Errorf("baseline quality measurement is stale")
	}
	limit := 256
	if baseline.Engine == WildGuard {
		limit = 16
	}
	var cpu *float64
	if node.Resources != nil {
		cpu = node.Resources.CPUPercent
	}
	if exit := c.nodes[baseline.Exit]; exit.Resources != nil && exit.Resources.CPUPercent != nil && (cpu == nil || *exit.Resources.CPUPercent > *cpu) {
		cpu = exit.Resources.CPUPercent
	}
	pool, err := proposePool(baseline.Settings.Pool, limit, sample, cpu)
	if err != nil {
		return input, nil, err
	}
	for _, candidate := range route.Spec.Candidates {
		if t, ok := c.tunnels[candidate.Instance]; ok && t.Settings != nil && t.Engine == baseline.Engine && t.Exit == baseline.Exit && t.Carrier == baseline.Carrier && t.Settings.Pool == pool {
			return input, nil, fmt.Errorf("equivalent pool candidate is already in the route")
		}
	}
	req := *baseline.Settings
	req.ID = input.ID
	req.Pool = pool
	req.TunnelPort = input.TunnelPort
	req.EntryForward = input.EntryForward
	req.ProbeForward = input.ProbeForward
	req.ProbeURL = input.ProbeURL
	req.ProbeToken = input.ProbeToken
	req.EntryMetrics = input.EntryMetrics
	req.ExitMetrics = input.ExitMetrics
	req.TrialRoute = input.TrialRoute
	req.TrialBaseline = input.TrialBaseline
	req.AutoSetup = input.AutoSetup
	if req.TunnelPort == baseline.Settings.TunnelPort || req.EntryForward == baseline.Forward || req.ProbeForward == baseline.Settings.ProbeForward {
		return input, nil, fmt.Errorf("trial must use independent ports")
	}
	spec := *route.Spec
	spec.Candidates = append(append([]RouteCandidate(nil), spec.Candidates...), RouteCandidate{Instance: req.ID, Address: req.EntryForward, Standby: spec.isStandby(baseline.ID), StandbyDisabled: !spec.automaticCandidate(baseline.ID)})
	if err := spec.Validate(); err != nil {
		return input, nil, err
	}
	return req, &spec, nil
}
