package control

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	telegramTextLimit        = 3800
	telegramRecoveryLimit    = 64
	telegramAlertsPerMessage = 5
)

type telegramAlert struct {
	Text         string    `json:"text"`
	SentAt       time.Time `json:"sent_at"`
	StartedAt    time.Time `json:"started_at,omitzero"`
	NotifiedText string    `json:"notified_text,omitempty"`
}

type telegramIncident struct {
	Key        string    `json:"key"`
	Text       string    `json:"text"`
	StartedAt  time.Time `json:"started_at"`
	ResolvedAt time.Time `json:"resolved_at,omitzero"`
	Pending    bool      `json:"pending,omitempty"`
}

type telegramMonitor struct {
	online, nodes, active, disrupted, tunnels, routes, standbyActive int
	observedAt                                                       time.Time
	issues                                                           map[string]string
	starts                                                           map[string]time.Time
	ends                                                             map[string]time.Time
	servers, paths, ports                                            []string
}

var telegramSensitiveValue = regexp.MustCompile(`(?i)(bearer[ \t]+|(?:token|password|secret|api[_-]?key|private[_-]?key|psk)["']?[ \t]*[:=][ \t]*["']?)[^\s"'&,;]+`)

func (c *Controller) telegramMonitoring(now, started time.Time) telegramMonitor {
	result := telegramMonitor{
		nodes: len(c.nodes), tunnels: len(c.tunnels), observedAt: now,
		issues: make(map[string]string), starts: make(map[string]time.Time), ends: make(map[string]time.Time),
	}
	credentials := make([]string, 0, 2+len(c.tokens)+len(c.profiles))
	credentials = append(credentials, c.admin)
	if c.telegram != nil {
		credentials = append(credentials, c.telegram.Token, c.telegram.Code)
	}
	for _, token := range c.tokens {
		credentials = append(credentials, token)
	}
	for _, profile := range c.profiles {
		credentials = append(credentials, profile.ProbeToken)
	}
	safe := func(value string) string {
		for _, credential := range credentials {
			if credential != "" {
				value = strings.ReplaceAll(value, credential, "[redacted]")
			}
		}
		return strings.Join(strings.Fields(telegramSensitiveValue.ReplaceAllString(value, "${1}[redacted]")), " ")
	}
	addIssue := func(key, resource, cause string) {
		result.issues[key] = boundedDiagnostic(safe(resource), 180) + "\n" + boundedDiagnostic(safe(cause), 460)
	}
	for _, incident := range c.routeIncidents {
		key := "route/" + incident.Node + "/" + incident.Route
		if incident.EndedAt == nil {
			result.starts[key] = incident.StartedAt
		} else if incident.EndedAt.After(result.ends[key]) {
			result.ends[key] = *incident.EndedAt
		}
	}
	online := make(map[string]bool, len(c.nodes))
	reportedRoutes := make(map[string]RouteStatus)
	standbyTunnels := make(map[string]bool)
	standbyListeners := make(map[string]bool)
	serving := make(map[string]bool)
	for _, service := range c.services {
		for _, port := range service.Ports {
			if service.Primary != "" {
				standbyListeners["route/"+service.Entry+"/"+port.Route.ID] = true
			}
			for _, candidate := range port.Route.Candidates {
				if candidate.Standby {
					standbyTunnels[candidate.Instance] = true
				}
			}
		}
	}
	for id, node := range c.nodes {
		key := "agent/" + id
		if !node.LastSeen.IsZero() {
			result.ends[key] = node.LastSeen
		}
		online[id] = !node.LastSeen.IsZero() && now.Sub(node.LastSeen) < time.Minute
		state := "offline"
		if online[id] {
			state = "online"
			result.online++
		} else if now.Sub(started) >= time.Minute || !node.LastSeen.IsZero() {
			reason := "No Agent heartbeat has been received. The server's underlying failure is unknown."
			if !node.LastSeen.IsZero() {
				reason = "No heartbeat in 60 seconds. Last report " + node.LastSeen.UTC().Format(time.RFC3339) + "."
				result.starts[key] = node.LastSeen.Add(time.Minute)
			}
			addIssue(key, "Agent "+id, reason)
		}
		name := safe(id)
		if node.DisplayName != "" && node.DisplayName != id {
			name = boundedDiagnostic(safe(node.DisplayName), 100) + " (" + name + ")"
		}
		last := "No heartbeat yet"
		if !node.LastSeen.IsZero() {
			last = "Last heartbeat " + telegramTime(node.LastSeen)
		}
		result.servers = append(result.servers, fmt.Sprintf("%s · %s\n%s · %d engines · %d listeners",
			name, state, last, len(node.Engines), len(node.Routes)))
		result.routes += len(node.Routes)
		for _, route := range node.Routes {
			key := "route/" + id + "/" + route.ID
			reportedRoutes[key] = route
			label := "Public listener " + id + "/" + route.ID
			standby := false
			if route.Spec != nil {
				label += " · " + route.Spec.Listen + " · " + routeProtocol(*route.Spec)
				standby = route.Spec.isStandby(route.Active)
			}
			if !online[id] {
				if c.telegram != nil && c.telegram.Alerts[key].Text != "" {
					addIssue(key, label, "The Entry Agent is offline. Listener recovery has not been verified.")
				}
				continue
			}
			if route.Ready && route.Active != "" {
				serving[route.Active] = true
				if standby || (standbyListeners[key] && route.OwnsVirtualIP) {
					result.standbyActive++
				}
			}
			if !route.Ready || strings.HasPrefix(route.Reason, routeTrafficFailurePrefix) || standby {
				reason := observedRouteIncident(id, route, now).Reason
				if standby {
					reason = "Standby " + route.Active + " is serving traffic. " + reason
					if route.Previous != "" {
						reason += " Previous path: " + route.Previous + "."
					}
				}
				addIssue(key, label, reason)
			}
		}
		if !online[id] {
			continue
		}
		for _, instance := range node.Instances {
			if instance.Error != "" || instance.State == "failed" {
				reason := instance.Error
				if reason == "" {
					reason = "Engine reports failed without a detailed cause."
				}
				addIssue("engine/"+id+"/"+instance.ID, fmt.Sprintf("Engine %s · %s/%s", instance.Engine, id, instance.ID), reason)
			}
		}
	}
	for _, tunnel := range c.tunnels {
		label := fmt.Sprintf("Tunnel %s · %s → %s · %s/%s", tunnel.ID, tunnel.Entry, tunnel.Exit, tunnel.Engine, tunnel.Carrier)
		status := tunnel.State
		degraded := tunnel.Error != "" || tunnel.State == "failed" || strings.HasSuffix(tunnel.State, "_failed")
		if degraded {
			reason := tunnel.Error
			if reason == "" {
				reason = "Tunnel state: " + strings.ReplaceAll(tunnel.State, "_", " ") + "."
			}
			addIssue("tunnel/"+tunnel.ID, label, reason)
		} else if tunnel.State == "active" {
			for _, node := range []string{tunnel.Entry, tunnel.Exit} {
				if !online[node] {
					degraded = true
					status = "Agent offline · unconfirmed"
					continue
				}
				instances := c.nodes[node].Instances
				index := slices.IndexFunc(instances, func(instance InstanceStatus) bool { return instance.ID == tunnel.ID })
				if index < 0 {
					degraded = true
					addIssue("missing/"+node+"/"+tunnel.ID, label, node+" no longer reports the active tunnel instance.")
				} else if instance := instances[index]; instance.State == "inactive" || instance.State == "failed" || instance.Error != "" {
					degraded = true
					if instance.State == "inactive" && instance.Error == "" {
						addIssue("missing/"+node+"/"+tunnel.ID, label, node+" reports the active tunnel instance is inactive.")
					}
				}
			}
		}
		if degraded {
			result.disrupted++
			if status == "active" {
				status = "degraded"
			}
		} else if tunnel.State == "active" {
			result.active++
		}
		switch {
		case standbyTunnels[tunnel.ID] && serving[tunnel.ID]:
			status += " · standby serving traffic"
		case standbyTunnels[tunnel.ID]:
			status += " · standby"
		case serving[tunnel.ID]:
			status += " · serving traffic"
		}
		result.paths = append(result.paths, safe(label)+"\n"+safe(status))
	}
	for _, group := range c.entryGroups {
		var owners []string
		for _, id := range group.Members {
			if !online[id] {
				continue
			}
			for _, route := range c.nodes[id].Routes {
				if route.ID == group.ID && route.OwnsVirtualIP {
					owners = append(owners, id+" ("+route.VirtualIP+")")
				}
			}
		}
		if len(owners) > 1 {
			addIssue("vip/"+group.ID, "Entry group "+group.ID, "Conflicting virtual IP ownership reported by "+strings.Join(owners, ", ")+".")
		}
	}
	for _, service := range c.services {
		for _, port := range service.Ports {
			job := c.jobs[port.RouteJob]
			route, reported := reportedRoutes["route/"+service.Entry+"/"+port.Route.ID]
			missing := online[service.Entry] && job.State == "succeeded" && job.Route != nil &&
				!reported && !c.mappingRemoving(service.ID, port.Route.ID)
			failed := port.Error != "" || port.State == "failed" || job.State == "failed"
			state := strings.ReplaceAll(port.State, "_", " ")
			active := "—"
			if online[service.Entry] && route.Active != "" {
				active = route.Active
			}
			switch {
			case missing:
				state = "listener missing"
			case failed:
				state = "publication failed"
			case !online[service.Entry]:
				state = "Entry offline · live state unconfirmed"
			case route.Ready && strings.HasPrefix(route.Reason, routeTrafficFailurePrefix):
				state = "degraded · traffic failure"
			case route.Ready && port.Route.isStandby(active):
				state = "ready · using standby tunnel"
			case route.Ready:
				state = "ready"
			case reported:
				state = "listener not ready"
			}
			result.ports = append(result.ports, telegramPortLine(service, port.Route, state, active, safe))
			if !failed && !missing {
				continue
			}
			reason := port.Error
			if job.Error != "" {
				reason = job.Error
			}
			if reason == "" && missing {
				reason = "The Controller recorded successful publication, but the Entry Agent no longer reports the listener."
			} else if reason == "" {
				reason = "The Controller reports publication failed without a detailed cause."
			}
			addIssue("service/"+service.Entry+"/"+port.Route.ID, "Service "+service.ID+" · "+port.Route.Listen, reason)
		}
	}
	if c.telegram != nil {
		// A disconnected Agent cannot confirm recovery. Keep its prior
		// listener and engine alerts open until a fresh report arrives.
		for key, previous := range c.telegram.Alerts {
			if _, active := result.issues[key]; active {
				continue
			}
			category, rest, _ := strings.Cut(key, "/")
			node, _, _ := strings.Cut(rest, "/")
			switch category {
			case "agent", "engine", "route", "missing", "service":
				if _, known := online[node]; known && !online[node] {
					result.issues[key] = previous.Text
				}
			}
		}
	}
	slices.Sort(result.paths)
	slices.Sort(result.servers)
	slices.Sort(result.ports)
	return result
}

func telegramPortLine(service ServicePlan, spec RouteSpec, state, active string, safe func(string) string) string {
	title := fmt.Sprintf("%s · %s · %s\nEntry %s · %s\nActive path: %s",
		safe(service.ID), safe(spec.Listen), safe(routeProtocol(spec)), safe(service.Entry), safe(state), safe(active))
	if service.Primary != "" {
		automation := "automatic switch off"
		if !spec.EntryStandbyDisabled {
			automation = "automatic switch on"
		}
		title += "\nStandby for " + safe(service.Primary) + " · " + automation
	}
	var standby []string
	for _, candidate := range spec.Candidates {
		if candidate.Standby {
			mode := "auto"
			if candidate.StandbyDisabled {
				mode = "manual"
			}
			standby = append(standby, safe(candidate.Instance)+" ("+mode+")")
		}
	}
	if len(standby) > 0 {
		title += "\nStandby paths: " + boundedDiagnostic(strings.Join(standby, ", "), 350)
	}
	return title
}

func (i telegramIncident) id() string {
	sum := sha256.Sum256([]byte(i.Key + "\x00" + i.StartedAt.UTC().Format(time.RFC3339Nano)))
	return hex.EncodeToString(sum[:12])
}

func (m telegramMonitor) incident(key, text string, alert telegramAlert, now time.Time) telegramIncident {
	start := alert.StartedAt
	if start.IsZero() {
		start = alert.SentAt
		if recorded := m.starts[key]; !recorded.IsZero() && (start.IsZero() || recorded.Before(start)) {
			start = recorded
		}
	}
	if start.IsZero() {
		start = now
	}
	return telegramIncident{Key: key, Text: text, StartedAt: start.UTC()}
}

func (m telegramMonitor) notifications(state *telegramState, now time.Time) (telegramPage, []telegramIncident) {
	var changes []telegramIncident
	var notices []telegramNotice
	keys := make([]string, 0, len(m.issues))
	for key := range m.issues {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if len(notices) == telegramAlertsPerMessage {
			break
		}
		issue := m.issues[key]
		old := state.Alerts[key]
		prefix := "New · "
		switch {
		case old.SentAt.IsZero():
		case old.NotifiedText != "" && now.Sub(old.SentAt) >= 2*time.Minute:
			prefix = "Updated · "
		default:
			continue
		}
		incident := m.incident(key, issue, old, now)
		label, cause, _ := strings.Cut(issue, "\n")
		line := prefix + label + "\nStarted: " + telegramTime(incident.StartedAt) + "\n" + cause
		notices = append(notices, telegramNotice{ID: incident.id(), Text: line})
		changes = append(changes, incident)
	}
	for _, incident := range state.Recovered {
		if len(notices) == telegramAlertsPerMessage {
			break
		}
		if !incident.Pending {
			continue
		}
		label, _, _ := strings.Cut(incident.Text, "\n")
		line := "Cleared · " + label + "\nRecovered: " + telegramTime(incident.ResolvedAt) + "\nDuration: " + incident.duration(now)
		notices = append(notices, telegramNotice{ID: incident.id(), Text: line})
		changes = append(changes, incident)
	}
	if len(changes) == 0 {
		return telegramPage{}, nil
	}
	return telegramNoticePage(notices), changes
}
