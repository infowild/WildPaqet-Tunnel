package control

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

const telegramTextLimit = 3800

type telegramAlert struct {
	Text   string    `json:"text"`
	SentAt time.Time `json:"sent_at"`
}

type telegramMonitor struct {
	online, nodes, active, tunnels, routes int
	issues                                 map[string]string
	servers, paths                         []string
}

var telegramSensitiveValue = regexp.MustCompile(`(?i)(bearer[ \t]+|(?:token|password|secret|api[_-]?key|private[_-]?key|psk)["']?[ \t]*[:=][ \t]*["']?)[^\s"'&,;]+`)

func (c *Controller) telegramMonitoring(now, started time.Time) telegramMonitor {
	result := telegramMonitor{nodes: len(c.nodes), tunnels: len(c.tunnels), issues: make(map[string]string)}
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
	addIssue := func(key, resource, cause string) {
		for _, credential := range credentials {
			if credential != "" {
				cause = strings.ReplaceAll(cause, credential, "[redacted]")
			}
		}
		cause = telegramSensitiveValue.ReplaceAllString(cause, "${1}[redacted]")
		result.issues[key] = resource + "\n" + boundedDiagnostic(strings.Join(strings.Fields(cause), " "), 650)
	}
	online := make(map[string]bool, len(c.nodes))
	reportedRoutes := make(map[string]bool)
	standbyTunnels := make(map[string]bool)
	for _, service := range c.services {
		for _, port := range service.Ports {
			for _, candidate := range port.Route.Candidates {
				if candidate.Standby {
					standbyTunnels[candidate.Instance] = true
				}
			}
		}
	}
	for id, node := range c.nodes {
		online[id] = !node.LastSeen.IsZero() && now.Sub(node.LastSeen) < time.Minute
		state := "offline"
		if online[id] {
			state = "online"
			result.online++
		} else if now.Sub(started) >= time.Minute || !node.LastSeen.IsZero() {
			reason := "No Agent heartbeat has been received. The server's underlying failure is unknown."
			if !node.LastSeen.IsZero() {
				reason = "No heartbeat in 60 seconds. Last report " + node.LastSeen.UTC().Format(time.RFC3339) + "."
			}
			addIssue("agent/"+id, "Agent "+id, reason)
		}
		result.servers = append(result.servers, id+" · "+state)
		result.routes += len(node.Routes)
		for _, route := range node.Routes {
			key := "route/" + id + "/" + route.ID
			reportedRoutes[key] = true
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
		path := label + " · " + tunnel.State
		if standbyTunnels[tunnel.ID] {
			path += " · standby"
		}
		if tunnel.State == "active" {
			if online[tunnel.Entry] && online[tunnel.Exit] {
				result.active++
			} else {
				path += " · Agent offline, state unconfirmed"
			}
		}
		result.paths = append(result.paths, path)
		if tunnel.Error != "" || tunnel.State == "failed" || strings.HasSuffix(tunnel.State, "_failed") {
			reason := tunnel.Error
			if reason == "" {
				reason = "Tunnel state: " + strings.ReplaceAll(tunnel.State, "_", " ") + "."
			}
			addIssue("tunnel/"+tunnel.ID, label, reason)
		} else if tunnel.State == "active" {
			for _, node := range []string{tunnel.Entry, tunnel.Exit} {
				if !online[node] {
					continue
				}
				instances := c.nodes[node].Instances
				index := slices.IndexFunc(instances, func(instance InstanceStatus) bool { return instance.ID == tunnel.ID })
				if index < 0 {
					addIssue("missing/"+node+"/"+tunnel.ID, label, node+" no longer reports the active tunnel instance.")
				} else if instances[index].State == "inactive" && instances[index].Error == "" {
					addIssue("missing/"+node+"/"+tunnel.ID, label, node+" reports the active tunnel instance is inactive.")
				}
			}
		}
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
			missing := online[service.Entry] && job.State == "succeeded" && job.Route != nil &&
				!reportedRoutes["route/"+service.Entry+"/"+port.Route.ID] && !c.mappingRemoving(service.ID, port.Route.ID)
			if port.Error == "" && port.State != "failed" && job.State != "failed" && !missing {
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
	return result
}

func (m telegramMonitor) status() string {
	return telegramStatusLine(m.online, m.nodes, m.active, m.tunnels, m.routes) + fmt.Sprintf("\nOpen issues: %d", len(m.issues))
}

func telegramList(heading string, lines []string) string {
	var result strings.Builder
	result.WriteString(heading)
	for index, line := range lines {
		if result.Len()+len(line)+2 > telegramTextLimit-72 {
			fmt.Fprintf(&result, "\n\n%d additional entries are available in the panel.", len(lines)-index)
			break
		}
		result.WriteString("\n\n")
		result.WriteString(line)
	}
	return result.String()
}

func (m telegramMonitor) incidentText() string {
	lines := make([]string, 0, len(m.issues))
	for _, issue := range m.issues {
		lines = append(lines, issue)
	}
	slices.Sort(lines)
	return telegramList(fmt.Sprintf("Open issues: %d", len(lines)), lines)
}

func (m telegramMonitor) notifications(sent map[string]telegramAlert, now time.Time) (string, map[string]telegramAlert) {
	changes := make(map[string]telegramAlert)
	text := "WildPaqet alerts"
	keys := make([]string, 0, len(m.issues)+len(sent))
	for key := range m.issues {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	var recovered []string
	for key := range sent {
		if _, exists := m.issues[key]; !exists {
			recovered = append(recovered, key)
		}
	}
	slices.Sort(recovered)
	keys = append(keys, recovered...)
	for _, key := range keys {
		issue, exists := m.issues[key]
		old := sent[key]
		var line string
		switch {
		case !exists:
			label, _, _ := strings.Cut(old.Text, "\n")
			line = "Cleared · " + label
		case old.Text == "":
			line = "New · " + issue
		case old.Text != issue && now.Sub(old.SentAt) >= 2*time.Minute:
			line = "Updated · " + issue
		default:
			continue
		}
		if len(text)+len(line)+2 > telegramTextLimit {
			break
		}
		text += "\n\n" + line
		changes[key] = telegramAlert{Text: issue, SentAt: now.UTC()}
	}
	if len(changes) == 0 {
		return "", nil
	}
	return text, changes
}
