package control

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

type routeIncident struct {
	Node      string     `json:"node"`
	Route     string     `json:"route"`
	Listener  string     `json:"listener,omitempty"`
	Reason    string     `json:"reason"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
}

const resolvedRouteIncidentLimit = 256

func boundedDiagnostic(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	end := limit - len("…")
	for !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end] + "…"
}

func operationFailure(stage string, job Job) string {
	details := job.Error
	if m := job.Measurement; m != nil && m.Sent > 0 {
		replies := fmt.Sprintf("%d/%d probe replies", m.Received, m.Sent)
		if details == "" {
			details = replies
		} else {
			details += " (" + replies + ")"
		}
	}
	if details != "" {
		return stage + ": " + boundedDiagnostic(details, 512)
	}
	return stage
}

// Called under the Controller lock. Keep one incident per continuous outage,
// and update its reason when the Agent obtains more precise evidence.
func (c *Controller) updateRouteIncidents(node string, routes []RouteStatus, now time.Time) bool {
	issues := make(map[string]RouteStatus)
	for _, route := range routes {
		if !route.Ready || strings.HasPrefix(route.Reason, routeTrafficFailurePrefix) {
			issues[route.ID] = route
		}
	}
	updated := slices.Clone(c.routeIncidents)
	changed := false
	for i := range updated {
		incident := &updated[i]
		if incident.Node != node || incident.EndedAt != nil {
			continue
		}
		route, exists := issues[incident.Route]
		if !exists {
			incident.EndedAt = &now
			changed = true
		} else {
			issue := observedRouteIncident(node, route, now)
			if incident.Reason != issue.Reason || incident.Listener != issue.Listener {
				incident.Reason, incident.Listener = issue.Reason, issue.Listener
				changed = true
			}
			delete(issues, incident.Route)
		}
	}
	for _, route := range routes {
		if issue, exists := issues[route.ID]; exists {
			updated = append(updated, observedRouteIncident(node, issue, now))
			delete(issues, route.ID)
			changed = true
		}
	}
	if !changed {
		return false
	}
	// Never evict open incidents. Retain the most recent closed records.
	resolved := 0
	for _, incident := range updated {
		if incident.EndedAt != nil {
			resolved++
		}
	}
	updated = slices.DeleteFunc(updated, func(incident routeIncident) bool {
		if incident.EndedAt != nil && resolved > resolvedRouteIncidentLimit {
			resolved--
			return true
		}
		return false
	})
	c.routeIncidents = updated
	return true
}

func observedRouteIncident(node string, route RouteStatus, at time.Time) routeIncident {
	reason := route.Reason
	if reason == "" {
		reason = "Agent reports the route is not ready without a detailed cause"
	}
	event := routeIncident{Node: node, Route: route.ID, Reason: reason, StartedAt: at}
	if route.Spec != nil {
		event.Listener = route.Spec.Listen + " · " + routeProtocol(*route.Spec)
	}
	return event
}

func (c *Controller) listRouteIncidents(w http.ResponseWriter, _ *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	events := append([]routeIncident{}, c.routeIncidents...)
	slices.Reverse(events)
	respond(w, events)
}

func (c *Controller) clearOperationHistory(w http.ResponseWriter, r *http.Request) {
	var request struct{}
	if !decode(w, r, &request) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	jobs, incidents := c.jobs, c.routeIncidents
	c.jobs = maps.Clone(jobs)
	var deletedJobs, clearedInspections, keptJobs int
	for id, job := range c.jobs {
		if job.State == "pending" || c.jobProtected(id) {
			keptJobs++
			if job.State != "pending" && job.Inspection != nil {
				job.Inspection = nil
				c.jobs[id] = job
				clearedInspections++
			}
			continue
		}
		delete(c.jobs, id)
		deletedJobs++
	}
	c.routeIncidents = slices.DeleteFunc(slices.Clone(incidents), func(incident routeIncident) bool {
		return incident.EndedAt != nil
	})
	if err := c.saveJobs(); err != nil {
		c.jobs, c.routeIncidents = jobs, incidents
		http.Error(w, "could not clear operation history", http.StatusInternalServerError)
		return
	}
	respond(w, map[string]int{
		"deleted_jobs": deletedJobs, "deleted_incidents": len(incidents) - len(c.routeIncidents),
		"cleared_inspections": clearedInspections, "kept_jobs": keptJobs, "open_incidents": len(c.routeIncidents),
	})
}
