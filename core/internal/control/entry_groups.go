package control

import (
	"net/http"
	"slices"
	"sort"
	"time"
)

type EntryGroup struct {
	ID        string            `json:"id"`
	Listen    string            `json:"listen"`
	Protocol  string            `json:"protocol"`
	Members   []string          `json:"members"`
	Jobs      map[string]string `json:"jobs"`
	Removing  bool              `json:"removing"`
	UpdatedAt time.Time         `json:"updated_at"`
}

func (g EntryGroup) hasMember(node string) bool { return slices.Contains(g.Members, node) }

type entryGroupRequest struct {
	ID              string `json:"id"`
	Listen          string `json:"listen"`
	Protocol        string `json:"protocol"`
	Policy          Policy `json:"policy"`
	Optimize        bool   `json:"optimize"`
	IntervalSeconds int    `json:"interval_seconds"`
	Members         []struct {
		Node       string           `json:"node"`
		Candidates []RouteCandidate `json:"candidates"`
	} `json:"members"`
}

type entryMemberStatus struct {
	Node          string `json:"node"`
	Operation     string `json:"operation"`
	Ready         bool   `json:"ready"`
	Active        string `json:"active,omitempty"`
	Error         string `json:"error,omitempty"`
	VirtualIP     string `json:"virtual_ip,omitempty"`
	OwnsVirtualIP bool   `json:"owns_virtual_ip,omitempty"`
}

type entryGroupStatus struct {
	EntryGroup
	Ready       int                 `json:"ready"`
	Status      []entryMemberStatus `json:"status"`
	VIPConflict bool                `json:"vip_conflict"`
}

func (c *Controller) listEntryGroups(w http.ResponseWriter, _ *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	result := make([]entryGroupStatus, 0, len(c.entryGroups))
	for _, group := range c.entryGroups {
		status := entryGroupStatus{EntryGroup: group}
		owners, vip := 0, ""
		for _, id := range group.Members {
			job := c.jobs[group.Jobs[id]]
			member := entryMemberStatus{Node: id, Operation: job.State, Error: job.Error}
			node, exists := c.nodes[id]
			if !exists {
				member.Operation = "unmanaged"
			} else if time.Since(node.LastSeen) < time.Minute && node.EntryHealth {
				for _, route := range node.Routes {
					if route.ID != group.ID || route.Spec == nil || route.Spec.Listen != group.Listen || route.Spec.Protocol != group.Protocol {
						continue
					}
					member.Active = route.Active
					member.VirtualIP, member.OwnsVirtualIP = route.VirtualIP, route.OwnsVirtualIP
					if member.VirtualIP != "" {
						if vip != "" && vip != member.VirtualIP {
							status.VIPConflict = true
						}
						vip = member.VirtualIP
					}
					if member.OwnsVirtualIP {
						owners++
					}
					member.Ready = route.Ready && time.Since(route.HealthCheckedAt) < 45*time.Second
					if member.Ready {
						status.Ready++
					}
					break
				}
			}
			status.Status = append(status.Status, member)
		}
		status.VIPConflict = status.VIPConflict || owners > 1
		result = append(result, status)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	respond(w, result)
}

func (c *Controller) createEntryGroup(w http.ResponseWriter, r *http.Request) {
	var req entryGroupRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Protocol == "" {
		req.Protocol = "tcp"
	}
	host, _, err := splitEndpoint(req.Listen)
	if err != nil || host != "0.0.0.0" || !validID(req.ID) || len(req.Members) < 2 || len(req.Members) > 8 {
		http.Error(w, "entry group requires two to eight members and an IPv4 wildcard listener", 400)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	group := EntryGroup{ID: req.ID, Listen: req.Listen, Protocol: req.Protocol, Jobs: make(map[string]string), UpdatedAt: time.Now().UTC()}
	seen := make(map[string]bool)
	for _, member := range req.Members {
		if len(member.Candidates) < 2 {
			http.Error(w, "each redundant entry requires at least two verified candidates", 400)
			return
		}
		if !validID(member.Node) || seen[member.Node] || !c.nodes[member.Node].EntryHealth {
			http.Error(w, "entry members must be distinct nodes with local health enabled", 409)
			return
		}
		if c.standbyOwnsRoute(member.Node, group.ID) {
			http.Error(w, "a listener with this ID is managed by a standby plan", http.StatusConflict)
			return
		}
		seen[member.Node] = true
		group.Members = append(group.Members, member.Node)
	}
	slices.Sort(group.Members)
	old, exists := c.entryGroups[group.ID]
	if exists && old.Removing {
		http.Error(w, "entry group deletion is in progress", 409)
		return
	}
	if exists && (!slices.Equal(old.Members, group.Members) || old.Listen != group.Listen || old.Protocol != group.Protocol) {
		http.Error(w, "entry group listener, protocol and membership are fixed; use a new ID", 409)
		return
	}
	jobs := make([]Job, 0, len(req.Members))
	for _, member := range req.Members {
		job, status, err := c.planRoute(RouteSpec{ID: req.ID, Node: member.Node, Listen: req.Listen, Protocol: req.Protocol, Policy: req.Policy, Optimize: req.Optimize, IntervalSeconds: req.IntervalSeconds, Candidates: member.Candidates})
		if err != nil {
			http.Error(w, err.Error(), status)
			return
		}
		group.Jobs[member.Node] = job.ID
		jobs = append(jobs, job)
	}
	if !c.persistEntryGroup(group, jobs, old, exists) {
		http.Error(w, "could not persist entry group", 500)
		return
	}
	respond(w, group)
}

func (c *Controller) removeEntryGroup(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old, exists := c.entryGroups[r.PathValue("id")]
	if !exists {
		http.Error(w, "entry group unavailable", 404)
		return
	}
	group := old
	group.Removing, group.UpdatedAt = true, time.Now().UTC()
	group.Jobs = make(map[string]string)
	jobs := make([]Job, 0, len(group.Members))
	for _, node := range group.Members {
		if c.routeRemoving(node, group.ID) {
			http.Error(w, "a route deletion is in progress", 409)
			return
		}
		if _, ok := c.nodes[node]; !ok {
			http.Error(w, "unmanaged entry member requires local cleanup", 409)
			return
		}
		for _, job := range c.jobs {
			if job.Node == node && job.Instance == group.ID && job.State == "pending" && (job.Action == "route" || job.Action == "route-remove") {
				http.Error(w, "entry route operation pending", 409)
				return
			}
		}
		for _, tunnel := range c.tunnels {
			if tunnel.TrialSpec != nil && tunnel.TrialSpec.Node == node && tunnel.TrialSpec.ID == group.ID && tunnel.CurrentJob != "" {
				http.Error(w, "pool trial is being provisioned", 409)
				return
			}
		}
		job, err := c.newJob(node, group.ID, "route-remove", "", nil)
		if err != nil {
			http.Error(w, "could not allocate entry route removal", 500)
			return
		}
		group.Jobs[node] = job.ID
		jobs = append(jobs, job)
	}
	if !c.persistEntryGroup(group, jobs, old, true) {
		http.Error(w, "could not persist entry group removal", 500)
		return
	}
	respond(w, group)
}

func (c *Controller) persistEntryGroup(group EntryGroup, jobs []Job, old EntryGroup, exists bool) bool {
	for _, job := range jobs {
		c.jobs[job.ID] = job
	}
	c.entryGroups[group.ID] = group
	if c.saveJobs() == nil {
		return true
	}
	for _, job := range jobs {
		delete(c.jobs, job.ID)
	}
	if exists {
		c.entryGroups[group.ID] = old
	} else {
		delete(c.entryGroups, group.ID)
	}
	return false
}
