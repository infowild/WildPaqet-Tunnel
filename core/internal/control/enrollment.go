package control

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"maps"
	"net/http"
	"time"
)

func (c *Controller) authorizedNodeLocked(r *http.Request, id string) bool {
	if c.revoked[id] || c.cleanups[id] {
		return false
	}
	if authorizedDigest(r, c.enrolled[id]) || (!c.detached[id] && authorized(r, c.tokens[id])) {
		return true
	}
	return false
}

func (c *Controller) enrollmentBlocked(id string) bool {
	return c.revoked[id] || c.cleanups[id] || (c.detached[id] && !c.cleanedStatic[id])
}

func authorizedDigest(r *http.Request, digest string) bool {
	expected, err := hex.DecodeString(digest)
	if err != nil || len(expected) != 32 {
		return false
	}
	got := sha256.Sum256([]byte(r.Header.Get("Authorization")))
	return subtle.ConstantTimeCompare(expected, got[:]) == 1
}

func (c *Controller) enrollNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !validID(req.ID) {
		http.Error(w, "invalid node ID", 400)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.nodes[req.ID]; ok || c.enrollmentBlocked(req.ID) {
		http.Error(w, "node already enrolled", 409)
		return
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		http.Error(w, "credential unavailable", 500)
		return
	}
	token := hex.EncodeToString(secret[:])
	digest := sha256.Sum256([]byte("Bearer " + token))
	c.enrolled[req.ID] = hex.EncodeToString(digest[:])
	c.nodes[req.ID] = NodeStatus{ID: req.ID}
	if err := c.saveJobs(); err != nil {
		delete(c.enrolled, req.ID)
		delete(c.nodes, req.ID)
		http.Error(w, "could not persist enrollment", 500)
		return
	}
	respond(w, struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}{req.ID, token})
}

// Normal deletion requires an empty node. The emergency revoke endpoint
// remains available when a compromised enrolled credential must be disabled
// immediately, even if native resources may still exist.
func (c *Controller) removeNode(w http.ResponseWriter, r *http.Request) {
	c.removeNodeState(w, r, false)
}

func (c *Controller) beginNodeCleanup(w http.ResponseWriter, r *http.Request) {
	c.removeNodeState(w, r, true)
}

// A revoked node is cleaned through the installer. Its surviving peer may
// remove only the orphaned native instance after dependent listeners are gone.
func (c *Controller) unmanagedCleanupPeer(id string, tunnel Tunnel) (string, bool) {
	if tunnel.State != "unmanaged" || !c.revoked[id] || tunnel.CurrentJob != "" || c.tunnelRemoving(tunnel.ID) {
		return "", false
	}
	peer := tunnel.Exit
	if peer == id {
		peer = tunnel.Entry
	}
	status, exists := c.nodes[peer]
	if !exists || c.revoked[peer] || c.cleanups[peer] || status.LastSeen.IsZero() || time.Since(status.LastSeen) >= time.Minute {
		return "", false
	}
	ids := map[string]bool{tunnel.ID: true}
	for _, node := range c.nodes {
		for _, route := range node.Routes {
			if route.Active == tunnel.ID || (route.Spec != nil && len(withoutCandidates(route.Spec.Candidates, ids)) != len(route.Spec.Candidates)) {
				return "", false
			}
		}
	}
	for _, service := range c.services {
		for _, port := range service.Ports {
			if len(withoutCandidates(port.Route.Candidates, ids)) != len(port.Route.Candidates) {
				return "", false
			}
		}
	}
	for _, job := range c.jobs {
		if job.State != "pending" && !c.jobProtected(job.ID) {
			continue
		}
		if job.Parent == tunnel.ID || job.Instance == tunnel.ID || (job.Route != nil && len(withoutCandidates(job.Route.Candidates, ids)) != len(job.Route.Candidates)) {
			return "", false
		}
	}
	return peer, true
}

func (c *Controller) canRetireUnmanagedTunnel(id string, tunnel Tunnel) bool {
	peer, ok := c.unmanagedCleanupPeer(id, tunnel)
	if !ok {
		return false
	}
	for _, instance := range c.nodes[peer].Instances {
		if instance.ID == tunnel.ID {
			return false
		}
	}
	return true
}

func (c *Controller) removeNodeState(w http.ResponseWriter, r *http.Request, cleanup bool) {
	id := r.PathValue("id")
	if !validID(id) {
		http.Error(w, "invalid node ID", 400)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if cleanup && c.cleanups[id] {
		respond(w, map[string]string{"id": id})
		return
	}
	node, ok := c.nodes[id]
	if !ok && !cleanup {
		http.Error(w, "server unavailable", 404)
		return
	}
	if ok && c.tokens[id] != "" && c.enrolled[id] == "" && (node.LastSeen.IsZero() || time.Since(node.LastSeen) >= time.Minute) {
		http.Error(w, "wait for a fresh server report before deleting it", 409)
		return
	}
	if len(node.Instances) > 0 || len(node.Routes) > 0 {
		http.Error(w, "delete all managed instances and listeners on this server first", 409)
		return
	}
	removedTunnels := make(map[string]bool)
	for _, tunnel := range c.tunnels {
		if tunnel.Entry != id && tunnel.Exit != id {
			continue
		}
		if cleanup && c.canRetireUnmanagedTunnel(id, tunnel) {
			removedTunnels[tunnel.ID] = true
			continue
		}
		if tunnel.State != "removed" || c.tunnelRemoving(tunnel.ID) {
			http.Error(w, "delete the server's paired tunnels first", 409)
			return
		}
		if cleanup {
			removedTunnels[tunnel.ID] = true
		}
	}
	for _, group := range c.entryGroups {
		if group.hasMember(id) {
			http.Error(w, "delete the server's entry group first", 409)
			return
		}
	}
	for _, service := range c.services {
		if service.Entry == id {
			http.Error(w, "delete the server's services first", 409)
			return
		}
		for _, exit := range service.Exits {
			if exit == id {
				http.Error(w, "delete the server's service candidates first", 409)
				return
			}
		}
	}
	for _, job := range c.jobs {
		related := job.Node == id
		if cleanup {
			if tunnel, exists := c.tunnels[job.Parent]; exists && (tunnel.Entry == id || tunnel.Exit == id) {
				related = true
			}
		}
		if related && (job.State == "pending" || c.jobProtected(job.ID)) {
			http.Error(w, "wait for pending operations and delete dependent resources first", 409)
			return
		}
	}
	oldJobs := maps.Clone(c.jobs)
	oldTunnels := maps.Clone(c.tunnels)
	oldTickets := maps.Clone(c.onboarding)
	oldIncidents := c.routeIncidents
	wasDetached, wasRevoked, wasCleaned := c.detached[id], c.revoked[id], c.cleanedStatic[id]
	digest := c.enrolled[id]
	profile, hasProfile := c.profiles[id]
	profileEdit, hasEdit := c.profileEdits[id]
	metrics, hasMetrics := c.metrics[id]
	traffic, hasTraffic := c.traffic[id]
	if c.tokens[id] != "" {
		c.detached[id] = true
		delete(c.cleanedStatic, id)
	} else {
		c.revoked[id] = true
	}
	delete(c.enrolled, id)
	delete(c.profiles, id)
	delete(c.profileEdits, id)
	if cleanup {
		c.cleanups[id] = true
	}
	for key, ticket := range c.onboarding {
		if ticket.ID == id {
			delete(c.onboarding, key)
		}
	}
	delete(c.nodes, id)
	delete(c.metrics, id)
	delete(c.traffic, id)
	c.updateRouteIncidents(id, nil, time.Now().UTC())
	for tunnelID := range removedTunnels {
		delete(c.tunnels, tunnelID)
	}
	for jobID, job := range c.jobs {
		if job.Node == id || (removedTunnels[job.Parent] && job.State != "pending" && !c.jobProtected(jobID)) {
			delete(c.jobs, jobID)
		}
	}
	if err := c.saveJobs(); err != nil {
		if ok {
			c.nodes[id] = node
		}
		c.jobs = oldJobs
		c.tunnels = oldTunnels
		c.onboarding = oldTickets
		c.routeIncidents = oldIncidents
		if hasMetrics {
			c.metrics[id] = metrics
		}
		if hasTraffic {
			c.traffic[id] = traffic
		}
		delete(c.cleanups, id)
		if !wasDetached {
			delete(c.detached, id)
		}
		if !wasRevoked {
			delete(c.revoked, id)
		}
		if wasCleaned {
			c.cleanedStatic[id] = true
		}
		if digest != "" {
			c.enrolled[id] = digest
		}
		if hasProfile {
			c.profiles[id] = profile
		}
		if hasEdit {
			c.profileEdits[id] = profileEdit
		}
		http.Error(w, "could not persist server removal", 500)
		return
	}
	respond(w, map[string]string{"id": id})
}

// The management worker calls finish only after remote and private plan
// cleanup completed. Retired static credentials remain disabled permanently.
func (c *Controller) finishNodeCleanup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.cleanups[id] {
		if _, present := c.nodes[id]; !present && validID(id) && !c.enrollmentBlocked(id) {
			respond(w, map[string]string{"id": id})
			return
		}
		http.Error(w, "no pending server cleanup", 409)
		return
	}
	wasRevoked := c.revoked[id]
	oldTickets := maps.Clone(c.onboarding)
	delete(c.cleanups, id)
	delete(c.revoked, id)
	if c.detached[id] {
		c.cleanedStatic[id] = true
	}
	for key, ticket := range c.onboarding {
		if ticket.ID == id {
			delete(c.onboarding, key)
		}
	}
	if err := c.saveJobs(); err != nil {
		c.cleanups[id] = true
		if wasRevoked {
			c.revoked[id] = true
		}
		delete(c.cleanedStatic, id)
		c.onboarding = oldTickets
		http.Error(w, "could not persist cleanup completion", 500)
		return
	}
	respond(w, map[string]string{"id": id})
}

func (c *Controller) revokeNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c.mu.Lock()
	defer c.mu.Unlock()
	digest, ok := c.enrolled[id]
	if !ok {
		http.Error(w, "only panel-enrolled nodes can be revoked here", 400)
		return
	}
	old := c.nodes[id]
	oldIncidents := c.routeIncidents
	traffic, hasTraffic := c.traffic[id]
	profile, hasProfile := c.profiles[id]
	profileEdit, hasEdit := c.profileEdits[id]
	delete(c.enrolled, id)
	delete(c.profiles, id)
	delete(c.profileEdits, id)
	delete(c.nodes, id)
	delete(c.traffic, id)
	c.updateRouteIncidents(id, nil, time.Now().UTC())
	c.revoked[id] = true
	// Invalidate outstanding operations for this identity and any paired
	// deployment involving it. An already dispatched operation may have run;
	// retain the record and require operator verification instead of claiming
	// that a disconnected machine was cleaned up.
	oldTunnels := make(map[string]Tunnel)
	for tunnelID, tunnel := range c.tunnels {
		if tunnel.State == "removed" || (tunnel.Entry != id && tunnel.Exit != id) {
			continue
		}
		oldTunnels[tunnelID] = tunnel
		tunnel.State = "unmanaged"
		tunnel.Error = "node credential revoked; verify remaining instances locally"
		tunnel.CurrentJob = ""
		tunnel.EntryDeployment = nil
		tunnel.TrialSpec = nil
		c.tunnels[tunnelID] = tunnel
	}
	oldJobs := make(map[string]Job)
	for jobID, job := range c.jobs {
		_, affected := oldTunnels[job.Parent]
		if job.Route != nil {
			for _, candidate := range job.Route.Candidates {
				if _, ok := oldTunnels[candidate.Instance]; ok {
					affected = true
					break
				}
			}
		}
		if job.State != "pending" || (job.Node != id && !affected) {
			continue
		}
		oldJobs[jobID] = job
		completed := time.Now().UTC()
		job.State, job.Error, job.CompletedAt = "failed", "node credential revoked; execution may require local verification", &completed
		job.Deployment, job.Route = nil, nil
		c.jobs[jobID] = job
	}
	if err := c.saveJobs(); err != nil {
		c.enrolled[id] = digest
		c.nodes[id] = old
		c.routeIncidents = oldIncidents
		if hasTraffic {
			c.traffic[id] = traffic
		}
		if hasProfile {
			c.profiles[id] = profile
		}
		if hasEdit {
			c.profileEdits[id] = profileEdit
		}
		delete(c.revoked, id)
		for jobID, job := range oldJobs {
			c.jobs[jobID] = job
		}
		for tunnelID, tunnel := range oldTunnels {
			c.tunnels[tunnelID] = tunnel
		}
		http.Error(w, "could not persist revocation", 500)
		return
	}
	delete(c.metrics, id)
	respond(w, struct {
		ID string `json:"id"`
	}{id})
}
