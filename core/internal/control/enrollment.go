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
	if c.detached[id] {
		return false
	}
	if authorized(r, c.tokens[id]) {
		return true
	}
	return authorizedDigest(r, c.enrolled[id])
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
	if _, ok := c.nodes[req.ID]; ok || c.revoked[req.ID] || c.detached[req.ID] {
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
	id := r.PathValue("id")
	c.mu.Lock()
	defer c.mu.Unlock()
	node, ok := c.nodes[id]
	if !ok {
		http.Error(w, "server unavailable", 404)
		return
	}
	if c.tokens[id] != "" && (node.LastSeen.IsZero() || time.Since(node.LastSeen) >= time.Minute) {
		http.Error(w, "wait for a fresh server report before deleting it", 409)
		return
	}
	if len(node.Instances) > 0 || len(node.Routes) > 0 {
		http.Error(w, "delete all managed instances and listeners on this server first", 409)
		return
	}
	for _, tunnel := range c.tunnels {
		if (tunnel.Entry == id || tunnel.Exit == id) && (tunnel.State != "removed" || c.tunnelRemoving(tunnel.ID)) {
			http.Error(w, "delete the server's paired tunnels first", 409)
			return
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
		if job.Node == id && (job.State == "pending" || c.jobProtected(job.ID)) {
			http.Error(w, "wait for pending operations and delete dependent resources first", 409)
			return
		}
	}
	oldJobs := maps.Clone(c.jobs)
	digest := c.enrolled[id]
	profile, hasProfile := c.profiles[id]
	profileEdit, hasEdit := c.profileEdits[id]
	if c.tokens[id] != "" {
		c.detached[id] = true
	} else {
		delete(c.enrolled, id)
		delete(c.profiles, id)
		delete(c.profileEdits, id)
		c.revoked[id] = true
	}
	delete(c.nodes, id)
	for jobID, job := range c.jobs {
		if job.Node == id {
			delete(c.jobs, jobID)
		}
	}
	if err := c.saveJobs(); err != nil {
		c.nodes[id] = node
		c.jobs = oldJobs
		delete(c.detached, id)
		delete(c.revoked, id)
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
	delete(c.metrics, id)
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
	profile, hasProfile := c.profiles[id]
	profileEdit, hasEdit := c.profileEdits[id]
	delete(c.enrolled, id)
	delete(c.profiles, id)
	delete(c.profileEdits, id)
	delete(c.nodes, id)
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
