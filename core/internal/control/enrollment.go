package control

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"time"
)

func (c *Controller) authorizedNodeLocked(r *http.Request, id string) bool {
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
	if _, ok := c.nodes[req.ID]; ok || c.revoked[req.ID] {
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
	delete(c.enrolled, id)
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
