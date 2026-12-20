package control

import (
	"net/http"
	"strings"
	"time"
)

type NodeProfileEdit struct {
	TunnelHost  string `json:"tunnel_host"`
	DisplayName string `json:"display_name"`
}

func (e NodeProfileEdit) Valid() bool {
	return profileHost.MatchString(e.TunnelHost) && len(e.DisplayName) <= 80 && !strings.ContainsAny(e.DisplayName, "\r\n\x00")
}

func (e NodeProfileEdit) apply(profile NodeProfile) NodeProfile {
	if profile.CertificateHost == "" {
		profile.CertificateHost = profile.TunnelHost
	}
	profile.TunnelHost, profile.DisplayName = e.TunnelHost, e.DisplayName
	return profile
}

func (c *Controller) editNodeProfile(w http.ResponseWriter, r *http.Request) {
	var edit NodeProfileEdit
	if !decode(w, r, &edit) {
		return
	}
	if !edit.Valid() {
		http.Error(w, "invalid server display name or public tunnel address", 400)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	id := r.PathValue("id")
	profile, available := c.profiles[id]
	if !available || c.detached[id] || c.revoked[id] {
		http.Error(w, "managed server profile unavailable", 404)
		return
	}
	if node := c.nodes[id]; node.LastSeen.IsZero() || time.Since(node.LastSeen) >= time.Minute {
		http.Error(w, "wait for a fresh server heartbeat", 409)
		return
	}
	oldEdit, hadEdit := c.profileEdits[id]
	c.profiles[id] = edit.apply(profile)
	c.profileEdits[id] = edit
	if err := c.saveJobs(); err != nil {
		c.profiles[id] = profile
		if hadEdit {
			c.profileEdits[id] = oldEdit
		} else {
			delete(c.profileEdits, id)
		}
		http.Error(w, "could not persist server settings", 500)
		return
	}
	respond(w, edit)
}
