package control

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"time"
)

// EnrollmentTicket contains only public provisioning metadata. The controller
// stores the digest of the short-lived code, never an SSH key or password.
type EnrollmentTicket struct {
	ID      string    `json:"id"`
	Host    string    `json:"tunnel_host"`
	SSH     string    `json:"ssh"`
	Expires time.Time `json:"expires"`
}

var enrollmentSSH = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9_.-]{0,252}$`)

func enrollmentDigest(code string) string {
	h := sha256.Sum256([]byte(code))
	return hex.EncodeToString(h[:])
}

func (c *Controller) issueEnrollment(w http.ResponseWriter, r *http.Request) {
	var ticket EnrollmentTicket
	if !decode(w, r, &ticket) {
		return
	}
	if !validID(ticket.ID) || !profileHost.MatchString(ticket.Host) || !enrollmentSSH.MatchString(ticket.SSH) {
		http.Error(w, "invalid server name, tunnel address or SSH login", 400)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.nodes[ticket.ID]; exists || c.enrollmentBlocked(ticket.ID) {
		http.Error(w, "server identity already used", 409)
		return
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		http.Error(w, "secure code unavailable", 500)
		return
	}
	code := hex.EncodeToString(secret[:])
	now := time.Now().UTC()
	ticket.Expires = now.Add(30 * time.Minute)
	old := maps.Clone(c.onboarding)
	for key, previous := range c.onboarding {
		if previous.ID == ticket.ID || !previous.Expires.After(now) {
			delete(c.onboarding, key)
		}
	}
	if len(c.onboarding) >= 128 {
		c.onboarding = old
		http.Error(w, "too many pending enrollment tickets", 409)
		return
	}
	c.onboarding[enrollmentDigest(code)] = ticket
	if err := c.saveJobs(); err != nil {
		c.onboarding = old
		http.Error(w, "could not persist ticket", 500)
		return
	}
	respond(w, struct {
		EnrollmentTicket
		Code string `json:"code"`
	}{ticket, code})
}

func (c *Controller) inspectEnrollment(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if !decode(w, r, &req) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ticket, ok := c.onboarding[enrollmentDigest(req.Code)]
	if !ok || !ticket.Expires.After(time.Now()) {
		http.Error(w, "expired or invalid enrollment code", 404)
		return
	}
	respond(w, ticket)
}

func (c *Controller) claimEnrollment(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code       string      `json:"code"`
		ID         string      `json:"id"`
		AgentToken string      `json:"agent_token"`
		Profile    NodeProfile `json:"profile"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !validID(req.ID) || !validCredential(req.AgentToken) || !validProfile(req.Profile) || req.Profile.ProbeToken == "" || req.AgentToken == req.Profile.ProbeToken {
		http.Error(w, "invalid agent credentials or profile", 400)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	digest := enrollmentDigest("Bearer " + req.AgentToken)
	// A lost response may be retried only with the originally registered credentials
	// and identical profile. It cannot replace or resurrect a revoked identity.
	if c.enrolled[req.ID] == digest && reflect.DeepEqual(c.profiles[req.ID], req.Profile) {
		respond(w, map[string]string{"id": req.ID})
		return
	}
	key := enrollmentDigest(req.Code)
	ticket, ok := c.onboarding[key]
	if !ok || !ticket.Expires.After(time.Now()) || ticket.ID != req.ID || ticket.Host != req.Profile.TunnelHost {
		http.Error(w, "expired or invalid enrollment code", 404)
		return
	}
	if _, exists := c.nodes[req.ID]; exists || c.enrollmentBlocked(req.ID) {
		http.Error(w, "server identity already used", 409)
		return
	}
	for _, token := range []string{req.AgentToken, req.Profile.ProbeToken} {
		if token == c.admin {
			http.Error(w, "duplicate credential", 400)
			return
		}
		for _, existing := range c.tokens {
			if existing == token {
				http.Error(w, "duplicate credential", 400)
				return
			}
		}
		for _, existing := range c.enrolled {
			if existing == enrollmentDigest("Bearer "+token) {
				http.Error(w, "duplicate credential", 400)
				return
			}
		}
		for _, profile := range c.profiles {
			if profile.ProbeToken == token {
				http.Error(w, "duplicate credential", 400)
				return
			}
		}
	}
	c.enrolled[req.ID] = digest
	c.profiles[req.ID] = req.Profile
	c.nodes[req.ID] = NodeStatus{ID: req.ID}
	delete(c.onboarding, key)
	if err := c.saveJobs(); err != nil {
		delete(c.enrolled, req.ID)
		delete(c.profiles, req.ID)
		delete(c.nodes, req.ID)
		c.onboarding[key] = ticket
		http.Error(w, "could not persist enrollment", 500)
		return
	}
	respond(w, map[string]string{"id": req.ID})
}

func (c *Controller) pendingEnrollments(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	tickets := make([]EnrollmentTicket, 0, len(c.onboarding))
	for _, ticket := range c.onboarding {
		tickets = append(tickets, ticket)
	}
	respond(w, tickets)
}
