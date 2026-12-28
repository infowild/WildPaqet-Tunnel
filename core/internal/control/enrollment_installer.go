package control

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

const installerSocket = "/run/wildcontrol-enrollment/socket"
const fleetUpdateGate = "/etc/wildcontrol/fleet-update-active"

func fleetUpdateInProgress(path string) bool {
	info, err := os.Stat(path)
	// The transient update service is limited to one hour. Ignore a stale
	// marker after twice that limit, including an unexpected host shutdown.
	return err == nil && time.Since(info.ModTime()) < 2*time.Hour
}

var (
	installerHost        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	installerUser        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)
	installerID          = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	installerFingerprint = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	installerReleaseTag  = regexp.MustCompile(`^core-v4\.[0-9]{1,5}\.[0-9]{1,5}(-rc\.[0-9]{1,5})?$`)
)

type installerRequest struct {
	Action      string `json:"action,omitempty"`
	ID          string `json:"id,omitempty"`
	TunnelHost  string `json:"tunnel_host,omitempty"`
	Host        string `json:"host,omitempty"`
	Port        int    `json:"port,omitempty"`
	User        string `json:"user,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Auth        string `json:"auth,omitempty"`
	Password    string `json:"password,omitempty"`
	PrivateKey  string `json:"private_key,omitempty"`
	Passphrase  string `json:"passphrase,omitempty"`
	Tag         string `json:"tag,omitempty"`
}

func (request installerRequest) validConnection() bool {
	return installerHost.MatchString(request.Host) && request.Port > 0 && request.Port <= 65535
}

func (request installerRequest) validInstallation() bool {
	if !request.validConnection() || !installerHost.MatchString(request.TunnelHost) ||
		!installerID.MatchString(request.ID) || !installerUser.MatchString(request.User) ||
		!installerFingerprint.MatchString(request.Fingerprint) ||
		len(request.Password) > 4096 || len(request.PrivateKey) > 65536 || len(request.Passphrase) > 4096 ||
		strings.ContainsAny(request.Password+request.Passphrase, "\x00\r\n") || strings.ContainsRune(request.PrivateKey, 0) {
		return false
	}
	return request.Auth == "password" && request.Password != "" && request.PrivateKey == "" && request.Passphrase == "" ||
		request.Auth == "key" && request.PrivateKey != "" && request.Password == ""
}

type installerReply struct {
	Status int             `json:"status"`
	Data   json.RawMessage `json:"data"`
	Error  string          `json:"error"`
}

func requestInstaller(request installerRequest) (installerReply, error) {
	var reply installerReply
	conn, err := net.DialTimeout("unix", installerSocket, time.Second)
	if err != nil {
		return reply, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(14 * time.Second)); err != nil {
		return reply, err
	}
	// Credentials are forwarded once over the local private socket. They never
	// enter the Controller store, operation history or logs.
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		return reply, err
	}
	if err := json.NewDecoder(io.LimitReader(conn, 128<<10)).Decode(&reply); err != nil {
		return reply, err
	}
	switch reply.Status {
	case 200, 202, 400, 409:
		return reply, nil
	default:
		return reply, errors.New("invalid installer response")
	}
}

func relayInstaller(w http.ResponseWriter, request installerRequest) {
	reply, err := requestInstaller(request)
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		if request.Action == "status" {
			respond(w, map[string]any{"available": false, "jobs": []any{}})
			return
		}
		if request.Action == "update_status" {
			respond(w, map[string]any{"available": false})
			return
		}
		http.Error(w, "panel installer unavailable on this Controller", http.StatusServiceUnavailable)
		return
	}
	if reply.Status >= 400 {
		http.Error(w, reply.Error, reply.Status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(reply.Status)
	_, _ = w.Write(reply.Data)
}

func (c *Controller) installationStatus(w http.ResponseWriter, r *http.Request) {
	relayInstaller(w, installerRequest{Action: "status"})
}

func (c *Controller) installationHostKey(w http.ResponseWriter, r *http.Request) {
	var request installerRequest
	if !decode(w, r, &request) {
		return
	}
	if !request.validConnection() {
		http.Error(w, "invalid SSH host or port", http.StatusBadRequest)
		return
	}
	relayInstaller(w, installerRequest{Action: "host_key", Host: request.Host, Port: request.Port})
}

func (c *Controller) installServer(w http.ResponseWriter, r *http.Request) {
	var request installerRequest
	if !decode(w, r, &request) {
		return
	}
	if !request.validInstallation() {
		http.Error(w, "invalid server installation details", http.StatusBadRequest)
		return
	}
	request.Action = "install"
	relayInstaller(w, request)
}

func (c *Controller) removeInstalledServer(w http.ResponseWriter, r *http.Request) {
	var request installerRequest
	if !decode(w, r, &request) {
		return
	}
	if !installerID.MatchString(request.ID) || (request.Auth != "" && !request.validInstallation()) {
		http.Error(w, "invalid server ID", 400)
		return
	}
	request.Action = "remove"
	relayInstaller(w, request)
}

func (c *Controller) reconnectInstalledServer(w http.ResponseWriter, r *http.Request) {
	var request struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &request) {
		return
	}
	if !installerID.MatchString(request.ID) {
		http.Error(w, "invalid server ID", http.StatusBadRequest)
		return
	}
	relayInstaller(w, installerRequest{Action: "reconnect", ID: request.ID})
}

func (c *Controller) updateStatus(w http.ResponseWriter, r *http.Request) {
	relayInstaller(w, installerRequest{Action: "update_status"})
}

func (c *Controller) checkUpdate(w http.ResponseWriter, r *http.Request) {
	var request struct{}
	if !decode(w, r, &request) {
		return
	}
	relayInstaller(w, installerRequest{Action: "update_check"})
}

func (c *Controller) startUpdate(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Tag string `json:"tag"`
	}
	if !decode(w, r, &request) {
		return
	}
	if !installerReleaseTag.MatchString(request.Tag) {
		http.Error(w, "invalid release tag", http.StatusBadRequest)
		return
	}
	relayInstaller(w, installerRequest{Action: "update_start", Tag: request.Tag})
}
