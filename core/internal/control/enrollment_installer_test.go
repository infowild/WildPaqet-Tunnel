package control

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFleetUpdateGate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gate")
	if fleetUpdateInProgress(path) {
		t.Fatal("absent gate blocks operations")
	}
	if err := os.WriteFile(path, []byte("updating"), 0600); err != nil {
		t.Fatal(err)
	}
	if !fleetUpdateInProgress(path) {
		t.Fatal("active gate does not block operations")
	}
	stale := time.Now().Add(-3 * time.Hour)
	if err := os.Chtimes(path, stale, stale); err != nil {
		t.Fatal(err)
	}
	if fleetUpdateInProgress(path) {
		t.Fatal("stale update marker blocks operations")
	}
}

func TestInstallerRequestValidation(t *testing.T) {
	request := installerRequest{
		ID: "node-2", TunnelHost: "203.0.113.12", Host: "ssh.example.com", Port: 2222,
		User: "root", Fingerprint: "SHA256:" + strings.Repeat("a", 43),
		Auth: "password", Password: "sample-password",
	}
	if !request.validInstallation() {
		t.Fatal("valid password enrollment rejected")
	}
	tests := map[string]func(*installerRequest){
		"host injection":      func(r *installerRequest) { r.Host = "-oProxyCommand=anything" },
		"user injection":      func(r *installerRequest) { r.User = "root\nProxyCommand" },
		"port overflow":       func(r *installerRequest) { r.Port = 65536 },
		"missing fingerprint": func(r *installerRequest) { r.Fingerprint = "" },
		"path traversal":      func(r *installerRequest) { r.ID = "../node" },
		"missing password":    func(r *installerRequest) { r.Password = "" },
		"mixed credentials":   func(r *installerRequest) { r.PrivateKey = "sample-key" },
		"multiline password":  func(r *installerRequest) { r.Password = "one\ntwo" },
	}
	for name, edit := range tests {
		t.Run(name, func(t *testing.T) {
			invalid := request
			edit(&invalid)
			if invalid.validInstallation() {
				t.Fatal("invalid installation accepted")
			}
		})
	}
	request.Auth, request.Password, request.PrivateKey = "key", "", "sample-key"
	request.Passphrase = "sample-passphrase"
	if !request.validInstallation() {
		t.Fatal("valid key enrollment rejected")
	}
}

func TestInstallerEndpointsRequireAdmin(t *testing.T) {
	adminToken, agentToken := strings.Repeat("a", 32), strings.Repeat("b", 32)
	controller, err := NewController(adminToken, map[string]string{"node": agentToken})
	if err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []struct{ method, path string }{
		{http.MethodGet, "/v1/installations"},
		{http.MethodPost, "/v1/installations"},
		{http.MethodPost, "/v1/installations/host-key"},
		{http.MethodPost, "/v1/installations/reconnect"},
		{http.MethodGet, "/v1/updates"},
		{http.MethodPost, "/v1/updates/check"},
		{http.MethodPost, "/v1/updates"},
	} {
		for _, credential := range []string{"", agentToken} {
			request := httptest.NewRequest(endpoint.method, endpoint.path, strings.NewReader("{}"))
			request.Header.Set("Authorization", "Bearer "+credential)
			response := httptest.NewRecorder()
			controller.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("%s accepted a non-admin credential: %d", endpoint.path, response.Code)
			}
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/installations", strings.NewReader("{\"password\":\"sample-password\"}"))
	request.Header.Set("Authorization", "Bearer "+adminToken)
	response := httptest.NewRecorder()
	controller.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), "sample-password") {
		t.Fatalf("invalid request was accepted or its password reflected: %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodPost, "/v1/updates", strings.NewReader("{\"tag\":\"https://invalid.example/bundle\"}"))
	request.Header.Set("Authorization", "Bearer "+adminToken)
	response = httptest.NewRecorder()
	controller.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("untrusted update URL was accepted: %d", response.Code)
	}
}
