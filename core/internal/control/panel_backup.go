package control

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"paqet/internal/buildinfo"
)

const (
	panelBackupMagic       = "WildPaqet backup\x00\x01"
	panelBackupSaltSize    = 16
	panelBackupLimit       = 32 << 20
	panelBackupUploadLimit = panelBackupLimit + 8192
)

// Bound memory use from password derivation and concurrent database uploads.
var panelBackupWork = make(chan struct{}, 1)
var sharedBackupUploads = make(chan struct{}, 2)

type panelBackupDocument struct {
	CreatedAt time.Time       `json:"created_at"`
	Version   string          `json:"controller_version"`
	Fleet     [32]byte        `json:"configured_fleet"`
	State     json.RawMessage `json:"state"`
}

type panelBackupPreview struct {
	CreatedAt   time.Time `json:"created_at"`
	Version     string    `json:"controller_version"`
	Digest      string    `json:"digest"`
	Nodes       int       `json:"nodes"`
	Tunnels     int       `json:"tunnels"`
	Services    int       `json:"services"`
	EntryGroups int       `json:"entry_groups"`
	Jobs        int       `json:"jobs"`
	Block       string    `json:"restore_block,omitempty"`
}

func panelBackupUpload(r *http.Request) bool {
	return r.Method == http.MethodPost && (r.URL.Path == "/v1/backup/preview" || r.URL.Path == "/v1/backup/restore")
}

func (c *Controller) panelBackupOnly(handler http.HandlerFunc) http.HandlerFunc {
	return c.adminOnly(func(w http.ResponseWriter, r *http.Request) {
		select {
		case panelBackupWork <- struct{}{}:
			defer func() { <-panelBackupWork }()
			handler(w, r)
		default:
			http.Error(w, "another backup operation is running", http.StatusServiceUnavailable)
		}
	})
}

func validBackupPassphrase(passphrase string) bool {
	return len(passphrase) >= 12 && len(passphrase) <= 256 && strings.TrimSpace(passphrase) != ""
}

func panelBackupCipher(passphrase, salt []byte) (cipher.AEAD, error) {
	key := argon2.IDKey(passphrase, salt, 3, 64*1024, 4, 32)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func sealPanelBackup(passphrase string, plain []byte) ([]byte, error) {
	header := make([]byte, len(panelBackupMagic)+panelBackupSaltSize)
	copy(header, panelBackupMagic)
	salt := header[len(panelBackupMagic):]
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	password := []byte(passphrase)
	defer clear(password)
	aead, err := panelBackupCipher(password, salt)
	if err != nil {
		return nil, err
	}
	size := len(header) + len(plain) + aead.Overhead()
	if size > panelBackupLimit {
		return nil, fmt.Errorf("panel state exceeds the 32 MiB backup limit")
	}
	archive := make([]byte, len(header), size)
	copy(archive, header)
	return aead.Seal(archive, nil, plain, header), nil
}

func openPanelBackup(passphrase, archive []byte) ([]byte, error) {
	headerSize := len(panelBackupMagic) + panelBackupSaltSize
	if len(archive) <= headerSize || len(archive) > panelBackupLimit || !bytes.HasPrefix(archive, []byte(panelBackupMagic)) {
		return nil, fmt.Errorf("invalid or unsupported WildPaqet backup file")
	}
	header := archive[:headerSize]
	aead, err := panelBackupCipher(passphrase, header[len(panelBackupMagic):])
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nil, archive[headerSize:], header)
	if err != nil {
		return nil, fmt.Errorf("wrong backup passphrase or damaged backup file")
	}
	return plain, nil
}

func (c *Controller) panelBackupFleet() [32]byte {
	// The replacement Controller can have a different admin token, TLS
	// configuration or state backend, but statically provisioned nodes must match.
	data, _ := json.Marshal(struct {
		Tokens   map[string]string
		Profiles map[string]NodeProfile
	}{c.tokens, c.configuredProfiles})
	defer clear(data)
	return sha256.Sum256(data)
}

func panelSnapshotBusy(state controllerState) bool {
	if len(state.Removals) != 0 || len(state.Cleanups) != 0 {
		return true
	}
	for _, job := range state.Jobs {
		if job.State == "pending" {
			return true
		}
	}
	for _, tunnel := range state.Tunnels {
		if tunnel.CurrentJob != "" || tunnel.EditSettings != nil {
			return true
		}
	}
	for _, group := range state.EntryGroups {
		if group.Removing {
			return true
		}
	}
	for _, service := range state.Services {
		for _, port := range service.Ports {
			if port.State == "provisioning" {
				return true
			}
		}
	}
	return false
}

func (c *Controller) backupSnapshot() (panelBackupDocument, int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.backupSnapshotLocked()
}

func (c *Controller) backupSnapshotLocked() (panelBackupDocument, int, error) {
	state := c.snapshotState(false)
	if panelSnapshotBusy(state) {
		return panelBackupDocument{}, http.StatusConflict, fmt.Errorf("finish pending deployments, edits and removals before creating a backup")
	}
	state.Onboarding = nil // A restore never reopens enrollment codes.
	state.Telegram = nil   // Keep bot credentials and delivery state local to the Controller.
	data, err := json.Marshal(state)
	if err != nil {
		return panelBackupDocument{}, http.StatusInternalServerError, fmt.Errorf("could not serialize panel state")
	}
	if len(data) >= panelBackupLimit {
		clear(data)
		return panelBackupDocument{}, http.StatusUnprocessableEntity, fmt.Errorf("panel state exceeds the 32 MiB backup limit")
	}
	return panelBackupDocument{CreatedAt: time.Now().UTC(), Version: buildinfo.CurrentLabel(), Fleet: c.panelBackupFleet(), State: data}, http.StatusOK, nil
}

func (c *Controller) exportPanelBackup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !validBackupPassphrase(req.Passphrase) {
		http.Error(w, "backup passphrase must be 12 to 256 bytes", http.StatusBadRequest)
		return
	}
	doc, status, err := c.backupSnapshot()
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	archive, err := encodePanelBackup(req.Passphrase, doc)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=wildpaqet-%s.wpaqbackup", doc.CreatedAt.Format("20060102T150405Z")))
	_, _ = w.Write(archive)
}

func encodePanelBackup(passphrase string, doc panelBackupDocument) ([]byte, error) {
	defer clear(doc.State)
	plain, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("could not serialize panel backup")
	}
	defer clear(plain)
	return sealPanelBackup(passphrase, plain)
}

type panelBackupInput struct {
	backup, passphrase, confirmation []byte
}

func readPanelBackup(w http.ResponseWriter, r *http.Request) (panelBackupInput, error) {
	r.Body = http.MaxBytesReader(w, r.Body, panelBackupUploadLimit)
	form, err := r.MultipartReader()
	if err != nil {
		return panelBackupInput{}, fmt.Errorf("backup upload must be a multipart form")
	}
	var input panelBackupInput
	for {
		part, err := form.NextPart()
		if err == io.EOF {
			if len(input.backup) == 0 || !validBackupPassphrase(string(input.passphrase)) {
				return input, fmt.Errorf("select a backup file and enter its passphrase")
			}
			return input, nil
		}
		if err != nil {
			return input, err
		}
		var field *[]byte
		var limit int64
		switch part.FormName() {
		case "backup":
			field, limit = &input.backup, panelBackupLimit
		case "passphrase":
			field, limit = &input.passphrase, 256
		case "confirmation":
			field, limit = &input.confirmation, sha256.Size*2
		default:
			return input, fmt.Errorf("unexpected backup upload field")
		}
		if *field != nil {
			return input, fmt.Errorf("duplicate backup upload field")
		}
		*field, err = io.ReadAll(io.LimitReader(part, limit+1))
		if err != nil {
			return input, err
		}
		if int64(len(*field)) > limit {
			return input, &http.MaxBytesError{Limit: limit}
		}
	}
}

func (c *Controller) validatePanelBackup(plain []byte, digest string) (*Controller, panelBackupPreview, error) {
	var doc panelBackupDocument
	if err := json.Unmarshal(plain, &doc); err != nil || doc.CreatedAt.IsZero() || doc.Version == "" {
		return nil, panelBackupPreview{}, fmt.Errorf("invalid backup metadata")
	}
	defer clear(doc.State)
	if doc.Fleet != c.panelBackupFleet() {
		return nil, panelBackupPreview{}, fmt.Errorf("backup does not match this Controller's configured static nodes and profiles")
	}
	var state controllerState
	decoder := json.NewDecoder(bytes.NewReader(doc.State))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil || state.Jobs == nil || state.Tunnels == nil ||
		state.Telegram != nil || len(state.Onboarding) != 0 || len(state.Nodes) != 0 || len(state.Metrics) != 0 || panelSnapshotBusy(state) {
		return nil, panelBackupPreview{}, fmt.Errorf("backup contains incompatible state or unfinished operations")
	}
	candidate, err := NewController(c.admin, c.tokens, c.configuredProfiles)
	if err != nil || candidate.restoreState(doc.State) != nil {
		return nil, panelBackupPreview{}, fmt.Errorf("backup cannot be loaded with the current Controller configuration")
	}
	return candidate, panelBackupPreview{
		CreatedAt: doc.CreatedAt, Version: doc.Version, Digest: digest,
		Nodes: len(candidate.nodes), Tunnels: len(candidate.tunnels), Services: len(candidate.services),
		EntryGroups: len(candidate.entryGroups), Jobs: len(candidate.jobs),
	}, nil
}

func (c *Controller) panelRestoreBlock() string {
	if len(c.jobs)+len(c.tunnels)+len(c.services)+len(c.entryGroups)+len(c.enrolled)+len(c.revoked)+
		len(c.detached)+len(c.profileEdits)+len(c.removals)+len(c.cleanups)+len(c.traffic)+len(c.routeIncidents) != 0 {
		return "Restore requires an empty Controller state store. Use an isolated replacement Controller."
	}
	for _, node := range c.nodes {
		if !node.LastSeen.IsZero() {
			return "Isolate the replacement Controller from Agents before restoring."
		}
	}
	for _, ticket := range c.onboarding {
		if ticket.Expires.After(time.Now()) {
			return "An enrollment code is active on the replacement Controller."
		}
	}
	return ""
}

func (c *Controller) previewPanelBackup(w http.ResponseWriter, r *http.Request) {
	c.importPanelBackup(w, r, false)
}

func (c *Controller) restorePanelBackup(w http.ResponseWriter, r *http.Request) {
	c.importPanelBackup(w, r, true)
}

func (c *Controller) importPanelBackup(w http.ResponseWriter, r *http.Request, restore bool) {
	input, err := readPanelBackup(w, r)
	defer clear(input.passphrase)
	if err != nil {
		status := http.StatusBadRequest
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, "invalid backup upload: "+err.Error(), status)
		return
	}
	sum := sha256.Sum256(input.backup)
	digest := hex.EncodeToString(sum[:])
	if restore && string(input.confirmation) != digest {
		http.Error(w, "review and confirm this exact backup file before restoring", http.StatusConflict)
		return
	}
	plain, err := openPanelBackup(input.passphrase, input.backup)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	defer clear(plain)
	candidate, preview, err := c.validatePanelBackup(plain, digest)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	preview.Block = c.panelRestoreBlock()
	if !restore {
		respond(w, preview)
		return
	}
	if preview.Block != "" {
		http.Error(w, preview.Block, http.StatusConflict)
		return
	}
	if r.Context().Err() != nil {
		http.Error(w, "backup restore request expired", http.StatusRequestTimeout)
		return
	}
	// Persist before changing standalone memory. The shared handler commits
	// state and traffic in its database transaction before sending success.
	candidate.statePath = c.statePath
	if err := candidate.saveJobs(); err != nil {
		http.Error(w, "could not persist panel restore", http.StatusInternalServerError)
		return
	}
	c.profiles, c.profileEdits, c.onboarding = candidate.profiles, candidate.profileEdits, candidate.onboarding
	c.enrolled, c.revoked, c.detached = candidate.enrolled, candidate.revoked, candidate.detached
	c.cleanups, c.cleanedStatic = candidate.cleanups, candidate.cleanedStatic
	c.nodes, c.metrics, c.traffic = candidate.nodes, candidate.metrics, candidate.traffic
	c.jobs, c.tunnels, c.services = candidate.jobs, candidate.tunnels, candidate.services
	c.entryGroups, c.removals, c.routeIncidents = candidate.entryGroups, candidate.removals, candidate.routeIncidents
	respond(w, preview)
}
