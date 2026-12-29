package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DatabaseConfig selects a shared, transactional controller state. All
// replicas use the same cluster ID and credential configuration.
type DatabaseConfig struct {
	DSN                string `json:"dsn"`
	Cluster            string `json:"cluster"`
	BootstrapStateFile string `json:"bootstrap_state_file,omitempty"`
}

type SharedController struct {
	pool        *pgxpool.Pool
	cluster     string
	admin       string
	nodes       map[string]string
	profiles    map[string]NodeProfile
	fingerprint [32]byte
	static      http.Handler
	slots       chan struct{}
}

func CredentialFingerprint(admin string, nodes map[string]string, profiles ...map[string]NodeProfile) ([32]byte, error) {
	c, err := NewController(admin, nodes, profiles...)
	if err != nil {
		return [32]byte{}, err
	}
	if nodes == nil {
		nodes = map[string]string{}
	}
	data, err := json.Marshal(struct {
		Admin    string                 `json:"admin"`
		Nodes    map[string]string      `json:"nodes"`
		Profiles map[string]NodeProfile `json:"profiles,omitempty"`
	}{admin, nodes, c.profiles})
	return sha256.Sum256(data), err
}

func databasePoolConfig(dsn string) (*pgxpool.Config, error) {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" || u.Query().Get("sslmode") != "verify-full" || u.Query().Get("target_session_attrs") != "read-write" {
		return nil, fmt.Errorf("database DSN must require sslmode=verify-full and target_session_attrs=read-write")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration")
	}
	// Verify every configured connection, including failover hosts. Never use
	// a plaintext or hostname-unverified fallback supplied by the DSN or env.
	secure := func(config *tls.Config) bool {
		if config == nil || config.InsecureSkipVerify || config.ServerName == "" {
			return false
		}
		config.MinVersion = tls.VersionTLS12
		return true
	}
	if !secure(cfg.ConnConfig.TLSConfig) {
		return nil, fmt.Errorf("database TLS must verify the server hostname")
	}
	for _, fallback := range cfg.ConnConfig.Fallbacks {
		if !secure(fallback.TLSConfig) {
			return nil, fmt.Errorf("database fallback must verify the server hostname")
		}
	}
	cfg.ConnConfig.ConnectTimeout = 4 * time.Second
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "8000"
	cfg.ConnConfig.RuntimeParams["lock_timeout"] = "4000"
	cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "15000"
	cfg.ConnConfig.RuntimeParams["synchronous_commit"] = "remote_apply"
	cfg.MaxConns, cfg.MinConns = 8, 0
	return cfg, nil
}

func (c DatabaseConfig) Validate() error {
	if !validID(c.Cluster) {
		return fmt.Errorf("invalid database cluster ID")
	}
	_, err := databasePoolConfig(c.DSN)
	return err
}

// NewSharedController never serves requests from a local snapshot when the
// database is unavailable. PostgreSQL must be provisioned with schema.sql.
func NewSharedController(ctx context.Context, cfg DatabaseConfig, admin string, nodes map[string]string, profiles ...map[string]NodeProfile) (*SharedController, error) {
	if !validID(cfg.Cluster) {
		return nil, fmt.Errorf("invalid database cluster ID")
	}
	initial, err := NewController(admin, nodes, profiles...)
	if err != nil {
		return nil, err
	}
	fingerprint, err := CredentialFingerprint(admin, nodes, profiles...)
	if err != nil {
		return nil, err
	}
	poolConfig, err := databasePoolConfig(cfg.DSN)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, fmt.Errorf("could not create database pool")
	}
	s := &SharedController{pool: pool, cluster: cfg.Cluster, admin: admin, nodes: nodes, profiles: initial.configuredProfiles, fingerprint: fingerprint, static: initial.Handler(), slots: make(chan struct{}, 32)}
	if cfg.BootstrapStateFile != "" {
		data, err := os.ReadFile(cfg.BootstrapStateFile)
		if err != nil || initial.restoreState(data) != nil {
			pool.Close()
			return nil, fmt.Errorf("could not import controller state")
		}
	}
	state, err := initial.marshalState(true)
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("could not serialize initial state")
	}
	traffic, err := json.Marshal(initial.traffic)
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("could not serialize initial traffic totals")
	}
	_, err = pool.Exec(ctx, `INSERT INTO wildcontrol.state (cluster, credentials, document) VALUES ($1,$2,$3), ($4,$2,$5) ON CONFLICT (cluster) DO NOTHING`, cfg.Cluster, fingerprint[:], state, s.trafficKey(), traffic)
	if err != nil || s.ready(ctx) != nil {
		pool.Close()
		return nil, fmt.Errorf("shared controller state unavailable or credentials differ")
	}
	return s, nil
}

func (s *SharedController) Close() { s.pool.Close() }

// Older replicas rewrite the main state document during a rolling upgrade.
// Store counters in a separate row that those versions will leave intact.
func (s *SharedController) trafficKey() string { return s.cluster + "/traffic" }

func (s *SharedController) ready(ctx context.Context) error {
	var fingerprint []byte
	var readonly bool
	err := s.pool.QueryRow(ctx, `SELECT credentials, current_setting('transaction_read_only')::boolean FROM wildcontrol.state WHERE cluster=$1 AND version=1`, s.cluster).Scan(&fingerprint, &readonly)
	if err != nil || readonly || subtle.ConstantTimeCompare(fingerprint, s.fingerprint[:]) != 1 {
		return fmt.Errorf("shared controller state unavailable")
	}
	return nil
}

func (s *SharedController) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-WildControl-Cluster", s.cluster)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.URL.Path == "/" || r.URL.Path == "/panel.js" || r.URL.Path == "/panel.css" {
		s.static.ServeHTTP(w, r)
		return
	}
	if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if s.ready(ctx) != nil {
			http.Error(w, "shared controller unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/v1/") {
		http.NotFound(w, r)
		return
	}
	isReport := r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/nodes/") && strings.HasSuffix(r.URL.Path, "/report")
	if (!isReport && !authorized(r, s.admin)) || (isReport && (!strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || len(r.Header.Get("Authorization")) < 39)) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		http.Error(w, "controller busy", http.StatusServiceUnavailable)
		return
	}
	// Consume and bound the body before taking a distributed row lock. A
	// slow sender cannot hold the lock open while uploading its request.
	var limit int64 = 1 << 20
	if panelBackupUpload(r) {
		select {
		case sharedBackupUploads <- struct{}{}:
			defer func() { <-sharedBackupUploads }()
		default:
			http.Error(w, "another backup upload is running", http.StatusServiceUnavailable)
			return
		}
		limit = panelBackupUploadLimit
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		if _, tooLarge := err.(*http.MaxBytesError); tooLarge {
			http.Error(w, "request exceeds the upload limit", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if isReport {
		allowed, err := s.authorizeReport(ctx, r)
		if err != nil {
			http.Error(w, "shared controller unavailable", http.StatusServiceUnavailable)
			return
		}
		if !allowed {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	if err := s.serveTransaction(ctx, w, r); err != nil {
		// No success or job is returned until the transaction commits. Avoid
		// echoing database details, credentials, or uncertain commit outcomes.
		http.Error(w, "shared controller unavailable", http.StatusServiceUnavailable)
	}
}

// Reject invalid heartbeat credentials before acquiring the mutation lock.
// The report handler still authenticates against the freshly locked state to
// prevent a revocation race between this read and the actual operation.
func (s *SharedController) authorizeReport(ctx context.Context, r *http.Request) (bool, error) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/nodes/"), "/report")
	if !validID(id) {
		return false, nil
	}
	if token := s.nodes[id]; token != "" {
		return authorized(r, token), nil
	}
	var fingerprint, document []byte
	if err := s.pool.QueryRow(ctx, `SELECT credentials, document FROM wildcontrol.state WHERE cluster=$1 AND version=1`, s.cluster).Scan(&fingerprint, &document); err != nil || subtle.ConstantTimeCompare(fingerprint, s.fingerprint[:]) != 1 {
		return false, fmt.Errorf("invalid shared state")
	}
	var enrollment struct {
		Enrolled map[string]string `json:"enrolled"`
	}
	if err := json.Unmarshal(document, &enrollment); err != nil {
		return false, err
	}
	return authorizedDigest(r, enrollment.Enrolled[id]), nil
}

func (s *SharedController) serveTransaction(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	write := r.Method != http.MethodGet && r.Method != http.MethodHead
	if r.Method == http.MethodPost && (r.URL.Path == "/v1/backup/export" || r.URL.Path == "/v1/backup/preview") {
		write = false
	}
	response := &bufferedResponse{header: make(http.Header)}
	if err := s.withController(ctx, write, func(c *Controller) bool {
		c.Handler().ServeHTTP(response, r.WithContext(ctx))
		return response.status < 400
	}); err != nil {
		return err
	}
	if response.status == 0 {
		response.status = http.StatusOK
	}
	for k, values := range response.header {
		w.Header()[k] = values
	}
	w.WriteHeader(response.status)
	_, _ = w.Write(response.body.Bytes())
	return nil
}

// A callback returns true when a write transaction should persist the state.
func (s *SharedController) withController(ctx context.Context, write bool, use func(*Controller) bool) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadWrite})
	if err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	query := `SELECT primary_state.credentials, primary_state.document, traffic_state.credentials, traffic_state.document
		FROM wildcontrol.state AS primary_state JOIN wildcontrol.state AS traffic_state ON traffic_state.cluster=$2 AND traffic_state.version=1
		WHERE primary_state.cluster=$1 AND primary_state.version=1`
	if write {
		query += ` FOR UPDATE`
	}
	var fingerprint, document, trafficFingerprint, trafficDocument []byte
	if err := tx.QueryRow(ctx, query, s.cluster, s.trafficKey()).Scan(&fingerprint, &document, &trafficFingerprint, &trafficDocument); err != nil ||
		subtle.ConstantTimeCompare(fingerprint, s.fingerprint[:]) != 1 || subtle.ConstantTimeCompare(trafficFingerprint, s.fingerprint[:]) != 1 {
		return fmt.Errorf("invalid shared state")
	}
	c, err := NewController(s.admin, s.nodes, s.profiles)
	if err != nil {
		return err
	}
	if err := c.restoreState(document); err != nil {
		return err
	}
	var ledgers map[string]nodeTraffic
	if err := json.Unmarshal(trafficDocument, &ledgers); err != nil {
		return err
	}
	c.restoreTraffic(ledgers)
	if changed := use(c); write && changed {
		updated, err := c.marshalState(true)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE wildcontrol.state SET document=$1 WHERE cluster=$2`, updated, s.cluster); err != nil {
			return err
		}
		traffic, err := json.Marshal(c.traffic)
		if err != nil {
			return err
		}
		if !bytes.Equal(traffic, trafficDocument) {
			if _, err := tx.Exec(ctx, `UPDATE wildcontrol.state SET document=$1 WHERE cluster=$2`, traffic, s.trafficKey()); err != nil {
				return err
			}
		}
	}
	return tx.Commit(ctx)
}

type bufferedResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header { return b.header }
func (b *bufferedResponse) WriteHeader(status int) {
	if b.status == 0 {
		b.status = status
	}
}
func (b *bufferedResponse) Write(data []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(data)
}
