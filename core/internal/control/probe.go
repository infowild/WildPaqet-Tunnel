package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	probeFrames        = 24
	probeFrameBytes    = 1024
	probeTransferBytes = 1 << 20
	ProbeWorkload      = "https-echo24x1k-transfer1m-v1"
)

// ProbeHandler is run at a controlled destination behind a tunnel forward.
// It requires HTTPS at its listener and a dedicated probe credential.
func ProbeHandler(token string) (http.Handler, error) {
	if !validCredential(token) {
		return nil, fmt.Errorf("probe credential must contain at least 32 characters")
	}
	payload := make([]byte, probeTransferBytes)
	if _, err := rand.Read(payload); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(payload)
	sem := make(chan struct{}, 4)
	mux := http.NewServeMux()
	read := func(w http.ResponseWriter, r *http.Request, size int) ([]byte, bool) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(size)))
		if err != nil || len(data) != size {
			http.Error(w, "invalid probe payload", 400)
			return nil, false
		}
		return data, true
	}
	mux.HandleFunc("POST /echo", func(w http.ResponseWriter, r *http.Request) {
		if data, ok := read(w, r, probeFrameBytes); ok {
			_, _ = w.Write(data)
		}
	})
	mux.HandleFunc("POST /upload", func(w http.ResponseWriter, r *http.Request) {
		if data, ok := read(w, r, probeTransferBytes); ok {
			hash := sha256.Sum256(data)
			_, _ = w.Write([]byte(hex.EncodeToString(hash[:])))
		}
	})
	mux.HandleFunc("GET /download", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Probe-SHA256", hex.EncodeToString(digest[:]))
		_, _ = w.Write(payload)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || !authorized(r, token) {
			http.Error(w, "unauthorized", 401)
			return
		}
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			http.Error(w, "probe busy", 429)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/octet-stream")
		mux.ServeHTTP(w, r)
	}), nil
}

type ProbeConfig struct {
	URL         string `json:"url"`
	Token       string `json:"token"`
	CandidateID string `json:"candidate_id"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
}

func (cfg ProbeConfig) Validate() error {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !validCredential(cfg.Token) || !validID(cfg.CandidateID) || !validID(cfg.Source) || !validID(cfg.Destination) || cfg.Source == cfg.Destination {
		return fmt.Errorf("invalid probe configuration")
	}
	return nil
}

// CheckProbe is a small authenticated health signal, separate from the full
// quality workload. It never contributes samples to optimizer rankings.
func CheckProbe(ctx context.Context, client *http.Client, cfg ProbeConfig) bool {
	return checkProbeError(ctx, client, cfg) == nil
}

// Report the failed operation without copying request URLs, headers or raw
// response bodies into Controller history.
func probeTransportError(err error) error {
	var networkError net.Error
	var certificateError *tls.CertificateVerificationError
	var recordError tls.RecordHeaderError
	var dnsError *net.DNSError
	switch {
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("request canceled")
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &networkError) && networkError.Timeout():
		return fmt.Errorf("request timed out")
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("connection refused")
	case errors.Is(err, syscall.ECONNRESET):
		return fmt.Errorf("connection reset")
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return fmt.Errorf("network or host unreachable")
	case errors.As(err, &certificateError):
		return fmt.Errorf("TLS certificate verification failed")
	case errors.As(err, &recordError):
		return fmt.Errorf("peer did not return a valid TLS record")
	case errors.As(err, &dnsError):
		return fmt.Errorf("DNS lookup failed")
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return fmt.Errorf("connection closed before a complete response")
	case errors.Is(err, net.ErrClosed):
		return fmt.Errorf("socket closed")
	default:
		return fmt.Errorf("transport failed without a recognized network error")
	}
}

func checkProbeError(ctx context.Context, client *http.Client, cfg ProbeConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	frame := make([]byte, probeFrameBytes)
	if _, err := rand.Read(frame); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(cfg.URL, "/")+"/echo", bytes.NewReader(frame))
	if err != nil {
		return fmt.Errorf("could not build probe request")
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	res, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("probe request: %w", probeTransportError(err))
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("probe HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, probeFrameBytes+1))
	if err != nil {
		return fmt.Errorf("probe response: %w", probeTransportError(err))
	}
	if !bytes.Equal(data, frame) {
		return fmt.Errorf("probe echo did not match the request")
	}
	return nil
}

// Measure executes the same bounded workload through an existing candidate
// tunnel forward. RTT samples are application round trips; measured goodput
// includes the request overhead, so compare only equal workload versions.
func Measure(ctx context.Context, client *http.Client, cfg ProbeConfig) (Measurement, error) {
	m := Measurement{CandidateID: cfg.CandidateID, Source: cfg.Source, Destination: cfg.Destination, Workload: ProbeWorkload, MeasuredAt: time.Now().UTC()}
	if err := cfg.Validate(); err != nil {
		return m, err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	request := func(method, path string, data []byte, limit int) ([]byte, http.Header, time.Duration, error) {
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(cfg.URL, "/")+path, bytes.NewReader(data))
		if err != nil {
			return nil, nil, 0, fmt.Errorf("could not build probe request")
		}
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
		start := time.Now()
		res, err := client.Do(req)
		if err != nil {
			return nil, nil, 0, probeTransportError(err)
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, nil, 0, fmt.Errorf("probe HTTP %d", res.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, int64(limit+1)))
		// A one-millisecond timing floor keeps sub-resolution loopback samples
		// conservative and prevents zero-duration throughput from becoming Inf.
		elapsed := max(time.Since(start), time.Millisecond)
		if err != nil {
			return nil, nil, elapsed, probeTransportError(err)
		}
		if len(body) > limit {
			return nil, nil, elapsed, fmt.Errorf("invalid probe response")
		}
		return body, res.Header, elapsed, nil
	}
	var rtts []float64
	var echoFailure error
	for range probeFrames {
		frame := make([]byte, probeFrameBytes)
		if _, err := rand.Read(frame); err != nil {
			return m, err
		}
		m.Sent++
		echo, _, elapsed, err := request(http.MethodPost, "/echo", frame, probeFrameBytes)
		if err != nil || !bytes.Equal(frame, echo) {
			if ctx.Err() != nil {
				return m, fmt.Errorf("echo: %w", probeTransportError(ctx.Err()))
			}
			echoFailure = err
			if echoFailure == nil {
				echoFailure = fmt.Errorf("echo response did not match")
			}
			continue
		}
		m.Received++
		rtts = append(rtts, float64(elapsed)/float64(time.Millisecond))
	}
	if len(rtts) == 0 {
		return m, fmt.Errorf("no verified echo responses: %w", echoFailure)
	}
	for i := 1; i < len(rtts); i++ {
		m.JitterMS += math.Abs(rtts[i] - rtts[i-1])
	}
	if len(rtts) > 1 {
		m.JitterMS /= float64(len(rtts) - 1)
	}
	sort.Float64s(rtts)
	m.P95RTTMS = rtts[int(math.Ceil(.95*float64(len(rtts))))-1]
	data := make([]byte, probeTransferBytes)
	if _, err := rand.Read(data); err != nil {
		return m, fmt.Errorf("could not create upload probe payload")
	}
	ack, _, elapsed, err := request(http.MethodPost, "/upload", data, 64)
	if err != nil {
		return m, fmt.Errorf("upload probe: %w", err)
	}
	digest := sha256.Sum256(data)
	if string(ack) != hex.EncodeToString(digest[:]) {
		return m, fmt.Errorf("upload integrity mismatch")
	}
	m.UploadMbps = float64(len(data)*8) / elapsed.Seconds() / 1e6
	download, headers, elapsed, err := request(http.MethodGet, "/download", nil, probeTransferBytes)
	if err != nil {
		return m, fmt.Errorf("download probe: %w", err)
	}
	digest = sha256.Sum256(download)
	if len(download) != probeTransferBytes || headers.Get("X-Probe-SHA256") != hex.EncodeToString(digest[:]) {
		return m, fmt.Errorf("download integrity mismatch")
	}
	m.DownloadMbps = float64(len(download)*8) / elapsed.Seconds() / 1e6
	m.Verified = true
	m.MeasuredAt = time.Now().UTC()
	return m, nil
}
