// Package control contains the engine-independent WildPaqet V4 control logic.
package control

import (
	"fmt"
	"math"
	"sort"
	"time"
)

type Policy string

const (
	Balanced   Policy = "balanced"
	Latency    Policy = "latency"
	Throughput Policy = "throughput"
)

// Measurement describes a completed application-level probe of one candidate
// on a directed node pair. It can be produced by any supported tunnel engine.
type Measurement struct {
	CandidateID  string    `json:"candidate_id"`
	Source       string    `json:"source"`
	Destination  string    `json:"destination"`
	Workload     string    `json:"workload"`
	MeasuredAt   time.Time `json:"measured_at"`
	Verified     bool      `json:"verified"`
	Sent         int       `json:"sent"`
	Received     int       `json:"received"`
	P95RTTMS     float64   `json:"p95_rtt_ms"`
	JitterMS     float64   `json:"jitter_ms"`
	UploadMbps   float64   `json:"upload_mbps"`
	DownloadMbps float64   `json:"download_mbps"`
}

// Targets define the explicit policy calibration for comparable probe runs.
type Targets struct {
	MaxAge         time.Duration
	MinSamples     int
	MaxLoss        float64 // fraction between zero and one
	TargetRTTMS    float64
	TargetJitterMS float64
	TargetMbps     float64
}

type Recommendation struct {
	CandidateID string  `json:"candidate_id"`
	Eligible    bool    `json:"eligible"`
	Reason      string  `json:"reason,omitempty"`
	Score       float64 `json:"score"`
	Reliability float64 `json:"reliability"`
	Latency     float64 `json:"latency"`
	Throughput  float64 `json:"throughput"`
}

// Rank compares measurements from one directed path and workload. Failed,
// stale and incomplete results remain visible without becoming recommendations.
func Rank(measurements []Measurement, policy Policy, targets Targets, now time.Time) ([]Recommendation, error) {
	var reliabilityWeight, latencyWeight, throughputWeight float64
	switch policy {
	case Balanced:
		reliabilityWeight, latencyWeight, throughputWeight = 0.5, 0.3, 0.2
	case Latency:
		reliabilityWeight, latencyWeight, throughputWeight = 0.5, 0.4, 0.1
	case Throughput:
		reliabilityWeight, latencyWeight, throughputWeight = 0.5, 0.1, 0.4
	default:
		return nil, fmt.Errorf("unknown route policy %q", policy)
	}
	if targets.MaxAge <= 0 || targets.MinSamples <= 0 || !nonnegative(targets.MaxLoss) || targets.MaxLoss >= 1 ||
		!positive(targets.TargetRTTMS) || !positive(targets.TargetJitterMS) || !positive(targets.TargetMbps) {
		return nil, fmt.Errorf("invalid scoring targets")
	}
	results := make([]Recommendation, 0, len(measurements))
	seen := make(map[string]bool, len(measurements))
	for _, m := range measurements {
		first := measurements[0]
		if m.Source == "" || m.Destination == "" || m.Source == m.Destination || m.Workload == "" ||
			m.Source != first.Source || m.Destination != first.Destination || m.Workload != first.Workload {
			return nil, fmt.Errorf("measurements must share a valid directed path and workload")
		}
		if m.CandidateID == "" || seen[m.CandidateID] {
			return nil, fmt.Errorf("missing or duplicate candidate ID %q", m.CandidateID)
		}
		seen[m.CandidateID] = true
		r := Recommendation{CandidateID: m.CandidateID}
		switch {
		case m.MeasuredAt.IsZero() || m.MeasuredAt.After(now) || now.Sub(m.MeasuredAt) > targets.MaxAge:
			r.Reason = "measurement is stale or has an invalid timestamp"
		case !m.Verified:
			r.Reason = "authenticated forwarding was not verified"
		case m.Sent < targets.MinSamples || m.Received <= 0 || m.Received > m.Sent:
			r.Reason = "insufficient or invalid samples"
		case !positive(m.P95RTTMS) || !nonnegative(m.JitterMS) || !positive(m.UploadMbps) || !positive(m.DownloadMbps):
			r.Reason = "incomplete or invalid latency or goodput measurements"
		default:
			r.Reliability = float64(m.Received) / float64(m.Sent)
			if float64(m.Sent-m.Received)/float64(m.Sent) > targets.MaxLoss {
				r.Reason = "probe loss exceeds policy limit"
				break
			}
			r.Latency = (math.Min(1, targets.TargetRTTMS/m.P95RTTMS) + math.Min(1, targets.TargetJitterMS/math.Max(m.JitterMS, targets.TargetJitterMS))) / 2
			r.Throughput = math.Min(1, math.Min(m.UploadMbps, m.DownloadMbps)/targets.TargetMbps)
			r.Score = 100 * (r.Reliability*reliabilityWeight + r.Latency*latencyWeight + r.Throughput*throughputWeight)
			r.Eligible = true
		}
		results = append(results, r)
	}
	sort.Slice(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if a.Eligible != b.Eligible {
			return a.Eligible
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.CandidateID < b.CandidateID
	})
	return results, nil
}

func nonnegative(value float64) bool {
	return value >= 0 && !math.IsInf(value, 0)
}

func positive(value float64) bool {
	return value > 0 && !math.IsInf(value, 0)
}
