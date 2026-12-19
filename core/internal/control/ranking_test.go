package control

import (
	"math"
	"testing"
	"time"
)

func TestRank(t *testing.T) {
	now := time.Now()
	targets := Targets{time.Minute, 20, 0.1, 50, 10, 100}
	base := Measurement{CandidateID: "healthy", Source: "a", Destination: "b", Workload: "test", MeasuredAt: now,
		Verified: true, Sent: 100, Received: 100, P95RTTMS: 50, JitterMS: 10, UploadMbps: 100, DownloadMbps: 100}
	slow := base
	slow.CandidateID, slow.UploadMbps = "slow", 10
	failed := base
	failed.CandidateID, failed.Verified = "failed", false
	stale := base
	stale.CandidateID, stale.MeasuredAt = "stale", now.Add(-2*time.Minute)
	loss := base
	loss.CandidateID, loss.Received = "loss", 89
	invalid := base
	invalid.CandidateID, invalid.P95RTTMS = "invalid", math.NaN()
	results, err := Rank([]Measurement{slow, failed, stale, loss, invalid, base}, Balanced, targets, now)
	if err != nil || len(results) != 6 {
		t.Fatalf("unexpected result: %v, %v", results, err)
	}
	if results[0].CandidateID != "healthy" || results[0].Score != 100 || results[1].CandidateID != "slow" {
		t.Fatalf("unexpected rank: %v", results)
	}
	for _, result := range results[2:] {
		if result.Eligible || result.Reason == "" {
			t.Errorf("invalid candidate eligible: %v", result)
		}
	}
	slow.Destination = "c"
	if _, err := Rank([]Measurement{base, slow}, Balanced, targets, now); err == nil {
		t.Fatal("compared different paths")
	}
}
