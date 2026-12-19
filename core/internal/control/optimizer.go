package control

import (
	"fmt"
	"time"
)

// Trial is a paired measurement under the same offered workload. Each trial
// must come from a separate probe round, with baseline and candidate measured
// close together. Only recommendation is produced here; applying and rolling
// back the actual configuration is the responsibility of the deployment job.
type Trial struct {
	Baseline  Measurement `json:"baseline"`
	Candidate Measurement `json:"candidate"`
}

type OptimizationDecision struct {
	Improve bool   `json:"improve"`
	Reason  string `json:"reason"`
}

// Optimize requires three recent paired wins and rejects any degradation in
// loss, latency, jitter or either direction of goodput beyond explicit noise
// tolerances. Targets and margins are policy inputs, subject to field calibration.
func Optimize(trials []Trial, policy Policy, targets Targets, now time.Time) (OptimizationDecision, error) {
	if len(trials) < 3 {
		return OptimizationDecision{Reason: "at least three paired trials required"}, nil
	}
	ids := trials[0]
	var previous time.Time
	for _, trial := range trials {
		b, c := trial.Baseline, trial.Candidate
		if b.CandidateID != ids.Baseline.CandidateID || c.CandidateID != ids.Candidate.CandidateID || b.Source != ids.Baseline.Source || b.Destination != ids.Baseline.Destination || b.Workload != ids.Baseline.Workload || b.Sent != c.Sent || b.Sent != ids.Baseline.Sent {
			return OptimizationDecision{}, fmt.Errorf("inconsistent optimization trials")
		}
		if !b.MeasuredAt.After(previous) || !c.MeasuredAt.After(previous) || b.MeasuredAt.Sub(c.MeasuredAt).Abs() > time.Minute {
			return OptimizationDecision{Reason: "trial timestamps are not independent and comparable"}, nil
		}
		previous = maxTime(b.MeasuredAt, c.MeasuredAt)
		ranked, err := Rank([]Measurement{b, c}, policy, targets, now)
		if err != nil {
			return OptimizationDecision{}, err
		}
		if !ranked[0].Eligible || !ranked[1].Eligible || ranked[0].CandidateID != c.CandidateID || ranked[0].Score-ranked[1].Score < 3 {
			return OptimizationDecision{Reason: "candidate did not consistently improve score by three points"}, nil
		}
		if c.Received < b.Received || c.P95RTTMS > b.P95RTTMS*1.05 || c.JitterMS > b.JitterMS*1.05+1 || c.UploadMbps < b.UploadMbps*0.95 || c.DownloadMbps < b.DownloadMbps*0.95 {
			return OptimizationDecision{Reason: "candidate regressed a quality metric"}, nil
		}
	}
	return OptimizationDecision{Improve: true, Reason: "all paired trials improved within quality tolerances"}, nil
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
