package control

import (
	"net/http"
	"time"
)

type MetricSample struct {
	At               time.Time `json:"at"`
	Telemetry        Telemetry `json:"telemetry"`
	TXBytesPerSecond *float64  `json:"tx_bytes_per_second,omitempty"`
	RXBytesPerSecond *float64  `json:"rx_bytes_per_second,omitempty"`
}

const metricHistoryLimit = 360

// Keep a bounded rolling view per observed instance. Counter resets are
// represented as unknown rate, not negative traffic spikes.
func (c *Controller) recordMetrics(node string, instances []InstanceStatus, now time.Time) {
	if c.metrics[node] == nil {
		c.metrics[node] = make(map[string][]MetricSample)
	}
	current := make(map[string]bool, len(instances))
	for _, instance := range instances {
		current[instance.ID] = true
		if instance.Telemetry == nil {
			continue
		}
		history := c.metrics[node][instance.ID]
		sample := MetricSample{At: now, Telemetry: *instance.Telemetry}
		if len(history) > 0 {
			previous := history[len(history)-1]
			seconds := now.Sub(previous.At).Seconds()
			if seconds > 0 && seconds <= 120 {
				if sample.Telemetry.TXBytes >= previous.Telemetry.TXBytes {
					rate := float64(sample.Telemetry.TXBytes-previous.Telemetry.TXBytes) / seconds
					sample.TXBytesPerSecond = &rate
				}
				if sample.Telemetry.RXBytes >= previous.Telemetry.RXBytes {
					rate := float64(sample.Telemetry.RXBytes-previous.Telemetry.RXBytes) / seconds
					sample.RXBytesPerSecond = &rate
				}
			}
		}
		if len(history) == metricHistoryLimit {
			copy(history, history[1:])
			history[len(history)-1] = sample
		} else {
			history = append(history, sample)
		}
		c.metrics[node][instance.ID] = history
	}
	// Bound memory for removed instances; their job/probe history persists separately.
	for id := range c.metrics[node] {
		if !current[id] {
			delete(c.metrics[node], id)
		}
	}
}

func (c *Controller) metricHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	node, instance := q.Get("node"), q.Get("instance")
	if node == "" || instance == "" {
		http.Error(w, "select node and instance", 400)
		return
	}
	c.mu.Lock()
	history := append([]MetricSample{}, c.metrics[node][instance]...)
	c.mu.Unlock()
	respond(w, history)
}
