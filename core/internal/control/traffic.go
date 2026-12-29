package control

import (
	"maps"
	"math"
	"net/http"
)

type trafficBytes struct {
	TX uint64 `json:"tx"`
	RX uint64 `json:"rx"`
}

type instanceTraffic struct {
	Total  trafficBytes `json:"total"`
	Last   trafficBytes `json:"last"`
	Engine Engine       `json:"engine"`
}

type nodeTraffic struct {
	Total     trafficBytes               `json:"total"`
	Instances map[string]instanceTraffic `json:"instances"`
}

type trafficView struct {
	trafficBytes
	Instances map[string]trafficBytes `json:"instances"`
}

func (c *Controller) restoreTraffic(ledgers map[string]nodeTraffic) {
	for id, ledger := range ledgers {
		if _, ok := c.nodes[id]; ok {
			c.traffic[id] = ledger
		}
	}
}

func (t nodeTraffic) view() *trafficView {
	if t.Instances == nil {
		return nil
	}
	view := &trafficView{trafficBytes: t.Total, Instances: make(map[string]trafficBytes, len(t.Instances))}
	for id, counter := range t.Instances {
		view.Instances[id] = counter.Total
	}
	return view
}

func (t *trafficBytes) add(delta trafficBytes) {
	t.TX += min(delta.TX, math.MaxUint64-t.TX)
	t.RX += min(delta.RX, math.MaxUint64-t.RX)
}

// An observed counter decrease starts a new native counter generation. Treat
// each direction independently and leave the baseline intact through missing telemetry.
func trafficDelta(current, last uint64) uint64 {
	if current < last {
		return current
	}
	return current - last
}

func (c *Controller) recordTraffic(node string, instances []InstanceStatus) bool {
	previous := c.traffic[node]
	next := nodeTraffic{Total: previous.Total, Instances: make(map[string]instanceTraffic)}
	for _, instance := range instances {
		old, known := previous.Instances[instance.ID]
		if old.Engine != instance.Engine {
			old, known = instanceTraffic{}, false
		}
		if instance.Telemetry == nil {
			if known {
				next.Instances[instance.ID] = old
			}
			continue
		}
		current := trafficBytes{TX: instance.Telemetry.TXBytes, RX: instance.Telemetry.RXBytes}
		delta := trafficBytes{TX: trafficDelta(current.TX, old.Last.TX), RX: trafficDelta(current.RX, old.Last.RX)}
		old.Total.add(delta)
		old.Last, old.Engine = current, instance.Engine
		next.Instances[instance.ID] = old
		next.Total.add(delta)
	}
	if next.Total == previous.Total && maps.Equal(previous.Instances, next.Instances) {
		return false
	}
	c.traffic[node] = next
	return true
}

func (c *Controller) resetTraffic(w http.ResponseWriter, r *http.Request) {
	var request struct{}
	if !decode(w, r, &request) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	previous := c.traffic
	cleared := make(map[string]nodeTraffic, len(previous))
	for node, ledger := range previous {
		next := nodeTraffic{Instances: maps.Clone(ledger.Instances)}
		for id, counter := range next.Instances {
			counter.Total = trafficBytes{}
			next.Instances[id] = counter
		}
		cleared[node] = next
	}
	c.traffic = cleared
	if err := c.saveJobs(); err != nil {
		c.traffic = previous
		http.Error(w, "could not reset traffic totals", http.StatusInternalServerError)
		return
	}
	respond(w, map[string]bool{"reset": true})
}
