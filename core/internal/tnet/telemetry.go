package tnet

import (
	"sync"
	"sync/atomic"
)

type Telemetry struct {
	Carrier       string `json:"carrier"`
	HealthyPool   int    `json:"healthy_pool"`
	TotalPool     int    `json:"total_pool"`
	ActiveStreams uint64 `json:"active_streams"`
	TXBytes       uint64 `json:"tx_bytes"`
	RXBytes       uint64 `json:"rx_bytes"`
}

var telemetryEnabled atomic.Bool
var streamCount, transmitBytes, receiveBytes, serverSessions atomic.Uint64

func EnableTelemetry()    { telemetryEnabled.Store(true) }
func SessionOpened()      { serverSessions.Add(1) }
func SessionClosed()      { serverSessions.Add(^uint64(0)) }
func ServerSessions() int { return int(serverSessions.Load()) }
func Snapshot(carrier string, healthy, total int) Telemetry {
	return Telemetry{carrier, healthy, total, streamCount.Load(), transmitBytes.Load(), receiveBytes.Load()}
}

// TrackStream counts logical tunnel-stream bytes, including protocol headers.
// Native transports and framing are unchanged. A stream is counted once.
func TrackStream(s Strm) Strm {
	if !telemetryEnabled.Load() {
		return s
	}
	streamCount.Add(1)
	return &trackedStream{Strm: s}
}

type trackedStream struct {
	Strm
	closed sync.Once
}

func (s *trackedStream) Read(p []byte) (int, error) {
	n, err := s.Strm.Read(p)
	receiveBytes.Add(uint64(n))
	return n, err
}
func (s *trackedStream) Write(p []byte) (int, error) {
	n, err := s.Strm.Write(p)
	transmitBytes.Add(uint64(n))
	return n, err
}
func (s *trackedStream) Close() error {
	s.closed.Do(func() { streamCount.Add(^uint64(0)) })
	return s.Strm.Close()
}
