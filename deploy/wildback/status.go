// WildBack integration overlay for the separately licensed Backhaul engine.
package wildstatus

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

var pool atomic.Int32
var streams atomic.Uint64
var tx, rx atomic.Uint64
var server bool

// Pool reports observed native connections, separately from the configured
// target. The server reports the native idle queue, the client its idle pool.
func Pool(n int32)   { pool.Store(max(n, 0)) }
func Stream() func() { streams.Add(1); return func() { streams.Add(^uint64(0)) } }
func Transfer(out bool, n int) {
	if n <= 0 {
		return
	}
	if out {
		tx.Add(uint64(n))
	} else {
		rx.Add(uint64(n))
	}
}
func TCPTransfer(first bool, n int) { Transfer(first == server, n) }

func Start(ctx context.Context, path, carrier string, target int, isServer bool) {
	server = isServer
	if path == "" {
		return
	}
	write := func() {
		value := struct {
			Carrier string `json:"carrier"`
			Healthy int32  `json:"healthy_pool"`
			Target  int    `json:"total_pool"`
			Streams uint64 `json:"active_streams"`
			TX      uint64 `json:"tx_bytes"`
			RX      uint64 `json:"rx_bytes"`
		}{carrier, pool.Load(), target, streams.Load(), tx.Load(), rx.Load()}
		data, err := json.Marshal(value)
		if err != nil {
			return
		}
		file, err := os.CreateTemp(filepath.Dir(path), ".wildback-status-*")
		if err != nil {
			return
		}
		defer os.Remove(file.Name())
		_, err = file.Write(data)
		closeErr := file.Close()
		if err == nil && closeErr == nil {
			_ = os.Rename(file.Name(), path)
		}
	}
	write()
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				write()
			}
		}
	}()
}
