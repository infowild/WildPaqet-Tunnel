package run

import (
	"context"
	"encoding/json"
	"os"
	"paqet/internal/conf"
	"paqet/internal/flog"
	"paqet/internal/tnet"
	"path/filepath"
	"time"
)

func startTelemetry(ctx context.Context, cfg *conf.Conf, pool func() (int, int)) {
	if statusFile == "" {
		return
	}
	carrier := cfg.Transport.Protocol
	if cfg.Transport.TLS != nil && carrier == "tls" {
		carrier = cfg.Transport.TLS.Mode
	}
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			healthy, total := pool()
			if err := writeTelemetry(statusFile, tnet.Snapshot(carrier, healthy, total)); err != nil {
				flog.Warnf("status file: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func writeTelemetry(path string, snapshot tnet.Telemetry) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".wildpaqet-status-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := json.NewEncoder(f).Encode(snapshot); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
