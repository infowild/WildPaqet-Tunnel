package run

import (
	"context"
	"fmt"
	"os/signal"
	"syscall"

	"paqet/internal/client"
	"paqet/internal/conf"
	"paqet/internal/flog"
	"paqet/internal/server"
	"paqet/internal/tnet"
)

func startServer(cfg *conf.Conf) {
	flog.Infof("Starting server...")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	listener, err := server.New(cfg)
	if err != nil {
		flog.Fatalf("Failed to initialize server: %v", err)
	}
	var pool *client.Client
	if cfg.Reverse {
		pool, err = client.New(cfg)
		if err != nil {
			flog.Fatalf("Failed to initialize reverse pool: %v", err)
		}
		if err := pool.Start(ctx); err != nil {
			flog.Fatalf("Failed to start reverse pool: %v", err)
		}
		listener.SetAcceptedPool(pool)
	}
	if err := listener.Start(ctx); err != nil {
		flog.Fatalf("Server encountered an error: %v", err)
	}
	if pool != nil {
		startForwards(ctx, cfg, pool)
		startTelemetry(ctx, cfg, pool.PoolHealth)
	} else {
		startTelemetry(ctx, cfg, func() (int, int) { n := tnet.ServerSessions(); return n, n })
	}

	<-ctx.Done()
	fmt.Println("Shutdown signal received, shutting down...")
}
