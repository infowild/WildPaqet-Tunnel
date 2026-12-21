// Managed WildBack entry point, based on the pinned AGPL Backhaul source.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/musix/backhaul/cmd"
	"github.com/musix/backhaul/internal/wilddirect"
	"github.com/musix/backhaul/internal/wildstatus"
)

func main() {
	path := flag.String("c", "", "configuration file")
	status := flag.String("status-file", "", "private telemetry JSON path")
	check := flag.Bool("check", false, "validate config without starting")
	version := flag.Bool("v", false, "display version")
	flag.Parse()
	if *version {
		fmt.Println("WildBack v0.7.2-wild.2 (Backhaul)")
		return
	}
	direct, err := wilddirect.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if direct != nil {
		if *check {
			return
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := direct.Run(ctx, *status); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	carrier, pool, server, err := cmd.CheckManaged(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *check {
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	wildstatus.Start(ctx, *status, carrier, pool, server)
	go cmd.Run(*path, ctx)
	<-ctx.Done()
	time.Sleep(time.Second)
}
