package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"paqet/internal/buildinfo"
	"paqet/internal/control"
)

type controllerConfig struct {
	Listen       string                         `json:"listen"`
	Certificate  string                         `json:"certificate"`
	Key          string                         `json:"key"`
	AdminToken   string                         `json:"admin_token"`
	Nodes        map[string]string              `json:"nodes"`
	NodeProfiles map[string]control.NodeProfile `json:"node_profiles,omitempty"`
	StateFile    string                         `json:"state_file"`
	Database     *control.DatabaseConfig        `json:"database,omitempty"`
}

type probeServerConfig struct {
	Listen      string `json:"listen"`
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	Token       string `json:"token"`
}

func validateHTTPS(listen, certificate, key string) error {
	_, port, err := net.SplitHostPort(listen)
	p, parseErr := strconv.Atoi(port)
	if err != nil || parseErr != nil || p < 1 || p > 65535 || certificate == "" || key == "" {
		return fmt.Errorf("a valid listen address, certificate and key are required")
	}
	if _, err := tls.LoadX509KeyPair(certificate, key); err != nil {
		return fmt.Errorf("could not load TLS certificate and private key")
	}
	return nil
}

func (cfg controllerConfig) validate() error {
	if err := validateHTTPS(cfg.Listen, cfg.Certificate, cfg.Key); err != nil {
		return err
	}
	if _, err := control.CredentialFingerprint(cfg.AdminToken, cfg.Nodes, cfg.NodeProfiles); err != nil {
		return err
	}
	if cfg.Database != nil {
		if cfg.StateFile != "" {
			return fmt.Errorf("state_file and database are mutually exclusive")
		}
		return cfg.Database.Validate()
	}
	if cfg.StateFile == "" {
		return fmt.Errorf("state_file is required for a standalone controller")
	}
	return nil
}

func validateRole(role, path string) error {
	switch role {
	case "controller":
		var cfg controllerConfig
		if err := readConfig(path, &cfg); err != nil {
			return err
		}
		return cfg.validate()
	case "agent":
		var agent control.Agent
		if err := readConfig(path, &agent); err != nil {
			return err
		}
		return agent.Validate()
	case "probe":
		var cfg probeServerConfig
		if err := readConfig(path, &cfg); err != nil {
			return err
		}
		if err := validateHTTPS(cfg.Listen, cfg.Certificate, cfg.Key); err != nil {
			return err
		}
		_, err := control.ProbeHandler(cfg.Token)
		return err
	default:
		return fmt.Errorf("role must be controller, agent or probe")
	}
}

func readConfig(path string, dst any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("configuration contains trailing data")
	}
	return nil
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("WildControl " + buildinfo.CurrentLabel())
		return
	}
	if len(os.Args) < 2 {
		log.Fatal("usage: wildcontrol controller|agent|pool-draft|probe-serve|probe|credential-hash|vrrp-config|route-ready|validate-config -config file")
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	path := flags.String("config", "", "configuration file")
	engine := flags.String("engine", "", "engine for a pool draft")
	size := flags.Int("size", 0, "candidate pool size")
	output := flags.String("output", "", "new draft configuration path")
	health := flags.String("health", "", "local agent health listener address")
	route := flags.String("route", "", "route ID to check")
	role := flags.String("role", "", "service role for configuration validation")
	_ = flags.Parse(os.Args[2:])
	if os.Args[1] == "route-ready" {
		if err := control.CheckRouteReady(*health, *route); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *path == "" {
		log.Fatal("configuration file is required")
	}
	if os.Args[1] == "validate-config" {
		if err := validateRole(*role, *path); err != nil {
			log.Fatal(err)
		}
		return
	}
	if os.Args[1] == "pool-draft" {
		if err := poolDraft(*path, *output, control.Engine(*engine), *size); err != nil {
			log.Fatal(err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1], *path); err != nil {
		log.Fatal(err)
	}
}

func poolDraft(path, output string, engine control.Engine, size int) error {
	if output == "" {
		return fmt.Errorf("output path is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	draft, err := control.RenderPool(engine, data, size)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(draft)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		_ = os.Remove(output)
		if err != nil {
			return err
		}
		return closeErr
	}
	return nil
}

func run(ctx context.Context, mode, path string) error {
	switch mode {
	case "controller":
		var cfg controllerConfig
		if err := readConfig(path, &cfg); err != nil {
			return fmt.Errorf("read controller configuration: %w", err)
		}
		if err := cfg.validate(); err != nil {
			return err
		}
		var handler http.Handler
		var runTelegram func(context.Context)
		if cfg.Database != nil {
			startup, cancel := context.WithTimeout(ctx, 15*time.Second)
			shared, err := control.NewSharedController(startup, *cfg.Database, cfg.AdminToken, cfg.Nodes, cfg.NodeProfiles)
			cancel()
			if err != nil {
				return err
			}
			defer shared.Close()
			handler = shared
			runTelegram = shared.RunTelegram
		} else {
			c, err := control.NewPersistentController(cfg.AdminToken, cfg.Nodes, cfg.StateFile, cfg.NodeProfiles)
			if err != nil {
				return err
			}
			handler = c.Handler()
			runTelegram = c.RunTelegram
		}
		botContext, stopBot := context.WithCancel(ctx)
		botDone := make(chan struct{})
		go func() {
			defer close(botDone)
			runTelegram(botContext)
		}()
		defer func() {
			stopBot()
			<-botDone
		}()
		server := &http.Server{Addr: cfg.Listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
		go func() {
			<-ctx.Done()
			shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = server.Shutdown(shutdown)
		}()
		if err := server.ListenAndServeTLS(cfg.Certificate, cfg.Key); err != http.ErrServerClosed {
			return err
		}
		return nil
	case "credential-hash":
		var cfg controllerConfig
		if err := readConfig(path, &cfg); err != nil {
			return fmt.Errorf("read controller configuration: %w", err)
		}
		hash, err := control.CredentialFingerprint(cfg.AdminToken, cfg.Nodes, cfg.NodeProfiles)
		if err != nil {
			return err
		}
		fmt.Println(hex.EncodeToString(hash[:]))
		return nil
	case "vrrp-config":
		var cfg control.VRRPConfig
		if err := readConfig(path, &cfg); err != nil {
			return fmt.Errorf("read VRRP configuration: %w", err)
		}
		return control.RenderVRRP(os.Stdout, cfg)
	case "agent":
		var agent control.Agent
		if err := readConfig(path, &agent); err != nil {
			return err
		}
		if err := agent.Validate(); err != nil {
			return err
		}
		client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		return agent.Run(ctx, client, func(err error) { log.Printf("sync: %v", err) })
	case "probe":
		var cfg control.ProbeConfig
		if err := readConfig(path, &cfg); err != nil {
			return err
		}
		client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		result, err := control.Measure(ctx, client, cfg)
		if encodeErr := json.NewEncoder(os.Stdout).Encode(result); encodeErr != nil {
			return encodeErr
		}
		return err
	case "probe-serve":
		var cfg probeServerConfig
		if err := readConfig(path, &cfg); err != nil {
			return err
		}
		if err := validateHTTPS(cfg.Listen, cfg.Certificate, cfg.Key); err != nil {
			return err
		}
		handler, err := control.ProbeHandler(cfg.Token)
		if err != nil {
			return err
		}
		server := &http.Server{Addr: cfg.Listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
		go func() {
			<-ctx.Done()
			shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = server.Shutdown(shutdown)
		}()
		if err := server.ListenAndServeTLS(cfg.Certificate, cfg.Key); err != http.ErrServerClosed {
			return err
		}
		return nil
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}
}
