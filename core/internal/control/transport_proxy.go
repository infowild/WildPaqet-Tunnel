package control

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/pelletier/go-toml/v2"
	"paqet/internal/pkg/buffer"
)

// TransportProxy exposes a single private native carrier listener. In
// particular, HopGuard uses one bind IP for the carrier and service forwards.
type TransportProxy struct {
	Listen string `json:"listen"`
	Target string `json:"target"`
}

func validateTransportProxy(spec Deployment) error {
	if spec.Proxy == nil {
		return nil
	}
	if spec.Engine != WildGuard {
		return fmt.Errorf("transport proxy is supported only for WildGuard")
	}
	listenHost, listenPort, err := splitEndpoint(spec.Proxy.Listen)
	if err != nil || net.ParseIP(listenHost) == nil {
		return fmt.Errorf("invalid transport proxy listener")
	}
	targetHost, targetPort, err := splitEndpoint(spec.Proxy.Target)
	if err != nil || !net.ParseIP(targetHost).IsLoopback() || targetPort == listenPort {
		return fmt.Errorf("transport proxy requires a distinct private target")
	}
	var native struct {
		Role       string `toml:"role"`
		Mode       string `toml:"mode"`
		Bind       string `toml:"bind_ip"`
		Transports []struct {
			Port int `toml:"port"`
		} `toml:"transports"`
	}
	if err := toml.Unmarshal([]byte(spec.Config), &native); err != nil || native.Role != "entry" || native.Mode != "reverse" || native.Bind != targetHost || len(native.Transports) != 1 || native.Transports[0].Port != targetPort {
		return fmt.Errorf("transport proxy must target the reverse WildGuard carrier")
	}
	return nil
}

func startTransportProxy(ctx context.Context, spec TransportProxy) (func(), error) {
	listener, err := net.Listen("tcp", spec.Listen)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	var once sync.Once
	closeProxy := func() {
		once.Do(func() {
			cancel()
			_ = listener.Close()
		})
	}
	context.AfterFunc(ctx, closeProxy)
	go func() {
		// Bound unauthenticated inbound sockets; the native engine performs its
		// own authentication and carrier handshake inside the byte relay.
		slots := make(chan struct{}, 128)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				go func() {
					defer conn.Close()
					defer func() { <-slots }()
					dialer := net.Dialer{Timeout: 5 * time.Second}
					peer, err := dialer.DialContext(ctx, "tcp", spec.Target)
					if err != nil {
						return
					}
					defer peer.Close()
					_ = buffer.Relay(ctx, conn, peer, buffer.RelayLinger)
				}()
			default:
				_ = conn.Close()
			}
		}
	}()
	return closeProxy, nil
}
