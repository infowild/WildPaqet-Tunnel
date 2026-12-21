package wilddirect

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/musix/backhaul/internal/wildauth"
	"github.com/musix/backhaul/internal/wildstatus"
	"github.com/xtaci/smux"
)

type idleCounter struct {
	mu    sync.Mutex
	count int32
}

func (c *idleCounter) add(delta int32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.count += delta
	wildstatus.Pool(c.count)
}

func (c *Config) handle(ctx context.Context, stream io.ReadWriteCloser, requested func()) {
	defer stream.Close()
	if deadline, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = deadline.SetReadDeadline(time.Now().Add(60 * time.Second))
	}
	index, err := readRequest(stream)
	if err != nil || index >= len(c.Forwards) {
		return
	}
	if deadline, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = deadline.SetReadDeadline(time.Time{})
	}
	requested()
	forward := c.Forwards[index]
	dialer := net.Dialer{Timeout: 8 * time.Second}
	conn, err := dialer.DialContext(ctx, forward.Protocol, forward.Target)
	if deadline, ok := stream.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = deadline.SetWriteDeadline(time.Now().Add(5 * time.Second))
	}
	if err != nil {
		_ = writeAll(stream, []byte{0})
		return
	}
	if err := writeAll(stream, []byte{1}); err != nil {
		_ = conn.Close()
		return
	}
	if deadline, ok := stream.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = deadline.SetWriteDeadline(time.Time{})
	}
	if forward.Protocol == "udp" {
		relayUDP(ctx, conn, stream)
	} else {
		relayTCP(ctx, conn, stream)
	}
}

func (c *Config) startExit(ctx context.Context) error {
	var idle idleCounter
	preAuth := make(chan struct{}, 128)
	connections := make(chan struct{}, 2048)
	streams := make(chan struct{}, 2048)
	return c.serveCarrier(ctx, func(conn net.Conn) {
		select {
		case connections <- struct{}{}:
		default:
			_ = conn.Close()
			return
		}
		select {
		case preAuth <- struct{}{}:
		default:
			<-connections
			_ = conn.Close()
			return
		}
		go func() {
			defer func() { <-connections }()
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			err := wildauth.Server(conn, c.Token)
			<-preAuth
			if err != nil {
				return
			}
			idle.add(1)
			var once sync.Once
			removeIdle := func() { once.Do(func() { idle.add(-1) }) }
			defer removeIdle()
			if !c.mux() {
				c.handle(ctx, conn, removeIdle)
				return
			}
			session, err := smux.Server(conn, muxConfig())
			if err != nil {
				return
			}
			defer session.Close()
			for {
				stream, err := session.AcceptStream()
				if err != nil {
					return
				}
				select {
				case streams <- struct{}{}:
					go func() {
						defer func() { <-streams }()
						c.handle(ctx, stream, func() {})
					}()
				default:
					_ = stream.Close()
				}
			}
		}()
	})
}

func openForward(ctx context.Context, p *lanePool, index int) (io.ReadWriteCloser, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		stream, err := p.open(ctx)
		if err != nil {
			return nil, err
		}
		deadline, _ := ctx.Deadline()
		if d, ok := stream.(interface{ SetWriteDeadline(time.Time) error }); ok {
			_ = d.SetWriteDeadline(deadline)
		}
		err = writeRequest(stream, index)
		if d, ok := stream.(interface{ SetWriteDeadline(time.Time) error }); ok {
			_ = d.SetWriteDeadline(time.Time{})
		}
		if err == nil {
			// Confirm that the selected lane and configured destination are
			// usable before accepting application bytes from the local user.
			if d, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
				_ = d.SetReadDeadline(deadline)
			}
			var reply [1]byte
			_, err = io.ReadFull(stream, reply[:])
			if d, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
				_ = d.SetReadDeadline(time.Time{})
			}
			if err == nil {
				if reply[0] == 1 {
					return stream, nil
				}
				_ = stream.Close()
				return nil, fmt.Errorf("WildBack direct destination unavailable")
			}
		}
		_ = stream.Close()
	}
	return nil, ctx.Err()
}

func startTCP(ctx context.Context, p *lanePool, index int, forward Forward) error {
	listener, err := net.Listen("tcp", forward.Listen)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { _ = listener.Close() })
	go func() {
		slots := make(chan struct{}, 1024)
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
					stream, err := openForward(ctx, p, index)
					if err == nil {
						relayTCP(ctx, conn, stream)
					}
				}()
			default:
				_ = conn.Close()
			}
		}
	}()
	return nil
}

func (c *Config) Run(ctx context.Context, status string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if c.Role == "exit" {
		if err := c.startExit(ctx); err != nil {
			return fmt.Errorf("WildBack direct carrier: %w", err)
		}
	} else {
		p := newPool(ctx, c)
		for index, forward := range c.Forwards {
			start := startTCP
			if forward.Protocol == "udp" {
				start = startUDP
			}
			if err := start(ctx, p, index, forward); err != nil {
				return fmt.Errorf("WildBack direct forward: %w", err)
			}
		}
	}
	wildstatus.Start(ctx, status, c.Transport, c.Pool, c.Role == "exit")
	<-ctx.Done()
	return nil
}
