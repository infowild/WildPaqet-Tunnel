package wilddirect

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/musix/backhaul/internal/wildstatus"
)

const udpIdle = 60 * time.Second

func relayUDP(ctx context.Context, conn net.Conn, stream io.ReadWriteCloser) {
	defer conn.Close()
	defer stream.Close()
	defer wildstatus.Stream()()
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		data := make([]byte, 65535)
		for {
			n, err := readFrame(stream, data)
			if err != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(udpIdle))
			if _, err := conn.Write(data[:n]); err != nil {
				return
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		data := make([]byte, 65535)
		_ = conn.SetReadDeadline(time.Now().Add(udpIdle))
		for {
			n, err := conn.Read(data)
			if err != nil || writeFrame(stream, data[:n], false) != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(udpIdle))
		}
	}()
	select {
	case <-ctx.Done():
	case <-done:
	}
}

type udpFlow struct {
	packets chan []byte
}

func startUDP(ctx context.Context, p *lanePool, index int, forward Forward) error {
	addr, err := net.ResolveUDPAddr("udp4", forward.Listen)
	if err != nil {
		return err
	}
	listener, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { _ = listener.Close() })
	var mu sync.Mutex
	flows := make(map[netip.AddrPort]*udpFlow)
	go func() {
		data := make([]byte, 65535)
		for {
			n, source, err := listener.ReadFromUDPAddrPort(data)
			if err != nil {
				return
			}
			mu.Lock()
			flow := flows[source]
			if flow == nil && len(flows) < 1024 {
				flow = &udpFlow{packets: make(chan []byte, 64)}
				flows[source] = flow
				go func() {
					defer func() {
						mu.Lock()
						delete(flows, source)
						mu.Unlock()
					}()
					stream, err := openForward(ctx, p, index)
					if err == nil {
						serveUDPFlow(ctx, listener, source, flow, stream)
					}
				}()
			}
			mu.Unlock()
			if flow != nil {
				select {
				case flow.packets <- append([]byte(nil), data[:n]...):
				default:
				}
			}
		}
	}()
	return nil
}

func serveUDPFlow(ctx context.Context, listener *net.UDPConn, source netip.AddrPort, flow *udpFlow, stream io.ReadWriteCloser) {
	defer stream.Close()
	defer wildstatus.Stream()()
	done := make(chan struct{})
	activity := make(chan struct{}, 1)
	go func() {
		defer close(done)
		data := make([]byte, 65535)
		for {
			n, err := readFrame(stream, data)
			if err != nil {
				return
			}
			if _, err := listener.WriteToUDPAddrPort(data[:n], source); err != nil {
				return
			}
			select {
			case activity <- struct{}{}:
			default:
			}
		}
	}()
	timer := time.NewTimer(udpIdle)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-timer.C:
			return
		case <-activity:
		case data := <-flow.packets:
			if err := writeFrame(stream, data, false); err != nil {
				return
			}
		}
		timer.Reset(udpIdle)
	}
}
