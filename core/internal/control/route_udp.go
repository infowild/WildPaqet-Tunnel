package control

import (
	"context"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/ipv4"
)

const udpFlowIdle = 30 * time.Second

type udpFlow struct {
	conn      *net.UDPConn
	candidate string
}

type udpFlowKey struct {
	client netip.AddrPort
	local  netip.Addr
}

func (r *routeRuntime) readDatagram(buffer []byte) (int, udpFlowKey, error) {
	if r.udp4 == nil {
		n, client, err := r.udp.ReadFromUDPAddrPort(buffer)
		return n, udpFlowKey{client: client}, err
	}
	n, control, source, err := r.udp4.ReadFrom(buffer)
	if err != nil {
		return 0, udpFlowKey{}, err
	}
	if control == nil || control.Dst.To4() == nil {
		return 0, udpFlowKey{}, nil
	}
	local, _ := netip.AddrFromSlice(control.Dst.To4())
	return n, udpFlowKey{client: source.(*net.UDPAddr).AddrPort(), local: local}, nil
}

func (r *routeRuntime) writeDatagram(buffer []byte, key udpFlowKey) error {
	if r.udp4 == nil {
		_, err := r.udp.WriteToUDPAddrPort(buffer, key.client)
		return err
	}
	// Replies to traffic sent to a floating IPv4 address must originate
	// from that same address, even though the route binds a wildcard socket.
	_, err := r.udp4.WriteTo(buffer, &ipv4.ControlMessage{Src: net.IP(key.local.AsSlice())}, net.UDPAddrFromAddrPort(key.client))
	return err
}

// Established datagram mappings remain pinned while their candidate is healthy.
// A confirmed health failure causes the next client datagram to open a new
// mapping on the currently selected backup; previous datagrams are not replayed.
func (r *routeRuntime) serveDatagrams(ctx context.Context) {
	defer r.udpReady.Store(false)
	context.AfterFunc(ctx, func() { _ = r.udp.Close() })
	buffer := make([]byte, 65536)
	for {
		n, client, err := r.readDatagram(buffer)
		if err != nil || ctx.Err() != nil {
			if err != nil && ctx.Err() == nil {
				r.mu.Lock()
				r.udpFailure = probeTransportError(err).Error()
				r.mu.Unlock()
			}
			return
		}
		if !client.client.IsValid() {
			continue
		}
		r.mu.RLock()
		status, spec := r.status, r.spec
		r.mu.RUnlock()
		r.udpMu.Lock()
		flow := r.udpFlows[client]
		if flow != nil {
			up, observed := status.Health[flow.candidate]
			if !spec.automaticCandidate(flow.candidate) || (observed && !up && status.Active != flow.candidate) {
				_ = flow.conn.Close()
				delete(r.udpFlows, client)
				flow = nil
			}
		}
		if flow == nil && status.Active != "" && len(r.udpFlows) < 1024 {
			for _, candidate := range spec.Candidates {
				if candidate.Instance == status.Active && !candidate.StandbyDisabled {
					addr, err := net.ResolveUDPAddr("udp", candidate.Address)
					if err == nil {
						if conn, err := net.DialUDP("udp", nil, addr); err == nil {
							flow = &udpFlow{conn: conn, candidate: candidate.Instance}
							r.udpFlows[client] = flow
							go r.receiveDatagrams(client, flow)
						}
					}
					break
				}
			}
		}
		r.udpMu.Unlock()
		if flow != nil {
			_ = flow.conn.SetReadDeadline(time.Now().Add(udpFlowIdle))
			if _, err := flow.conn.Write(buffer[:n]); err != nil {
				_ = flow.conn.Close()
			}
		}
	}
}
func (r *routeRuntime) receiveDatagrams(client udpFlowKey, flow *udpFlow) {
	defer func() {
		_ = flow.conn.Close()
		r.udpMu.Lock()
		if r.udpFlows[client] == flow {
			delete(r.udpFlows, client)
		}
		r.udpMu.Unlock()
	}()
	buffer := make([]byte, 65536)
	_ = flow.conn.SetReadDeadline(time.Now().Add(udpFlowIdle))
	for {
		n, err := flow.conn.Read(buffer)
		if err != nil {
			return
		}
		if err := r.writeDatagram(buffer[:n], client); err != nil {
			return
		}
		_ = flow.conn.SetReadDeadline(time.Now().Add(udpFlowIdle))
	}
}
