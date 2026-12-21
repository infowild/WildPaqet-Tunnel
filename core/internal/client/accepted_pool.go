package client

import (
	"fmt"
	"slices"
	"sync"

	"paqet/internal/tnet"
)

// acceptedPool contains the lanes dialed by the reverse exit. A rotating peer
// may temporarily have old and replacement lanes alive at the same time.
type acceptedPool struct {
	mu     sync.Mutex
	size   int
	conns  []tnet.Conn
	next   int
	closed bool
}

func (c *Client) AddAcceptedConn(conn tnet.Conn) bool {
	p := c.accepted
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune()
	if p.closed || len(p.conns) >= 2*p.size {
		return false
	}
	p.conns = append(p.conns, conn)
	return true
}

func (c *Client) RemoveAcceptedConn(conn tnet.Conn) {
	p := c.accepted
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.conns = slices.DeleteFunc(p.conns, func(candidate tnet.Conn) bool { return candidate == conn })
}

func (p *acceptedPool) prune() {
	p.conns = slices.DeleteFunc(p.conns, func(conn tnet.Conn) bool { return conn.IsClosed() })
}

func (p *acceptedPool) health() (int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune()
	return min(len(p.conns), p.size), p.size
}

func (p *acceptedPool) selectConn(h2 bool) (tnet.Conn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune()
	if len(p.conns) == 0 {
		return nil, fmt.Errorf("no healthy reverse pool connection")
	}
	// Prefer the most recent configured number of lanes. Older lanes are
	// allowed to drain established streams when the dialing peer rotates.
	available := p.conns[max(0, len(p.conns)-p.size):]
	start := p.next % len(available)
	p.next = (start + 1) % len(available)
	var fallback tnet.Conn
	for offset := range available {
		conn := available[(start+offset)%len(available)]
		if capacity, ok := conn.(receiveCapacityConn); h2 && ok && !capacity.HasReceiveCapacity() {
			if fallback == nil {
				fallback = conn
			}
			continue
		}
		return conn, nil
	}
	return fallback, nil
}

func (p *acceptedPool) close() {
	p.mu.Lock()
	p.closed = true
	conns := p.conns
	p.conns = nil
	p.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}
