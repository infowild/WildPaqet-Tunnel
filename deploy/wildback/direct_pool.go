package wilddirect

import (
	"context"
	"io"
	"log"
	"math/rand"
	"net"
	"sync"
	"time"

	"github.com/musix/backhaul/internal/wildstatus"
	"github.com/xtaci/smux"
)

func muxConfig() *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	return cfg
}

type lane struct {
	conn    net.Conn
	session *smux.Session
	leased  chan struct{}
}

func (l *lane) close() {
	if l.session != nil {
		_ = l.session.Close()
	}
	_ = l.conn.Close()
}

type lanePool struct {
	cfg     *Config
	mu      sync.Mutex
	lanes   []*lane
	changed chan struct{}
	dialing chan struct{}
	next    int
}

func newPool(ctx context.Context, cfg *Config) *lanePool {
	p := &lanePool{cfg: cfg, lanes: make([]*lane, cfg.Pool), changed: make(chan struct{}), dialing: make(chan struct{}, 4)}
	for index := range p.lanes {
		go p.maintain(ctx, index)
	}
	return p
}

// Called with the lock held. Wake waiting forwards and publish the current
// number of idle raw lanes or healthy multiplexed lanes.
func (p *lanePool) notify() {
	count := int32(0)
	for _, l := range p.lanes {
		if l != nil && (l.session == nil || !l.session.IsClosed()) {
			count++
		}
	}
	wildstatus.Pool(count)
	close(p.changed)
	p.changed = make(chan struct{})
}

func (p *lanePool) remove(index int, l *lane) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lanes[index] != l {
		return false
	}
	p.lanes[index] = nil
	p.notify()
	return true
}

func wait(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (p *lanePool) maintain(ctx context.Context, index int) {
	retry := time.Second
	for ctx.Err() == nil {
		select {
		case p.dialing <- struct{}{}:
		case <-ctx.Done():
			return
		}
		conn, err := p.cfg.dial(ctx)
		<-p.dialing
		if err != nil {
			if index == 0 && ctx.Err() == nil {
				log.Printf("WildBack direct %s connection failed: %v", p.cfg.Transport, err)
			}
			if !wait(ctx, retry+time.Duration(rand.Intn(1000))*time.Millisecond) {
				return
			}
			retry = min(30*time.Second, retry*2)
			continue
		}
		retry = time.Second
		l := &lane{conn: conn, leased: make(chan struct{})}
		if p.cfg.mux() {
			l.session, err = smux.Client(conn, muxConfig())
			if err != nil {
				l.close()
				continue
			}
		}
		p.mu.Lock()
		p.lanes[index] = l
		p.notify()
		p.mu.Unlock()
		if l.session != nil {
			select {
			case <-ctx.Done():
			case <-l.session.CloseChan():
			}
		} else {
			// Fresh raw sockets are kept ready. Retire unused sockets periodically
			// so a dead, unleased connection cannot stay in the pool indefinitely.
			timer := time.NewTimer(40*time.Second + time.Duration(rand.Intn(10000))*time.Millisecond)
			select {
			case <-ctx.Done():
			case <-l.leased:
			case <-timer.C:
			}
			timer.Stop()
		}
		if p.remove(index, l) {
			l.close()
		}
	}
}

func (p *lanePool) open(ctx context.Context) (io.ReadWriteCloser, error) {
	for {
		p.mu.Lock()
		var selected *lane
		for offset := range p.lanes {
			index := (p.next + offset) % len(p.lanes)
			l := p.lanes[index]
			if l == nil || (l.session != nil && l.session.IsClosed()) {
				continue
			}
			selected = l
			p.next = (index + 1) % len(p.lanes)
			if l.session == nil {
				p.lanes[index] = nil
				close(l.leased)
				p.notify()
			}
			break
		}
		changed := p.changed
		p.mu.Unlock()
		if selected != nil {
			if selected.session == nil {
				return selected.conn, nil
			}
			stream, err := selected.session.OpenStream()
			if err == nil {
				return stream, nil
			}
			selected.close()
			continue
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		}
	}
}
