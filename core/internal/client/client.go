package client

import (
	"context"
	"strings"

	"paqet/internal/conf"
	"paqet/internal/flog"
	"paqet/internal/pkg/iterator"
	"paqet/internal/tnet"
)

type Client struct {
	cfg       *conf.Conf
	iter      *iterator.Iterator[*timedConn]
	udpPool   *udpPool
	endpoints *endpointPool
	accepted  *acceptedPool
	onConnect func(context.Context, tnet.Conn)
}

func New(cfg *conf.Conf) (*Client, error) {
	c := &Client{
		cfg:     cfg,
		iter:    &iterator.Iterator[*timedConn]{},
		udpPool: newUDPPool(),
	}
	if cfg.Transport.Protocol == "tls" && cfg.Transport.TLS != nil {
		c.endpoints = newEndpointPool(cfg.Transport.TLS)
	}
	if cfg.Reverse && cfg.Role == "server" {
		c.accepted = &acceptedPool{size: cfg.Transport.Conn}
	}
	return c, nil
}

// SetConnectionHandler installs the stream handler for a reverse dialing peer.
// It must be called before Start, so every initial and replacement lane uses it.
func (c *Client) SetConnectionHandler(handler func(context.Context, tnet.Conn)) {
	c.onConnect = handler
}

func (c *Client) Start(ctx context.Context) error {
	if c.accepted != nil {
		go c.udpPool.ticker(ctx)
		context.AfterFunc(ctx, c.accepted.close)
		return nil
	}
	for i := range c.cfg.Transport.Conn {
		// A TLS client can forward through its first authenticated lane. Fill
		// the remaining immutable slots through the existing supervisor so a
		// slow or temporarily rejected additional lane cannot block startup.
		// Reverse dialing can start before its listener is deployed. The
		// controller verifies application traffic after both ends are running.
		if c.cfg.Reverse || (i > 0 && c.cfg.Transport.Protocol == "tls") {
			c.iter.Items = append(c.iter.Items, &timedConn{cfg: c.cfg, endpoints: c.endpoints, preferred: i, onConnect: c.onConnect})
			continue
		}
		attempt := 0
		var tc *timedConn
		for {
			var err error
			tc, err = newTimedConn(ctx, c.cfg, c.endpoints, i)
			if err == nil {
				break
			}
			flog.Warnf("failed to create connection %d, retrying with backoff: %s", i+1, err.Error())
			if err := waitRetry(ctx, attempt); err != nil {
				return err
			}
			attempt++
		}
		flog.Debugf("client connection %d created successfully", i+1)
		c.iter.Items = append(c.iter.Items, tc)
	}
	context.AfterFunc(ctx, func() {
		for _, tc := range c.iter.Items {
			tc.close()
		}
	})

	go c.ticker(ctx)
	go c.udpPool.ticker(ctx)

	ipv4Addr := "<nil>"
	ipv6Addr := "<nil>"
	if c.cfg.Network.IPv4.Addr != nil {
		ipv4Addr = c.cfg.Network.IPv4.Addr.IP.String()
	}
	if c.cfg.Network.IPv6.Addr != nil {
		ipv6Addr = c.cfg.Network.IPv6.Addr.IP.String()
	}
	flog.Infof("Client started: IPv4:%s IPv6:%s -> %s (%d connections)", ipv4Addr, ipv6Addr, formatServerAddrs(c.cfg.Server), len(c.iter.Items))
	return nil
}

func formatServerAddrs(s conf.Server) string {
	if len(s.Endpoints) > 0 {
		return strings.Join(s.Endpoints, ", ")
	}
	if len(s.Addrs) == 0 {
		if s.Addr != nil {
			return s.Addr.String()
		}
		return "<nil>"
	}
	parts := make([]string, 0, len(s.Addrs))
	for _, a := range s.Addrs {
		if a != nil {
			parts = append(parts, a.String())
		}
	}
	if len(parts) == 0 {
		return "<nil>"
	}
	return strings.Join(parts, ", ")
}

// PoolHealth is called after Start has published the immutable slot list.
// Busy slots are excluded from the ready count until observed again.
func (c *Client) PoolHealth() (int, int) {
	if c.accepted != nil {
		return c.accepted.health()
	}
	ready := 0
	for _, slot := range c.iter.Items {
		if slot.mu.TryLock() {
			if slot.conn != nil && !slot.conn.IsClosed() {
				ready++
			}
			slot.mu.Unlock()
		}
	}
	return ready, len(c.iter.Items)
}
