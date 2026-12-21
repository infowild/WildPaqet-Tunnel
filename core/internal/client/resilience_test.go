package client

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"paqet/internal/conf"
	"paqet/internal/pkg/iterator"
	tlsnet "paqet/internal/tnet/tls"
)

func TestTLSClientStartsWhenFirstPoolLaneAuthenticates(t *testing.T) {
	dir := t.TempDir()
	transport := `
transport:
  protocol: tls
  conn: 8
  tls:
    mode: stealth
    secret: "0123456789abcdef0123456789abcdef"
`
	load := func(role, endpoint string) *conf.Conf {
		t.Helper()
		address := "server"
		if role == "server" {
			address = "listen"
		}
		path := filepath.Join(dir, role+".yaml")
		if err := os.WriteFile(path, []byte(fmt.Sprintf("role: %s\n%s:\n  addr: %q\n%s", role, address, endpoint, transport)), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := conf.LoadFromFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	server := load("server", "127.0.0.1:7000")
	listener, err := tlsnet.Listen("127.0.0.1:0", server.Transport.TLS)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := New(load("client", listener.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	peer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if healthy, total := client.PoolHealth(); healthy != 1 || total != 8 {
		t.Fatalf("initial pool: %d/%d, expected first authenticated lane and eight configured slots", healthy, total)
	}
	if _, err := client.newConn(ctx); err != nil {
		t.Fatalf("first authenticated lane cannot forward: %v", err)
	}
}

func TestCandidateEnumerationDoesNotReserveUnusedFallback(t *testing.T) {
	p := newEndpointPool(&conf.TLS{BreakerFailures: 1, BreakerCooldown: time.Second, BreakerMax: time.Minute})
	now := time.Now()
	p.failure("backup:443", now)
	addrs := []string{"healthy:443", "backup:443"}
	for range 3 {
		got := p.candidates(addrs, 0, now.Add(2*time.Second))
		if len(got) != 2 {
			t.Fatalf("unused backup disappeared: %v", got)
		}
		if !p.acquire(got[0], now.Add(2*time.Second)) {
			t.Fatal("healthy endpoint unavailable")
		}
		p.success(got[0]) // caller returns here; backup must remain available
	}
	if !p.acquire("backup:443", now.Add(2*time.Second)) {
		t.Fatal("backup reservation leaked")
	}
	p.release("backup:443") // cancelled dial is not a network failure
	if !p.acquire("backup:443", now.Add(2*time.Second)) {
		t.Fatal("cancelled probe reservation leaked")
	}
}

func TestHalfOpenAcquireIsExclusive(t *testing.T) {
	p := newEndpointPool(&conf.TLS{BreakerFailures: 1, BreakerCooldown: time.Second, BreakerMax: time.Minute})
	now := time.Now()
	p.failure("backup", now)
	var wg sync.WaitGroup
	results := make(chan bool, 32)
	for range 32 {
		wg.Add(1)
		go func() { defer wg.Done(); results <- p.acquire("backup", now.Add(2*time.Second)) }()
	}
	wg.Wait()
	close(results)
	successes := 0
	for ok := range results {
		if ok {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent probes: %d", successes)
	}
}

func TestUserSetupSkipsBusyPoolSlotAndNeverDials(t *testing.T) {
	busy := &timedConn{}
	healthy := &reconnectTestConn{}
	ready := &timedConn{conn: healthy}
	busy.mu.Lock()
	defer busy.mu.Unlock()
	c := &Client{cfg: &conf.Conf{Transport: conf.Transport{Protocol: "tls"}}, iter: &iterator.Iterator[*timedConn]{Items: []*timedConn{busy, ready}}}
	ctx, cancel := context.WithCancel(context.Background())
	conn, err := c.newConn(ctx)
	cancel()
	if err != nil || conn != healthy {
		t.Fatalf("healthy fallback: %v %v", conn, err)
	}
	if healthy.IsClosed() {
		t.Fatal("user cancellation closed shared session")
	}
}

type receiveCapacityTestConn struct {
	reconnectTestConn
	canReceive bool
}

func (c *receiveCapacityTestConn) HasReceiveCapacity() bool { return c.canReceive }

func TestNewConnPrefersAvailableH2ReceiveWindow(t *testing.T) {
	tests := []struct {
		name        string
		mode        string
		firstReady  bool
		secondReady bool
		wantSecond  bool
	}{
		{name: "H2 skips full session", mode: "h2", secondReady: true, wantSecond: true},
		{name: "H2 reuses recovered session", mode: "h2", firstReady: true, secondReady: true},
		{name: "H2 keeps an open fallback when both are full", mode: "h2"},
		{name: "direct keeps round-robin ordering", mode: "direct", secondReady: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			first := &receiveCapacityTestConn{canReceive: tt.firstReady}
			second := &receiveCapacityTestConn{canReceive: tt.secondReady}
			c := &Client{
				cfg: &conf.Conf{Transport: conf.Transport{Protocol: "tls", TLS: &conf.TLS{Mode: tt.mode}}},
				iter: &iterator.Iterator[*timedConn]{Items: []*timedConn{
					{conn: first}, {conn: second},
				}},
			}
			want := first
			if tt.wantSecond {
				want = second
			}
			got, err := c.newConn(context.Background())
			if err != nil || got != want {
				t.Fatalf("newConn selected %p, want %p; error: %v", got, want, err)
			}
		})
	}
}
