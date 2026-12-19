package control

import (
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

func TestWildBackReversePairAndPool(t *testing.T) {
	r := TunnelRequest{ID: "wb", Entry: "entry", Exit: "exit", Engine: WildBack, Carrier: "tcp", Pool: 3, EntryHost: "10.2.0.10", EntryBind: "0.0.0.0", TunnelPort: 27000, EntryForward: "127.0.0.1:27001", Target: "127.0.0.1:443", Protocol: "both", ProbeForward: "127.0.0.1:27002", ProbeTarget: "127.0.0.1:25100", ProbeURL: "https://127.0.0.1:27002", ProbeToken: strings.Repeat("a", 64)}
	entry, exit, err := RenderPair(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []Deployment{entry, exit} {
		var cfg map[string]any
		if err := toml.Unmarshal([]byte(d.Config), &cfg); err != nil {
			t.Fatal(err)
		}
		if err := validateWildBack(cfg); err != nil {
			t.Fatal(err)
		}
		n, err := PoolSize(WildBack, []byte(d.Config))
		if err != nil || n != 3 {
			t.Fatalf("native pool: %d %v", n, err)
		}
		updated, err := RenderPool(WildBack, []byte(d.Config), 4)
		if err != nil {
			t.Fatal(err)
		}
		n, err = PoolSize(WildBack, updated)
		if err != nil || n != 4 {
			t.Fatal("pool draft did not update native role")
		}
	}
	if !strings.Contains(entry.Config, `bind_addr = '0.0.0.0:27000'`) && !strings.Contains(entry.Config, `bind_addr = "0.0.0.0:27000"`) {
		t.Fatal("entry listener not generated")
	}
	if !strings.Contains(exit.Config, "10.2.0.10:27000") || entry.Probe == nil || exit.Probe != nil {
		t.Fatal("reverse roles or probe assigned incorrectly")
	}
	r.Carrier = "wssmux"
	if _, _, err := RenderPair(r); err == nil {
		t.Fatal("UDP accepted on WSS mux")
	}
	r.Protocol = "tcp"
	if _, _, err := RenderPair(r); err == nil {
		t.Fatal("WSS accepted without TLS files")
	}
	r.Certificate, r.KeyFile = "/etc/wildcontrol/engine.crt", "/etc/wildcontrol/engine.key"
	if _, _, err := RenderPair(r); err != nil {
		t.Fatal(err)
	}
}
