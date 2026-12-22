package tls

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/flynn/noise"
)

// syncBuffer records the wire for a test that reads it from a different
// goroutine than the relay writing it. A bare bytes.Buffer is a data race there
// even when the read happens after the last write in practice, and -race is
// right to say so.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// Bytes returns a copy: handing back the buffer's own slice would let the
// caller read it while the relay is still appending.
func (b *syncBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func TestStealthRoundTrip(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	srv := testTLSConfig(secret)
	srv.Mode, srv.SmuxVersion = "stealth", 2
	listener, err := Listen("127.0.0.1:0", srv)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				for {
					s, err := c.AcceptStrm()
					if err != nil {
						return
					}
					go func() { io.Copy(s, s); s.Close() }()
				}
			}()
		}
	}()

	cli := testTLSConfig(secret)
	cli.Mode, cli.SmuxVersion = "stealth", 2
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := Dial(ctx, listener.Addr().String(), cli)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	s, err := conn.OpenStrm()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Sizes either side of one record, so chunking is exercised.
	payload := make([]byte, 5*stealthMaxChunk+777)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	go func() { s.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(s, got); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload changed in transit")
	}
}

// The whole point of the carrier: a peer without the secret gets no reply at
// all, so a scan finds a dead port rather than a service to fingerprint.
func TestStealthPortLooksDeadWithoutTheSecret(t *testing.T) {
	srv := testTLSConfig("0123456789abcdef0123456789abcdef")
	srv.Mode, srv.SmuxVersion = "stealth", 2
	listener, err := Listen("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			if _, err := listener.Accept(); err != nil {
				return
			}
		}
	}()

	probes := map[string][]byte{
		"random bytes":   {0x00, 0x20, 0xde, 0xad, 0xbe, 0xef, 0x11, 0x22},
		"TLS hello":      {0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00},
		"HTTP request":   []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
		"nothing at all": nil,
	}
	for name, probe := range probes {
		raw, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if len(probe) > 0 {
			if _, err := raw.Write(probe); err != nil {
				raw.Close()
				continue
			}
		}
		_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 256)
		n, err := raw.Read(buf)
		raw.Close()
		if n > 0 {
			t.Fatalf("%s: server answered %d bytes (%q); the port must stay silent", name, n, buf[:n])
		}
		if err == nil {
			t.Fatalf("%s: read returned no error and no data", name)
		}
	}
}

// A wrong secret must fail closed rather than fall back to anything.
func TestStealthRejectsAWrongSecret(t *testing.T) {
	srv := testTLSConfig("0123456789abcdef0123456789abcdef")
	srv.Mode, srv.SmuxVersion = "stealth", 2
	listener, err := Listen("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			if _, err := listener.Accept(); err != nil {
				return
			}
		}
	}()

	cli := testTLSConfig("ffffffffffffffffffffffffffffffff")
	cli.Mode, cli.SmuxVersion = "stealth", 2
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := Dial(ctx, listener.Addr().String(), cli); err == nil {
		t.Fatal("a client with the wrong secret completed the handshake")
	}
}

// Nothing recognisable may appear on the wire: no TLS record header, no ALPN,
// no plaintext protocol markers.
func TestStealthWireHasNoProtocolMarkers(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	srv := testTLSConfig(secret)
	srv.Mode, srv.SmuxVersion = "stealth", 2
	listener, err := Listen("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				for {
					s, err := c.AcceptStrm()
					if err != nil {
						return
					}
					go func() { io.Copy(s, s); s.Close() }()
				}
			}()
		}
	}()

	var captured syncBuffer
	relay, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		in, err := relay.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			in.Close()
			return
		}
		go io.Copy(in, out)
		io.Copy(io.MultiWriter(out, &captured), in)
	}()

	cli := testTLSConfig(secret)
	cli.Mode, cli.SmuxVersion = "stealth", 2
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := Dial(ctx, relay.Addr().String(), cli)
	if err != nil {
		t.Fatal(err)
	}
	s, err := conn.OpenStrm()
	if err != nil {
		t.Fatal(err)
	}
	s.Write([]byte("wildpaqet"))
	time.Sleep(200 * time.Millisecond)
	s.Close()
	conn.Close()

	// Let the relay finish before reading what it recorded, so the assertions
	// run against the whole client-to-server side rather than however much of
	// it happened to have arrived.
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the relay did not finish after the client closed")
	}

	raw := captured.Bytes()
	// NNpsk0 starts with a 32-byte ephemeral public key and a 16-byte
	// authenticated empty payload, preceded by the two-byte frame length.
	const firstMessageSize = 32 + 16
	if len(raw) < 2+firstMessageSize {
		t.Fatal("wire capture is missing the complete first Noise frame")
	}
	if size := int(binary.BigEndian.Uint16(raw[:2])); size != firstMessageSize {
		t.Fatalf("first Noise frame size = %d, want %d", size, firstMessageSize)
	}
	psk, err := stealthPSK(secret)
	if err != nil {
		t.Fatal(err)
	}
	responder, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: stealthSuite, Random: rand.Reader, Pattern: noise.HandshakeNN,
		Prologue: []byte(stealthPrologue), PresharedKey: psk, PresharedKeyPlacement: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	payload, _, _, err := responder.ReadMessage(nil, raw[2:2+firstMessageSize])
	if err != nil || len(payload) != 0 {
		t.Fatalf("first Noise frame failed authentication or carried a payload: %v", err)
	}
	// Random ciphertext can contain short substrings such as "h2". Check
	// complete plaintext identifiers and the authenticated wire framing.
	for _, marker := range []string{"wildpaqet", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "http/1.1"} {
		if bytes.Contains(raw, []byte(marker)) {
			t.Fatalf("client-to-server bytes contain the marker %q", marker)
		}
	}
}
