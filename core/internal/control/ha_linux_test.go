//go:build linux

package control

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

func TestWildcardUDPRepliesFromOriginalDestination(t *testing.T) {
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		buffer := make([]byte, 128)
		for {
			n, peer, err := backend.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			_, _ = backend.WriteToUDP(buffer[:n], peer)
		}
	}()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	packetConn := ipv4.NewPacketConn(front)
	if err := packetConn.SetControlMessage(ipv4.FlagDst, true); err != nil {
		front.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &routeRuntime{spec: RouteSpec{Protocol: "udp", Candidates: []RouteCandidate{{Instance: "a", Address: backend.LocalAddr().String()}}}, status: RouteStatus{Active: "a", Health: map[string]bool{"a": true}}, udp: front, udp4: packetConn, udpFlows: make(map[udpFlowKey]*udpFlow), cancel: cancel}
	go r.serveDatagrams(ctx)
	defer r.stop()
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	port := front.LocalAddr().(*net.UDPAddr).Port
	// The same client source port contacts two distinct local service IPs.
	// Each mapping must reply with its own original destination as source.
	for _, host := range []string{"127.0.0.2", "127.0.0.3", "127.0.0.2"} {
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := client.WriteToUDP([]byte(host), &net.UDPAddr{IP: net.ParseIP(host), Port: port}); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, 128)
		n, source, err := client.ReadFromUDP(buffer)
		if err != nil || source.IP.String() != host || string(buffer[:n]) != host {
			t.Fatalf("wrong data or source for %s: source=%v, error=%v", host, source, err)
		}
	}
}
