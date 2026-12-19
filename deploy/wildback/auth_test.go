package wildauth

import (
	"net"
	"strings"
	"testing"
)

func TestMutualAuthentication(t *testing.T) {
	for _, same := range []bool{true, false} {
		a, b := net.Pipe()
		token := strings.Repeat("a", 64)
		peer := token
		if !same {
			peer = strings.Repeat("b", 64)
		}
		done := make(chan error, 1)
		go func() { done <- Server(a, token); a.Close() }()
		clientErr := Client(b, peer)
		b.Close()
		serverErr := <-done
		if same && (clientErr != nil || serverErr != nil) {
			t.Fatalf("authentication failed: %v %v", clientErr, serverErr)
		}
		if !same && (clientErr == nil || serverErr == nil) {
			t.Fatal("wrong credential granted native channel")
		}
	}
}
