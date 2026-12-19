// Separately licensed WildBack overlay. Authenticate every native raw TCP
// connection with fresh challenges before it is admitted to the pool.
package wildauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"time"
)

const Marker = "wildback-auth-v1"

var roots *x509.CertPool

func ConfigureCA(path string) error {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return errors.New("invalid WildBack CA")
	}
	roots = pool
	return nil
}

func TLSClientConfig() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots} }

func proof(token, role string, server, client []byte) []byte {
	m := hmac.New(sha256.New, []byte(token))
	m.Write([]byte(Marker + "/" + role))
	m.Write(server)
	m.Write(client)
	return m.Sum(nil)
}

func send(c net.Conn, b []byte) error {
	for len(b) > 0 {
		n, err := c.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func Server(c net.Conn, token string) error {
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	defer c.SetDeadline(time.Time{})
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return err
	}
	if err := send(c, challenge[:]); err != nil {
		return err
	}
	var response [64]byte
	if _, err := io.ReadFull(c, response[:]); err != nil {
		return err
	}
	if !hmac.Equal(response[32:], proof(token, "client", challenge[:], response[:32])) {
		return errors.New("WildBack authentication failed")
	}
	return send(c, proof(token, "server", challenge[:], response[:32]))
}

func Client(c net.Conn, token string) error {
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	defer c.SetDeadline(time.Time{})
	var challenge, nonce, response [32]byte
	if _, err := io.ReadFull(c, challenge[:]); err != nil {
		return err
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	if err := send(c, append(nonce[:], proof(token, "client", challenge[:], nonce[:])...)); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, response[:]); err != nil {
		return err
	}
	if !hmac.Equal(response[:], proof(token, "server", challenge[:], nonce[:])) {
		return errors.New("WildBack authentication failed")
	}
	return nil
}

func BearerOK(header, token string) bool {
	want := sha256.Sum256([]byte("Bearer " + token))
	got := sha256.Sum256([]byte(header))
	return subtle.ConstantTimeCompare(want[:], got[:]) == 1
}
