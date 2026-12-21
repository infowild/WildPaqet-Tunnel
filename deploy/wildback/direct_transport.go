package wilddirect

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/gorilla/websocket"
	"github.com/musix/backhaul/internal/wildauth"
)

const webSocketPath = "/ws/v1/stream"

// A byte stream over binary WebSocket messages, with one reader and writer.
type wsConn struct {
	*websocket.Conn
	reader io.Reader
}

func (c *wsConn) Read(p []byte) (int, error) {
	for {
		if c.reader == nil {
			kind, reader, err := c.NextReader()
			if err != nil {
				return 0, err
			}
			if kind != websocket.BinaryMessage {
				return 0, io.ErrUnexpectedEOF
			}
			c.reader = reader
		}
		n, err := c.reader.Read(p)
		if err != io.EOF {
			return n, err
		}
		c.reader = nil
		if n != 0 {
			return n, nil
		}
	}
}

func (c *wsConn) Write(p []byte) (int, error) {
	if err := c.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *Config) dial(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var conn net.Conn
	var err error
	if c.ws() {
		scheme := "ws"
		if c.wss() {
			scheme = "wss"
		}
		address := url.URL{Scheme: scheme, Host: c.Endpoint, Path: webSocketPath}
		dialer := websocket.Dialer{HandshakeTimeout: 8 * time.Second, TLSClientConfig: wildauth.TLSClientConfig()}
		ws, response, dialErr := dialer.DialContext(ctx, address.String(), nil)
		if response != nil && dialErr != nil {
			_ = response.Body.Close()
		}
		if dialErr != nil {
			return nil, dialErr
		}
		ws.SetReadLimit(1 << 20)
		conn = &wsConn{Conn: ws}
	} else {
		dialer := net.Dialer{KeepAlive: 15 * time.Second}
		conn, err = dialer.DialContext(ctx, "tcp", c.Endpoint)
		if err != nil {
			return nil, err
		}
	}
	if err := wildauth.Client(conn, c.Token); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (c *Config) serveCarrier(ctx context.Context, accept func(net.Conn)) error {
	listener, err := net.Listen("tcp", c.Endpoint)
	if err != nil {
		return err
	}
	if !c.ws() {
		context.AfterFunc(ctx, func() { _ = listener.Close() })
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				accept(conn)
			}
		}()
		return nil
	}
	if c.wss() {
		cert, err := tls.LoadX509KeyPair(c.Cert, c.Key)
		if err != nil {
			_ = listener.Close()
			return err
		}
		listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	}
	context.AfterFunc(ctx, func() { _ = listener.Close() })
	upgrader := websocket.Upgrader{HandshakeTimeout: 5 * time.Second, CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "" }}
	mux := http.NewServeMux()
	mux.HandleFunc(webSocketPath, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != webSocketPath {
			http.NotFound(w, r)
			return
		}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		ws.SetReadLimit(1 << 20)
		accept(&wsConn{Conn: ws})
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10}
	context.AfterFunc(ctx, func() { _ = server.Close() })
	go func() { _ = server.Serve(listener) }()
	return nil
}
