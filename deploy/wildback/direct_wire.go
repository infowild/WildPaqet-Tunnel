package wilddirect

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/musix/backhaul/internal/wildstatus"
)

const endFrame = ^uint32(0)

var errEndFrame = errors.New("WildBack direct stream finished")

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func writeRequest(w io.Writer, index int) error {
	var header [4]byte
	header[0], header[1] = 'W', 'D'
	binary.BigEndian.PutUint16(header[2:], uint16(index))
	return writeAll(w, header[:])
}

func readRequest(r io.Reader) (int, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, err
	}
	if header[0] != 'W' || header[1] != 'D' {
		return 0, fmt.Errorf("invalid WildBack direct stream")
	}
	return int(binary.BigEndian.Uint16(header[2:])), nil
}

func writeFrame(w io.Writer, data []byte, end bool) error {
	var header [4]byte
	length := uint32(len(data))
	if end {
		length = endFrame
	}
	binary.BigEndian.PutUint32(header[:], length)
	if err := writeAll(w, header[:]); err != nil {
		return err
	}
	if err := writeAll(w, data); err != nil {
		return err
	}
	wildstatus.Transfer(true, len(data))
	return nil
}

func readFrame(r io.Reader, data []byte) (int, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == endFrame {
		return 0, errEndFrame
	}
	if length > uint32(len(data)) {
		return 0, fmt.Errorf("oversized WildBack direct frame")
	}
	n, err := io.ReadFull(r, data[:length])
	if err == nil {
		wildstatus.Transfer(false, n)
	}
	return n, err
}

func relayTCP(ctx context.Context, conn net.Conn, stream io.ReadWriteCloser) {
	defer conn.Close()
	defer stream.Close()
	defer wildstatus.Stream()()
	done := make(chan error, 2)
	go func() {
		data := make([]byte, 32768)
		for {
			n, err := conn.Read(data)
			if n > 0 {
				if writeErr := writeFrame(stream, data[:n], false); writeErr != nil {
					done <- writeErr
					return
				}
			}
			if err != nil {
				if err == io.EOF {
					err = writeFrame(stream, nil, true)
				}
				done <- err
				return
			}
		}
	}()
	go func() {
		data := make([]byte, 65535)
		for {
			n, err := readFrame(stream, data)
			if err == errEndFrame {
				if half, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = half.CloseWrite()
				}
				done <- nil
				return
			}
			if err == nil {
				err = writeAll(conn, data[:n])
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	select {
	case <-ctx.Done():
		return
	case err := <-done:
		if err != nil {
			return
		}
	}
	timer := time.NewTimer(2 * time.Minute)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	case <-done:
	}
}
