package server

import (
	"context"

	"paqet/internal/flog"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

func (s *Server) ServeConn(ctx context.Context, conn tnet.Conn) {
	for {
		strm, err := conn.AcceptStrm()
		if err != nil {
			flog.Errorf("failed to accept stream on %s: %v", conn.RemoteAddr(), err)
			return
		}
		strm = tnet.TrackStream(strm)
		go func() {
			defer strm.Close()
			s.handleStrm(ctx, strm)
			flog.Debugf("stream %d from %s closed", strm.SID(), strm.RemoteAddr())
		}()
	}
}

func (s *Server) handleStrm(ctx context.Context, strm tnet.Strm) {
	var p protocol.Proto
	err := p.Read(strm)
	if err != nil {
		flog.Errorf("failed to read protocol message from stream %d: %v", strm.SID(), err)
		return
	}

	switch p.Type {
	case protocol.PPING:
		s.handlePing(strm)
	case protocol.PTCPF:
		if s.listener != nil {
			s.handleTCPF(strm, &p)
		}
	case protocol.PTCP:
		if !s.cfg.Reverse || s.cfg.Role == "client" {
			s.handleTCPProtocol(ctx, strm, &p)
		}
	case protocol.PUDP:
		if !s.cfg.Reverse || s.cfg.Role == "client" {
			s.handleUDPProtocol(ctx, strm, &p)
		}
	default:
		flog.Errorf("unknown protocol type %d on stream %d", p.Type, strm.SID())
	}
}
