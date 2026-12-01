// SPDX-License-Identifier: MIT
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/google/uuid"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
)

type tuicClient struct {
	cfg *TUICClientConfig
	// Tests supply only the local peer CA; application configuration has no path to set this.
	roots  *x509.CertPool
	life   context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	active *tuicSession
}
type tuicSession struct {
	conn  *quic.Conn
	tr    *quic.Transport
	udp   xnet.Conn
	once  sync.Once
	mu    sync.Mutex
	next  uint16
	peers map[uint16]chan tuicPart
}

func newTUICClient(ctx context.Context, cfg *TUICClientConfig) *tuicClient {
	life, cancel := context.WithCancel(ctx)
	return &tuicClient{cfg: cfg, life: life, cancel: cancel}
}
func (s *tuicSession) close() {
	s.once.Do(func() { s.conn.CloseWithError(0, ""); s.tr.Close(); s.udp.Close() })
}
func (c *tuicClient) Close() error {
	c.cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != nil {
		c.active.close()
		c.active = nil
	}
	return nil
}
func (c *tuicClient) session(ctx context.Context) (*tuicSession, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.life.Err(); err != nil {
		return nil, err
	}
	if c.active != nil {
		if c.active.conn.Context().Err() == nil {
			return c.active, nil
		}
		c.active.close()
		c.active = nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(c.life, cancel)
	defer stop()
	cfg := c.cfg
	id, err := uuid.Parse(cfg.Uuid)
	if err != nil {
		return nil, errTUIC
	}
	raw, err := internet.DialSystem(ctx, xnet.UDPDestination(xnet.ParseAddress(cfg.Address), xnet.Port(cfg.Port)), nil)
	if err != nil {
		return nil, err
	}
	// Android's alternative SystemDialer enforces VpnService.protect; do not
	// open another UDP socket via the environment's default network.
	sock, ok := raw.(net.PacketConn)
	if !ok {
		raw.Close()
		return nil, errors.New("TUIC physical UDP route unavailable")
	}
	tr := &quic.Transport{Conn: sock}
	qcfg := &quic.Config{EnableDatagrams: true, HandshakeIdleTimeout: 8 * time.Second, MaxIdleTimeout: 50 * time.Second,
		MaxIncomingStreams: -1, MaxIncomingUniStreams: 32, MaxStreamReceiveWindow: 1024 * 1024, MaxConnectionReceiveWindow: 4 * 1024 * 1024}
	conn, err := tr.Dial(ctx, raw.RemoteAddr(), &tls.Config{ServerName: cfg.ServerName, NextProtos: cfg.Alpn, RootCAs: c.roots, MinVersion: tls.VersionTLS13}, qcfg)
	if err != nil {
		tr.Close()
		raw.Close()
		return nil, err
	}
	s := &tuicSession{conn: conn, tr: tr, udp: raw, peers: make(map[uint16]chan tuicPart)}
	if cfg.CongestionControl == "bbr" {
		congestion.UseBBR(conn, bbr.ProfileStandard)
	}
	// The pinned QUIC stack defaults to NewReno, also used by the panel for "cubic".
	state := conn.ConnectionState().TLS
	token, err := state.ExportKeyingMaterial(string(id[:]), []byte(cfg.Password), 32)
	if err == nil {
		frame := append([]byte{5, 0}, id[:]...)
		frame = append(frame, token...)
		err = s.sendUni(ctx, frame)
		clear(frame)
		clear(token)
	}
	if err != nil {
		s.close()
		return nil, err
	}
	c.active = s
	go s.receiveDatagrams()
	go s.receiveStreams()
	go s.keepalive()
	return s, nil
}
func (s *tuicSession) sendUni(ctx context.Context, data []byte) error {
	st, err := s.conn.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}
	_ = st.SetWriteDeadline(time.Now().Add(8 * time.Second))
	if _, err = st.Write(data); err != nil {
		st.CancelWrite(0)
		return err
	}
	return st.Close()
}
func (s *tuicSession) keepalive() {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-s.conn.Context().Done():
			return
		case <-tick.C:
			_ = s.conn.SendDatagram([]byte{5, 4})
		}
	}
}
func (s *tuicSession) dispatch(data []byte) {
	part, err := tuicParsePacket(data)
	if err != nil {
		return
	}
	s.mu.Lock()
	ch := s.peers[part.association]
	s.mu.Unlock()
	select {
	case ch <- part:
	default:
	}
}
func (s *tuicSession) receiveDatagrams() {
	for {
		data, err := s.conn.ReceiveDatagram(s.conn.Context())
		if err != nil {
			return
		}
		s.dispatch(data)
	}
}
func (s *tuicSession) receiveStreams() {
	slots := make(chan struct{}, 8)
	for {
		stream, err := s.conn.AcceptUniStream(s.conn.Context())
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func(st *quic.ReceiveStream) {
				defer func() { <-slots }()
				defer st.CancelRead(0)
				_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
				body, e := io.ReadAll(io.LimitReader(st, tuicMaxPayload+271))
				if e == nil {
					s.dispatch(body)
				}
			}(stream)
		default:
			stream.CancelRead(0)
		}
	}
}
func (s *tuicSession) associate() (uint16, chan tuicPart, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.peers) >= 64 {
		return 0, nil, errors.New("TUIC association limit")
	}
	for {
		s.next++
		if _, exists := s.peers[s.next]; !exists {
			ch := make(chan tuicPart, 8)
			s.peers[s.next] = ch
			return s.next, ch, nil
		}
	}
}
func (s *tuicSession) retire(id uint16) {
	s.mu.Lock()
	delete(s.peers, id)
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(s.conn.Context(), time.Second)
	defer cancel()
	_ = s.sendUni(ctx, binary.BigEndian.AppendUint16([]byte{5, 3}, id))
}
func (s *tuicSession) sendPacket(ctx context.Context, mode string, assoc, id uint16, dst xnet.Destination, p []byte) error {
	addr, err := tuicAddress(dst)
	if err != nil {
		return err
	}
	if len(p) > tuicMaxPayload {
		return errTUIC
	}
	if mode == "quic" {
		return s.sendUni(ctx, tuicFrame(assoc, id, 1, 0, addr, p))
	}
	// Stay below QUIC's minimum path MTU including the longest address header.
	const chunk = 900
	n := (len(p) + chunk - 1) / chunk
	if n == 0 {
		n = 1
	}
	for i := 0; i < n; i++ {
		end := min((i+1)*chunk, len(p))
		if e := s.conn.SendDatagram(tuicFrame(assoc, id, byte(n), byte(i), addr, p[i*chunk:end])); e != nil {
			return e
		}
		addr = []byte{255}
	}
	return nil
}
func (c *tuicClient) Process(ctx context.Context, link *transport.Link, _ internet.Dialer) error {
	obs := session.OutboundsFromContext(ctx)
	if len(obs) == 0 || !obs[len(obs)-1].Target.IsValid() {
		return errTUIC
	}
	ob := obs[len(obs)-1]
	ob.Name = "tuic"
	ob.CanSpliceCopy = 3
	dst := ob.Target
	s, err := c.session(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	onClose := context.AfterFunc(s.conn.Context(), cancel)
	defer onClose()
	if dst.Network == xnet.Network_TCP {
		addr, e := tuicAddress(dst)
		if e != nil {
			return e
		}
		stream, e := s.conn.OpenStreamSync(ctx)
		if e != nil {
			return e
		}
		abort := func() { stream.CancelRead(0); stream.CancelWrite(0); common.Interrupt(link.Reader) }
		stop := context.AfterFunc(ctx, abort)
		if _, e = stream.Write(append([]byte{5, 1}, addr...)); e != nil {
			stop()
			abort()
			return e
		}
		defer stop()
		up := func() error {
			if e := buf.Copy(link.Reader, buf.NewWriter(stream)); e != nil {
				return e
			}
			return stream.Close()
		}
		down := task.OnSuccess(func() error { return buf.Copy(buf.NewReader(stream), link.Writer) }, task.Close(link.Writer))
		if e := task.Run(ctx, up, down); e != nil {
			abort()
			return e
		}
		return nil
	}
	if dst.Network != xnet.Network_UDP {
		return errTUIC
	}
	id, packets, err := s.associate()
	if err != nil {
		return err
	}
	defer s.retire(id)
	stop := context.AfterFunc(ctx, func() { common.Interrupt(link.Reader) })
	defer stop()
	up := func() error {
		var seq uint16
		for {
			mb, e := link.Reader.ReadMultiBuffer()
			for i, b := range mb {
				if b == nil {
					continue
				}
				target := dst
				if b.UDP != nil {
					target = *b.UDP
				}
				seq++
				sendErr := s.sendPacket(ctx, c.cfg.UdpRelayMode, id, seq, target, b.Bytes())
				b.Release()
				if sendErr != nil {
					buf.ReleaseMulti(mb[i+1:])
					return sendErr
				}
			}
			if e != nil {
				return e
			}
		}
	}
	down := func() error {
		pending := make(tuicReassembler)
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case part := <-packets:
				from, p, ok := pending.push(part)
				if !ok {
					continue
				}
				b := buf.NewWithSize(int32(max(1, len(p))))
				_, _ = b.Write(p)
				b.UDP = &from
				if e := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); e != nil {
					return e
				}
			}
		}
	}
	err = task.Run(ctx, up, down)
	cancel()
	if err != nil {
		common.Interrupt(link.Reader)
	}
	return err
}
