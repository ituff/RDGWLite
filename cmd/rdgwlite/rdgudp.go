package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"time"

	"github.com/pion/dtls/v3"
)

const (
	udpConnect     = 1
	udpResponse    = 2
	udpData        = 3
	udpDisconnect  = 4
	udpFragment    = 5
	udpHeaderSize  = 4
	udpConnectSize = 16 // fixed CONNECT_PKT body, excluding the cookie
	udpMTU         = 1386
	udpSetupTime   = 10 * time.Second
	udpCookieLife  = 24 * time.Hour
	udpChannels    = 2 // RDP can establish one reliable and one lossy side channel.
	udpDenied      = 0x80070005
)

type udpCookie [32]byte

// The client treats the cookie as opaque. Keep its authorization data on the
// gateway, keyed by an unguessable token sent only over the protected channel.
type udpAuthorization struct {
	session  *session
	endpoint string // authorized IP and port selected by the TCP dial
	expires  time.Time
	active   int
}

func (s *session) offerUDP(endpoint string) []byte {
	var cookie udpCookie
	rand.Read(cookie[:])
	g := s.g
	g.mu.Lock()
	defer g.mu.Unlock()
	if s.ctx.Err() != nil {
		return nil
	}
	s.udpCookie = cookie
	g.udpSessions[cookie] = &udpAuthorization{session: s, endpoint: endpoint, expires: time.Now().Add(udpCookieLife)}
	if !g.settings.directTargets {
		s.udpReady.Store(true)
	}
	return cookie[:]
}

func (g *gateway) authorizeUDP(cookie []byte) *udpAuthorization {
	if len(cookie) != len(udpCookie{}) {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	auth := g.udpSessions[udpCookie(cookie)]
	if auth == nil || auth.session.ctx.Err() != nil || !auth.session.udpReady.Load() ||
		!time.Now().Before(auth.expires) || auth.active >= udpChannels {
		return nil
	}
	auth.active++
	return auth
}

func udpPacket(kind uint16, payload []byte) []byte {
	b := make([]byte, udpHeaderSize, udpHeaderSize+len(payload))
	putUDPHeader(b, kind, len(payload))
	return append(b, payload...)
}

func putUDPHeader(b []byte, kind uint16, size int) {
	put16(b, kind)
	put16(b[2:], uint16(size))
}

func readUDPPacket(b []byte) (uint16, []byte) {
	if len(b) < udpHeaderSize || int(byteOrder.Uint16(b[2:])) != len(b)-udpHeaderSize {
		return 0, nil
	}
	return byteOrder.Uint16(b), b[udpHeaderSize:]
}

// Windows clients can fragment CONNECT_PKT at the RDGUDP layer (MS-TSGU 2.2.11.10).
type udpConnectParts struct {
	parts [][]byte
	size  int
	count int
}

func (p *udpConnectParts) add(kind uint16, body []byte) (request []byte, valid bool) {
	const maxConnectPacket = udpHeaderSize + udpConnectSize + len(udpCookie{})
	if kind == udpConnect {
		return body, validUDPConnect(body)
	}
	if kind != udpFragment || len(body) <= 6 {
		return nil, false
	}
	index := int(byteOrder.Uint16(body))
	total := int(byteOrder.Uint16(body[2:]))
	chunk := body[6:]
	if total == 0 || total > maxConnectPacket || index >= total ||
		len(chunk) != int(byteOrder.Uint16(body[4:])) || len(chunk) > maxConnectPacket {
		return nil, false
	}
	if p.parts == nil {
		p.parts = make([][]byte, total)
	} else if len(p.parts) != total {
		return nil, false
	}
	if previous := p.parts[index]; previous != nil {
		return nil, bytes.Equal(previous, chunk)
	}
	if p.size+len(chunk) > maxConnectPacket {
		return nil, false
	}
	p.parts[index] = bytes.Clone(chunk)
	p.size += len(chunk)
	p.count++
	if p.count < total {
		return nil, true
	}
	full := make([]byte, 0, p.size)
	for _, part := range p.parts {
		full = append(full, part...)
	}
	*p = udpConnectParts{}
	fragmentKind, request := readUDPPacket(full)
	return request, fragmentKind == udpConnect && validUDPConnect(request)
}

func validUDPConnect(body []byte) bool {
	return len(body) >= udpConnectSize && len(body)-udpConnectSize == int(byteOrder.Uint16(body[2:])) &&
		byteOrder.Uint16(body[4:]) != 0 && byteOrder.Uint16(body[6:]) != 0
}

func udpConnectResponse(up, down uint16, sequence, result uint32) []byte {
	var body [16]byte
	put16(body[:], up)
	put16(body[2:], down)
	put32(body[4:], sequence)
	put32(body[8:], result)
	return udpPacket(udpResponse, body[:])
}

func (g *gateway) handleUDP(ctx context.Context, conn *dtls.Conn) {
	setup, cancel := context.WithTimeout(ctx, udpSetupTime)
	defer cancel()
	if err := conn.HandshakeContext(setup); err != nil {
		return
	}
	deadline, _ := setup.Deadline()
	_ = conn.SetDeadline(deadline)
	buf := make([]byte, 8192)
	var request []byte
	var fragments udpConnectParts
	for request == nil {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		kind, payload := readUDPPacket(buf[:n])
		var valid bool
		request, valid = fragments.add(kind, payload)
		if !valid {
			return
		}
	}
	auth := g.authorizeUDP(request[udpConnectSize:])
	if auth == nil {
		_ = writeAll(conn, udpConnectResponse(0, 0, 0, udpDenied))
		return
	}
	defer func() {
		g.mu.Lock()
		auth.active--
		g.mu.Unlock()
	}()
	s := auth.session
	// CONNECT_PKT includes the port requested by the client. The HTTPS target
	// policy can map it to a different port, so use the authorized endpoint.
	dialCtx, stopDial := context.WithDeadline(s.ctx, deadline)
	defer stopDial()
	backend, err := g.dial(dialCtx, "udp", auth.endpoint)
	if err != nil {
		_ = writeAll(conn, udpConnectResponse(0, 0, 0, rdgInternalError))
		return
	}
	defer backend.Close()
	stop := context.AfterFunc(s.ctx, func() {
		_ = backend.Close()
		_ = conn.SetReadDeadline(time.Now())
	})
	defer stop()
	up, down := min(byteOrder.Uint16(request[4:]), udpMTU), min(byteOrder.Uint16(request[6:]), udpMTU)
	sequence := byteOrder.Uint32(request[12:])
	if sequence != ^uint32(0) {
		// Older RDP-UDP clients supply a sequence for the gateway to use in the
		// target's SYN. With -1, the endpoints exchange their own SYN in DATA_PKT.
		up, down, sequence, err = openRDPUDP(backend, deadline, up, down, sequence, byteOrder.Uint32(request[8:]) != 0)
		if err != nil {
			_ = writeAll(conn, udpConnectResponse(0, 0, 0, rdgInternalError))
			return
		}
	}
	response := udpConnectResponse(up, down, sequence, rdgSuccess)
	if s.ctx.Err() != nil || writeAll(conn, response) != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if s.ctx.Err() != nil {
		return
	}
	started := time.Now()
	g.event("udp_channel", s.id, s.source, s.user, s.resource, "connected", 0)
	defer func() { g.event("udp_channel", s.id, s.source, s.user, s.resource, "closed", time.Since(started)) }()
	s.relayUDP(conn, backend, bytes.Clone(request), response, buf)
}

// MS-RDPEUDP 3.1.5.1 defines the SYN and SYN+ACK used when the gateway
// participates in the initial RDP-UDP sequence exchange.
func openRDPUDP(backend net.Conn, deadline time.Time, up, down uint16, sequence uint32, lossy bool) (uint16, uint16, uint32, error) {
	const syn = 0x0001
	const ack = 0x0004
	const synLossy = 0x0200
	var request [16]byte
	put32(request[:], ^uint32(0))
	put16(request[4:], 256)
	flags := uint16(syn)
	if lossy {
		flags |= synLossy
	}
	put16(request[6:], flags)
	put32(request[8:], sequence)
	put16(request[12:], min(up, 1232))
	put16(request[14:], min(down, 1232))
	defer backend.SetDeadline(time.Time{})
	var reply [udpMTU]byte
	for {
		_ = backend.SetDeadline(minDeadline(time.Now().Add(time.Second), deadline))
		if err := writeAll(backend, request[:]); err != nil {
			return 0, 0, 0, err
		}
		for {
			n, err := backend.Read(reply[:])
			if err != nil {
				if timeout, ok := err.(net.Error); ok && timeout.Timeout() && time.Now().Before(deadline) {
					break
				}
				return 0, 0, 0, err
			}
			if n >= 16 && byteOrder.Uint16(reply[6:])&(syn|ack) == syn|ack && byteOrder.Uint32(reply[:]) == sequence {
				targetUp, targetDown := byteOrder.Uint16(reply[12:]), byteOrder.Uint16(reply[14:])
				if targetUp != 0 && targetDown != 0 {
					return min(up, targetUp), min(down, targetDown), byteOrder.Uint32(reply[8:]), nil
				}
			}
		}
	}
}

func minDeadline(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func (s *session) relayUDP(conn, backend net.Conn, request, response, input []byte) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = conn.SetReadDeadline(time.Now()) }()
		output := make([]byte, len(input))
		for {
			n, err := backend.Read(output[udpHeaderSize:])
			if err != nil {
				return
			}
			if n == 0 || n > udpMTU {
				continue
			}
			putUDPHeader(output, udpData, n)
			if writeAll(conn, output[:udpHeaderSize+n]) != nil {
				return
			}
			s.touch()
		}
	}()
	defer func() {
		_ = backend.Close()
		<-done
		_ = writeAll(conn, udpPacket(udpDisconnect, make([]byte, 8)))
	}()
	var fragments udpConnectParts
	for {
		n, err := conn.Read(input)
		if err != nil || s.ctx.Err() != nil {
			return
		}
		kind, payload := readUDPPacket(input[:n])
		switch kind {
		case udpData:
			if len(payload) == 0 || len(payload) > udpMTU {
				continue
			}
			_ = backend.SetWriteDeadline(time.Now().Add(ioTimeout))
			if writeAll(backend, payload) != nil {
				return
			}
			s.touch()
		case udpConnect, udpFragment:
			// Retry the same response on this DTLS peer if the first one was lost.
			retry, valid := fragments.add(kind, payload)
			if !valid || (retry != nil && (!bytes.Equal(request, retry) || writeAll(conn, response) != nil)) {
				return
			}
		default:
			return
		}
	}
}
