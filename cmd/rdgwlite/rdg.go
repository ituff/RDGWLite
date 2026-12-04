package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	rdgHandshake          = 1
	rdgHandshakeResponse  = 2
	rdgTunnel             = 4
	rdgTunnelResponse     = 5
	rdgTunnelAuth         = 6
	rdgTunnelAuthResponse = 7
	rdgChannel            = 8
	rdgChannelResponse    = 9
	rdgData               = 10
	rdgKeepAlive          = 13
	rdgClose              = 16
	rdgCloseResponse      = 17

	rdgSuccess            = 0
	rdgInternalError      = 0x800759D8
	rdgAccessDenied       = 0x800759DA
	rdgCapabilityMismatch = 0x800759E9

	rdgChannelIDField     = 1
	rdgChannelCookieField = 2
	rdgChannelUDPField    = 4
)

func packet(kind uint16, payload []byte) []byte {
	b := make([]byte, 8, 8+len(payload))
	put16(b, kind)
	put32(b[4:], uint32(8+len(payload)))
	return append(b, payload...)
}

func writeAll(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func (s *session) process(in io.Reader, write func([]byte) error) {
	reason := "transport_closed"
	defer func() { s.stop(reason) }()
	var sendMu sync.Mutex
	send := func(kind uint16, body []byte) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return write(packet(kind, body))
	}
	header := make([]byte, 8)
	input := make([]byte, 65535+2)
	state := rdgHandshake
	var destination net.Conn
	var idleCapability bool
	var firstRDP []byte
	for {
		if _, err := io.ReadFull(in, header); err != nil {
			return
		}
		kind := int(byteOrder.Uint16(header))
		size := byteOrder.Uint32(header[4:])
		if size < 8 || size > uint32(len(input)+8) || byteOrder.Uint16(header[2:]) != 0 {
			reason = "invalid_packet"
			return
		}
		if (state != rdgData && kind != state) || (kind != rdgData && size > 8192) {
			reason = "invalid_state"
			return
		}
		payload := input[:size-8]
		if _, err := io.ReadFull(in, payload); err != nil {
			return
		}
		switch kind {
		case rdgHandshake:
			result := make([]byte, 10)
			if len(payload) != 6 || payload[0] != 1 || byteOrder.Uint16(payload[4:]) != 0 {
				put32(result, rdgCapabilityMismatch)
				send(rdgHandshakeResponse, result)
				reason = "unsupported_protocol"
				return
			}
			copy(result[4:6], payload[:2])
			if err := send(rdgHandshakeResponse, result); err != nil {
				return
			}
			state = rdgTunnel
		case rdgTunnel:
			if len(payload) != 8 || byteOrder.Uint32(payload[4:]) != 0 {
				reason = "unsupported_tunnel"
				return
			}
			idleCapability = byteOrder.Uint32(payload)&2 != 0
			result := make([]byte, 18)
			put16(result[6:], 3) // Tunnel ID and capabilities follow.
			put32(result[10:], 1)
			if idleCapability {
				put32(result[14:], 2)
			}
			if err := send(rdgTunnelResponse, result); err != nil {
				return
			}
			state = rdgTunnelAuth
		case rdgTunnelAuth:
			if len(payload) < 4 || byteOrder.Uint16(payload) != 0 ||
				int(byteOrder.Uint16(payload[2:])) != len(payload)-4 {
				reason = "invalid_tunnel_auth"
				return
			}
			result := make([]byte, 8, 16)
			put16(result[4:], 1)                       // Redirection flags follow.
			result = byteOrder.AppendUint32(result, 0) // Leave redirection choices to the client and session host.
			if idleCapability {
				put16(result[4:], 3)
				// MS-TSGU uses minutes on the wire and zero for no idle timeout.
				minutes := uint32((s.g.settings.idle + time.Minute - 1) / time.Minute)
				result = byteOrder.AppendUint32(result, minutes)
			}
			if err := send(rdgTunnelAuthResponse, result); err != nil {
				return
			}
			state = rdgChannel
		case rdgChannel:
			name, port, ok := channelTarget(payload)
			if !ok {
				sendChannelResult(send, rdgAccessDenied, 0, nil)
				reason = "invalid_channel"
				return
			}
			var result uint32
			var endpoint string
			destination, endpoint, result = s.openTarget(name, port)
			var cookie []byte
			if result == rdgSuccess && s.g.settings.udpPort != 0 {
				cookie = s.offerUDP(endpoint)
			}
			if err := sendChannelResult(send, result, s.g.settings.udpPort, cookie); err != nil {
				return
			}
			if result != rdgSuccess {
				reason = "channel_rejected"
				return
			}
			s.touch()
			if s.g.settings.directTargets {
				firstRDP = make([]byte, 0, 260)
			} else {
				go s.fromTarget(destination, send)
			}
			state = rdgData
		case rdgData:
			if len(payload) < 2 || int(byteOrder.Uint16(payload)) != len(payload)-2 {
				reason = "invalid_data"
				return
			}
			data := payload[2:]
			destination.SetWriteDeadline(time.Now().Add(ioTimeout))
			if firstRDP != nil {
				if len(firstRDP) < 7 {
					n := min(7-len(firstRDP), len(data))
					firstRDP, data = append(firstRDP, data[:n]...), data[n:]
				}
				if len(firstRDP) < 7 {
					continue
				}
				length := rdpInitiationLength(firstRDP, 0xe0)
				if length == 0 {
					reason = "invalid_rdp_request"
					return
				}
				n := min(length-len(firstRDP), len(data))
				firstRDP, data = append(firstRDP, data[:n]...), data[n:]
				if len(firstRDP) != length {
					continue
				}
				confirm, err := confirmRDP(destination, firstRDP)
				if err != nil {
					reason = "rdp_negotiation_failed"
					return
				}
				s.udpReady.Store(true)
				if err := send(rdgData, confirm); err != nil {
					return
				}
				firstRDP = nil
				go s.fromTarget(destination, send)
				s.touch()
			}
			if len(data) != 0 {
				if err := writeAll(destination, data); err != nil {
					reason = "target_write_failed"
					return
				}
				s.touch()
			}
		case rdgKeepAlive:
			if len(payload) != 0 {
				reason = "invalid_keepalive"
				return
			}
		case rdgClose:
			if len(payload) != 4 {
				reason = "invalid_close"
				return
			}
			send(rdgCloseResponse, []byte{0, 0, 0, 0})
			reason = "client_close"
			return
		default:
			reason = "unsupported_packet"
			return
		}
	}
}

// Both X.224 connection PDUs use a TPKT header followed by the X.224 length and code.
func rdpInitiationLength(header []byte, code byte) int {
	if header[0] == 3 && header[1] == 0 && header[5] == code && header[4] >= 6 {
		length := int(binary.BigEndian.Uint16(header[2:4]))
		if length == int(header[4])+5 {
			return length
		}
	}
	return 0
}

func confirmRDP(conn net.Conn, request []byte) ([]byte, error) {
	if err := writeAll(conn, request); err != nil {
		return nil, err
	}
	if err := conn.SetReadDeadline(time.Now().Add(ioTimeout)); err != nil {
		return nil, err
	}
	defer conn.SetReadDeadline(time.Time{})
	var header [7]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, err
	}
	length := rdpInitiationLength(header[:], 0xd0)
	if length == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	response := make([]byte, length+2)
	put16(response, uint16(length))
	copy(response[2:], header[:])
	_, err := io.ReadFull(conn, response[2+len(header):])
	return response, err
}

func channelTarget(payload []byte) (string, uint16, bool) {
	if len(payload) < 10 || payload[0] != 1 || payload[1] != 0 || byteOrder.Uint16(payload[4:]) != 3 {
		return "", 0, false
	}
	n := int(byteOrder.Uint16(payload[6:]))
	if n != len(payload)-8 || n > 510 || n%2 != 0 ||
		payload[len(payload)-2] != 0 || payload[len(payload)-1] != 0 {
		return "", 0, false
	}
	name, valid := fromUTF16(payload[8 : len(payload)-2])
	canonical, err := targetHost(name)
	port := byteOrder.Uint16(payload[2:])
	if port == 0 {
		port = 3389
	}
	return canonical, port, valid && err == nil
}

func sendChannelResult(send func(uint16, []byte) error, result uint32, udpPort uint16, cookie []byte) error {
	b := make([]byte, 8)
	put32(b, result)
	if result == rdgSuccess {
		fields := uint16(rdgChannelIDField)
		b = byteOrder.AppendUint32(b, 1)
		if udpPort != 0 && len(cookie) != 0 {
			fields |= rdgChannelCookieField | rdgChannelUDPField
			b = byteOrder.AppendUint16(b, udpPort)
			b = byteOrder.AppendUint16(b, uint16(len(cookie)))
			b = append(b, cookie...)
		}
		put16(b[4:], fields)
	}
	return send(rdgChannelResponse, b)
}

func (s *session) openTarget(name string, port uint16) (net.Conn, string, uint32) {
	ctx, cancel := context.WithTimeout(s.ctx, 8*time.Second)
	defer cancel()
	g := s.g
	if g.settings.directTargets && !g.settings.directTargetAllowed(name) {
		g.event("authorization", s.id, s.source, s.user, name, "denied_allowlist", 0)
		return nil, "", rdgAccessDenied
	}
	loadTarget := g.store.authorizedTarget
	if g.settings.directTargets {
		loadTarget = g.store.directTarget
	}
	t, err := loadTarget(ctx, s.user, name, port)
	if err != nil {
		g.event("authorization", s.id, s.source, s.user, name, "denied", 0)
		return nil, "", rdgAccessDenied
	}
	endpoints, err := t.resolvePolicy(ctx, g.resolver, g.settings.directTargets)
	if err != nil {
		g.event("authorization", s.id, s.source, s.user, t.Address, "denied_target_address", 0)
		return nil, "", rdgAccessDenied
	}
	fresh, err := loadTarget(ctx, s.user, name, port)
	if err != nil || (g.settings.directTargets && !g.settings.directTargetAllowed(name)) ||
		fresh.ID != t.ID || fresh.Address != t.Address || !slices.Equal(fresh.Networks, t.Networks) {
		g.event("authorization", s.id, s.source, s.user, t.Address, "denied_policy_changed", 0)
		return nil, "", rdgAccessDenied
	}
	g.event("authorization", s.id, s.source, s.user, t.Address, "allowed", 0)
	for _, endpoint := range endpoints {
		conn, err := g.dial(ctx, "tcp", endpoint)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if !s.attach(conn, &s.upstream) {
			break
		}
		s.mu.Lock()
		s.resource = t.Address
		s.mu.Unlock()
		g.event("target_connected", s.id, s.source, s.user, t.Address, "connected:"+s.kind, time.Since(s.created))
		return conn, endpoint, rdgSuccess
	}
	g.event("target_connected", s.id, s.source, s.user, t.Address, "dial_failed", time.Since(s.created))
	return nil, "", rdgInternalError
}

func (s *session) fromTarget(destination net.Conn, send func(uint16, []byte) error) {
	defer s.stop("target_closed")
	b := make([]byte, 2+16<<10)
	for {
		n, err := destination.Read(b[2:])
		if n > 0 {
			put16(b, uint16(n))
			if err := send(rdgData, b[:n+2]); err != nil {
				return
			}
			s.touch()
		}
		if err != nil {
			return
		}
	}
}

func normalizedHost(value string) string {
	host, _, err := net.SplitHostPort(value)
	if err == nil {
		value = host
	}
	normalized, _ := dnsName(strings.TrimSpace(value), true)
	return normalized
}
