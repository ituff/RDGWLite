package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/transport/v5/deadline"
	"github.com/pion/transport/v5/packetio"
)

// A UDP listener shares its socket among DTLS peers. Bound both the number of
// peers and their receive queues before processing any unauthenticated traffic.
func (g *gateway) serveUDP(ctx context.Context, socket *net.UDPConn, certs *certificates) error {
	ctx, cancel := context.WithCancel(ctx)
	defer socket.Close()
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer stop()
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	config := dtls.WithGetCertificate(func(hello *dtls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName != "" && normalizedHost(hello.ServerName) != g.settings.host {
			return nil, errors.New("unexpected gateway server name")
		}
		return currentFile(certs)
	})
	var mu sync.Mutex
	peers := make(map[netip.AddrPort]*udpPeer)
	limit := 2*g.settings.maxSessions + min(g.settings.maxClients, 32)
	buf := make([]byte, 8192)
	for {
		n, source, err := socket.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		dgram := withoutUDPCorrelation(buf[:n])
		mu.Lock()
		peer := peers[source]
		if peer == nil && len(peers) < limit && isDTLSClientHello(dgram) {
			peer = &udpPeer{socket: socket, remote: net.UDPAddrFromAddrPort(source),
				queue: packetio.NewBuffer(), writeDeadline: deadline.New()}
			peer.queue.SetLimitSize(64 << 10)
			peer.queue.SetLimitCount(32)
			peers[source] = peer
			workers.Go(func() {
				defer func() {
					_ = peer.Close()
					mu.Lock()
					delete(peers, source)
					mu.Unlock()
				}()
				stop := context.AfterFunc(ctx, func() { _ = peer.Close() })
				defer stop()
				conn, err := dtls.ServerWithOptions(peer, peer.remote, config)
				if err == nil {
					defer conn.Close()
					g.handleUDP(ctx, conn)
				}
			})
		}
		if peer != nil {
			_, _ = peer.queue.Write(dgram, nil)
		}
		mu.Unlock()
	}
}

func isDTLSClientHello(b []byte) bool {
	return len(b) >= 25 && b[0] == 22 && b[1] == 0xfe &&
		(b[2] == 0xfd || b[2] == 0xff) && b[3] == 0 && b[4] == 0 && b[13] == 1 &&
		int(binary.BigEndian.Uint16(b[11:])) == len(b)-13
}

// MS-TSGU 2.2.11.9 places this trailer outside the DTLS record and transcript.
func withoutUDPCorrelation(b []byte) []byte {
	const trailerSize = 26
	if len(b) < 25+trailerSize {
		return b
	}
	end := len(b) - trailerSize
	if trailer := b[end:]; isDTLSClientHello(b[:end]) && byteOrder.Uint32(trailer) == 0 &&
		byteOrder.Uint16(trailer[4:]) == 0x1daa && byteOrder.Uint16(trailer[22:]) == 0xaa1d &&
		byteOrder.Uint16(trailer[24:]) == trailerSize {
		return b[:end]
	}
	return b
}

type udpPeer struct {
	socket        *net.UDPConn
	remote        *net.UDPAddr
	queue         *packetio.Buffer
	writeDeadline *deadline.Deadline
}

func (p *udpPeer) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, err := p.queue.Read(b, nil)
	return n, p.remote, err
}

func (p *udpPeer) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case <-p.writeDeadline.Done():
		return 0, context.DeadlineExceeded
	default:
		return p.socket.WriteToUDP(b, p.remote)
	}
}

func (p *udpPeer) Close() error        { return p.queue.Close() }
func (p *udpPeer) LocalAddr() net.Addr { return p.socket.LocalAddr() }

func (p *udpPeer) SetDeadline(t time.Time) error {
	p.writeDeadline.Set(t)
	return p.SetReadDeadline(t)
}

func (p *udpPeer) SetReadDeadline(t time.Time) error { return p.queue.SetReadDeadline(t) }

func (p *udpPeer) SetWriteDeadline(t time.Time) error {
	p.writeDeadline.Set(t)
	return nil
}
