package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/dtls/v3"
)

func TestUDPPortSettings(t *testing.T) {
	t.Setenv("RDGWLITE_GATEWAY", testHost)
	t.Setenv("RDGWLITE_TLS", "files")
	t.Setenv("RDGWLITE_UDP_PORT", "")
	t.Setenv("RDGWLITE_UDP_LISTEN_PORT", "")
	if s, err := loadSettings(); err != nil || s.udpPort != 0 {
		t.Fatalf("default UDP port = %d, err = %v", s.udpPort, err)
	}
	t.Setenv("RDGWLITE_UDP_PORT", "45678")
	if s, err := loadSettings(); err != nil || s.udpPort != 45678 || s.udpListenPort != 45678 {
		t.Fatalf("UDP ports = %d, %d, err = %v", s.udpPort, s.udpListenPort, err)
	}
	t.Setenv("RDGWLITE_UDP_LISTEN_PORT", "3391")
	if s, err := loadSettings(); err != nil || s.udpPort != 45678 || s.udpListenPort != 3391 {
		t.Fatalf("UDP ports = %d, %d, err = %v", s.udpPort, s.udpListenPort, err)
	}
	t.Setenv("RDGWLITE_UDP_LISTEN_PORT", "0")
	if _, err := loadSettings(); err == nil {
		t.Fatal("enabled UDP listener accepted port zero")
	}
	t.Setenv("RDGWLITE_UDP_PORT", "65536")
	if _, err := loadSettings(); err == nil {
		t.Fatal("accepted advertised UDP port outside the uint16 range")
	}
}

// The client discovers the UDP port through RDGHTTP. The registered target's
// client-facing port differs from its authorized backend port.
func TestRDGUDPSideChannel(t *testing.T) {
	listen := func() *net.UDPConn {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	backend := listen()
	udpListener := listen()
	var backendDials atomic.Int32
	database, s := newTestStore(t)
	s.udpPort = uint16(udpListener.LocalAddr().(*net.UDPAddr).Port)
	s.idle = time.Minute
	addTestUser(t, database, testUser, unitPassword)
	for _, query := range []string{
		"INSERT INTO targets VALUES ('pc','pc.test.example',3389,'10.3.0.40:7389','10.3.0.40/32')",
		"INSERT INTO user_access VALUES ('alice','pc')",
	} {
		if _, err := database.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	g := newGateway(s, database, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	g.dial = func(ctx context.Context, network, endpoint string) (net.Conn, error) {
		if endpoint != "10.3.0.40:7389" {
			return nil, fmt.Errorf("unexpected %s endpoint %s", network, endpoint)
		}
		if network == "udp" {
			backendDials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, backend.LocalAddr().String())
		}
		client, server := net.Pipe()
		go func() { defer server.Close(); _, _ = io.Copy(server, server) }()
		return client, nil
	}
	options := startWireGateway(t, g)
	s.ca = s.cert
	certs, _, _, _, err := configureCertificates(t.Context(), s, g.log)
	if err != nil {
		t.Fatal(err)
	}
	udpDone := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	go func() { udpDone <- g.serveUDP(ctx, udpListener, certs) }()
	t.Cleanup(func() {
		cancel()
		if err := <-udpDone; err != nil {
			t.Error(err)
		}
	})

	options.mode = "websocket"
	http, err := wireConnect(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(http.close)
	response, err := http.openResponse("pc.test.example", 3389)
	if err != nil {
		t.Fatal(err)
	}
	if len(response) != 48 || !bytes.Equal(response[:12], []byte{0, 0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0}) ||
		byteOrder.Uint16(response[12:]) != s.udpPort || byteOrder.Uint16(response[14:]) != 32 {
		t.Fatalf("invalid HTTP_CHANNEL_RESPONSE fields: %x", response[:min(len(response), 16)])
	}
	var connectBody [48]byte
	put16(connectBody[:], 3389)
	put16(connectBody[2:], 32)
	put16(connectBody[4:], 1500)
	put16(connectBody[6:], 1500)
	put32(connectBody[12:], ^uint32(0))
	copy(connectBody[16:], response[16:])
	connect := udpPacket(udpConnect, connectBody[:])

	dial := func(port int, addCorrelation bool) *dtls.Conn {
		client := listen()
		var socket net.PacketConn = client
		if addCorrelation {
			socket = correlationClient{socket}
		}
		peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
		conn, err := dtls.ClientWithOptions(socket, peer, dtls.WithServerName(testHost), dtls.WithRootCAs(options.roots))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
		return conn
	}
	read := func(conn net.Conn, kind uint16) []byte {
		var buf [2048]byte
		n, err := conn.Read(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		got, payload := readUDPPacket(buf[:n])
		if got != kind {
			t.Fatalf("UDP packet type %d, want %d", got, kind)
		}
		return payload
	}
	write := func(conn net.Conn, b []byte) {
		if err := writeAll(conn, b); err != nil {
			t.Fatal(err)
		}
	}
	checkResult := func(conn net.Conn, want uint32) []byte {
		b := read(conn, udpResponse)
		if len(b) != 16 || byteOrder.Uint32(b[8:]) != want {
			t.Fatalf("UDP connect response = %x, want result %x", b, want)
		}
		return b
	}
	localPort := udpListener.LocalAddr().(*net.UDPAddr).Port
	invalid := bytes.Clone(connect)
	invalid[len(invalid)-1] ^= 1
	bad := dial(localPort, false)
	write(bad, invalid)
	checkResult(bad, udpDenied)
	if backendDials.Load() != 0 {
		t.Fatal("an invalid cookie reached the target")
	}

	client := dial(int(byteOrder.Uint16(response[12:])), true)
	fragment := func(index uint16, b []byte) []byte {
		header := []byte{0, 0, 2, 0, 0, 0}
		put16(header, index)
		put16(header[4:], uint16(len(b)))
		return udpPacket(udpFragment, append(header, b...))
	}
	last := fragment(1, connect[21:])
	first := fragment(0, connect[:21])
	for _, b := range [][]byte{last, last, first} {
		write(client, b)
	}
	got := checkResult(client, rdgSuccess)
	if byteOrder.Uint16(got) != 1386 || byteOrder.Uint16(got[2:]) != 1386 || byteOrder.Uint32(got[4:]) != ^uint32(0) {
		t.Fatalf("incorrect negotiated MTU or sequence: %x", got)
	}
	for _, b := range [][]byte{first, last} {
		write(client, b)
	}
	checkResult(client, rdgSuccess)
	if backendDials.Load() != 1 {
		t.Fatal("retry opened another upstream connection")
	}
	write(client, udpPacket(udpData, []byte("client datagram")))
	_ = backend.SetDeadline(time.Now().Add(3 * time.Second))
	var datagram [64]byte
	n, from, err := backend.ReadFromUDP(datagram[:])
	if err != nil || string(datagram[:n]) != "client datagram" {
		t.Fatalf("target got %q, err = %v", datagram[:n], err)
	}
	if _, err := backend.WriteToUDP([]byte("target datagram"), from); err != nil {
		t.Fatal(err)
	}
	if b := read(client, udpData); string(b) != "target datagram" {
		t.Fatalf("client got %q", b)
	}
	if err := http.echo([]byte("main channel stays open")); err != nil {
		t.Fatal(err)
	}

	legacy := dial(localPort, false)
	legacyRequest := bytes.Clone(connect)
	const clientSequence = 0x74bf1702
	const targetSequence = 0x36d18c51
	put32(legacyRequest[16:], clientSequence)
	put32(legacyRequest[12:], 1)
	write(legacy, legacyRequest)
	n, from, err = backend.ReadFromUDP(datagram[:])
	if err != nil || n != 16 || byteOrder.Uint16(datagram[6:]) != 0x0201 ||
		byteOrder.Uint32(datagram[8:]) != clientSequence {
		t.Fatalf("target got invalid legacy SYN: %x, err = %v", datagram[:n], err)
	}
	var synACK [16]byte
	put32(synACK[:], clientSequence)
	put16(synACK[4:], 64)
	put16(synACK[6:], 0x0005)
	put32(synACK[8:], targetSequence)
	put16(synACK[12:], 1232)
	put16(synACK[14:], 1200)
	if _, err := backend.WriteToUDP(synACK[:], from); err != nil {
		t.Fatal(err)
	}
	got = checkResult(legacy, rdgSuccess)
	if byteOrder.Uint16(got) != 1232 || byteOrder.Uint16(got[2:]) != 1200 || byteOrder.Uint32(got[4:]) != targetSequence {
		t.Fatalf("invalid legacy UDP connect response: %x", got)
	}
	excess := dial(localPort, false)
	write(excess, connect)
	checkResult(excess, udpDenied)
	if backendDials.Load() != 2 {
		t.Fatal("excess UDP side channel reached the target")
	}

	if _, err := http.exchange(rdgClose, rdgCloseResponse, []byte{0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	read(client, udpDisconnect)
	read(legacy, udpDisconnect)
	stale := dial(localPort, false)
	write(stale, connect)
	checkResult(stale, udpDenied)
}

type correlationClient struct{ net.PacketConn }

func (c correlationClient) WriteTo(b []byte, addr net.Addr) (int, error) {
	if !isDTLSClientHello(b) {
		return c.PacketConn.WriteTo(b, addr)
	}
	var trailer [26]byte
	put16(trailer[4:], 0x1daa)
	put16(trailer[22:], 0xaa1d)
	put16(trailer[24:], 26)
	if _, err := c.PacketConn.WriteTo(append(bytes.Clone(b), trailer[:]...), addr); err != nil {
		return 0, err
	}
	return len(b), nil
}
