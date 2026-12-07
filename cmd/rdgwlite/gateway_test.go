package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
)

const testHost = "rdgw.test.example"
const testUser = "alice"
const unitPassword = "test-only credential"

type testClient struct {
	rd                 io.Reader
	wr                 func([]byte) error
	close              func()
	deadline           func(time.Time)
	guid               string
	idleTimeoutMinutes uint32
}

type wireOptions struct {
	endpoint                        string
	roots                           *x509.CertPool
	mode                            string
	user, password                  string
	omitBinding, badBinding, badMIC bool
	owner, ownerPassword            string
}

func makeType1() []byte {
	type1 := make([]byte, 32)
	copy(type1, ntSignature)
	put32(type1[8:], 1)
	put32(type1[12:], ntUnicode|ntLM|ntESS|ntRequest|nt128|nt56)
	return type1
}

func makeType3(type1, type2 []byte, user, password string, binding []byte, badMIC bool) []byte {
	name := utf16LE(user)
	ts := byteOrder.Uint32(type2[44:])
	info := type2[ts : int(ts)+int(byteOrder.Uint16(type2[40:]))-4]
	blob := []byte{1, 1, 0, 0, 0, 0, 0, 0}
	attributes, _ := ntAttributes(type2[ts:])
	blob = append(blob, attributes[7]...)
	blob = append(blob, []byte{1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0}...)
	blob = append(blob, info...)
	blob = avPair(blob, 6, []byte{2, 0, 0, 0})
	if binding != nil {
		blob = avPair(blob, 10, binding)
	}
	blob = avPair(blob, 0, nil)
	blob = append(blob, 0, 0, 0, 0)
	responseKey := ntMAC(ntPasswordHash(password), utf16LE(strings.ToUpper(user)))
	proof := ntMAC(responseKey, type2[24:32], blob)
	type3 := make([]byte, 80)
	copy(type3, ntSignature)
	put32(type3[8:], 3)
	put32(type3[60:], byteOrder.Uint32(type2[20:]))
	securityBuffer(type3[20:], len(proof)+len(blob), len(type3))
	securityBuffer(type3[36:], len(name), len(type3)+len(proof)+len(blob))
	type3 = append(type3, proof...)
	type3 = append(type3, blob...)
	type3 = append(type3, name...)
	copy(type3[64:], ntMAC(ntMAC(responseKey, proof), type1, type2, type3))
	if badMIC {
		type3[64] ^= 1
	}
	return type3
}

func readHeader(r *bufio.Reader, method string) (*http.Response, error) {
	return http.ReadResponse(r, &http.Request{Method: method})
}

func wireConnect(o wireOptions) (*testClient, error) {
	id := uuid.NewString()
	upgrade := o.mode == "websocket"
	out, r, err := wireAuthenticate(o, rdgOut, id, upgrade)
	if err != nil {
		return nil, err
	}
	if upgrade {
		return &testClient{
			rd:       &frameReader{r: r},
			wr:       func(b []byte) error { return writeClientFrame(out, b) },
			deadline: func(t time.Time) { _ = out.SetDeadline(t) },
			close:    func() { out.Close() }, guid: id,
		}, nil
	}
	if _, err = io.CopyN(io.Discard, r, 10); err != nil {
		out.Close()
		return nil, err
	}
	if o.owner != "" {
		o.user, o.password = o.owner, o.ownerPassword
	}
	in, _, err := wireAuthenticate(o, rdgIn, id, false)
	if err != nil {
		out.Close()
		return nil, err
	}
	_, err = fmt.Fprintf(in, "%s /remoteDesktopGateway/ HTTP/1.1\r\nHost: %s\r\nRdg-Connection-Id: %s\r\nTransfer-Encoding: chunked\r\n\r\n", rdgIn, testHost, id)
	if err != nil {
		in.Close()
		out.Close()
		return nil, err
	}
	return &testClient{
		rd: r, wr: func(b []byte) error {
			chunk := fmt.Appendf(nil, "%x\r\n", len(b))
			chunk = append(chunk, b...)
			chunk = append(chunk, '\r', '\n')
			return writeAll(in, chunk)
		},
		close: func() { in.Close(); out.Close() }, guid: id,
		deadline: func(t time.Time) { _ = in.SetDeadline(t); _ = out.SetDeadline(t) },
	}, nil
}

func wireAuthenticate(o wireOptions, method, id string, upgrade bool) (*tls.Conn, *bufio.Reader, error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", o.endpoint, &tls.Config{
		RootCAs: o.roots, ServerName: testHost, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		return nil, nil, err
	}
	failed := true
	defer func() {
		if failed {
			c.Close()
		}
	}()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	r := bufio.NewReader(c)
	var option string
	if upgrade {
		key := make([]byte, 16)
		if _, err = rand.Read(key); err != nil {
			return nil, nil, err
		}
		option = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + base64.StdEncoding.EncodeToString(key) + "\r\n"
	}
	send := func(auth []byte) (*http.Response, error) {
		_, err := fmt.Fprintf(c, "%s /remoteDesktopGateway/ HTTP/1.1\r\nHost: %s\r\nRdg-Connection-Id: %s\r\nContent-Length: 0\r\n%sAuthorization: NTLM %s\r\n\r\n",
			method, testHost, id, option, base64.StdEncoding.EncodeToString(auth))
		if err != nil {
			return nil, err
		}
		return readHeader(r, method)
	}
	type1 := makeType1()
	reply, err := send(type1)
	if err != nil {
		return nil, nil, err
	}
	reply.Body.Close()
	auth := strings.TrimPrefix(reply.Header.Get("WWW-Authenticate"), "NTLM ")
	challenge, err := base64.StdEncoding.DecodeString(auth)
	if reply.StatusCode != 401 || err != nil || !ntType(challenge, 2) {
		return nil, nil, fmt.Errorf("expected NTLM challenge, got HTTP %d", reply.StatusCode)
	}
	binding := certificateBinding(c.ConnectionState().PeerCertificates[0])
	if o.omitBinding {
		binding = nil
	}
	if o.badBinding {
		binding[0] ^= 0xff
	}
	reply, err = send(makeType3(type1, challenge, o.user, o.password, binding, o.badMIC))
	if err != nil {
		return nil, nil, err
	}
	if (!upgrade && reply.StatusCode != 200) || (upgrade && reply.StatusCode != 101) {
		reply.Body.Close()
		return nil, nil, fmt.Errorf("authentication or channel setup returned HTTP %d", reply.StatusCode)
	}
	c.SetDeadline(time.Time{})
	failed = false
	return c, r, nil
}

// A minimal binary-frame client lets the test exercise NTLM and Upgrade on the same TLS connection.
func writeClientFrame(conn io.Writer, b []byte) error {
	if len(b) > 65535 {
		return fmt.Errorf("test frame too large")
	}
	var frame []byte
	if len(b) < 126 {
		frame = []byte{0x82, 0x80 | byte(len(b))}
	} else {
		frame = []byte{0x82, 0xfe, byte(len(b) >> 8), byte(len(b))}
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	frame = append(frame, mask[:]...)
	for i, n := range b {
		frame = append(frame, n^mask[i%4])
	}
	return writeAll(conn, frame)
}

type frameReader struct {
	r *bufio.Reader
	n int
}

func (f *frameReader) Read(p []byte) (int, error) {
	if f.n == 0 {
		head := [4]byte{}
		if _, err := io.ReadFull(f.r, head[:2]); err != nil {
			return 0, err
		}
		if head[0] == 0x88 {
			return 0, io.EOF
		}
		if head[0] != 0x82 || head[1]&0x80 != 0 || head[1] == 127 {
			return 0, fmt.Errorf("unexpected frame header %x", head[:2])
		}
		f.n = int(head[1])
		if f.n == 126 {
			if _, err := io.ReadFull(f.r, head[2:]); err != nil {
				return 0, err
			}
			f.n = int(head[2])<<8 | int(head[3])
		}
	}
	n, err := f.r.Read(p[:min(len(p), f.n)])
	f.n -= n
	return n, err
}

func (c *testClient) exchange(kind, response uint16, payload []byte) ([]byte, error) {
	if err := c.wr(packet(kind, payload)); err != nil {
		return nil, err
	}
	return readWire(c.rd, response)
}

func readWire(r io.Reader, response uint16) ([]byte, error) {
	header := make([]byte, 8)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	n := byteOrder.Uint32(header[4:])
	if byteOrder.Uint16(header) != response || n < 8 || n > 65545 {
		return nil, fmt.Errorf("unexpected RDG packet header: %x", header)
	}
	out := make([]byte, n-8)
	_, err := io.ReadFull(r, out)
	return out, err
}

func (c *testClient) open(alias string, port uint16) (uint32, error) {
	reply, err := c.openResponse(alias, port)
	if err != nil {
		return 0, err
	}
	if len(reply) < 4 {
		return 0, fmt.Errorf("short channel response")
	}
	return byteOrder.Uint32(reply), nil
}

func (c *testClient) openResponse(alias string, port uint16) ([]byte, error) {
	c.deadline(time.Now().Add(10 * time.Second))
	hello := packet(rdgHandshake, []byte{1, 0, 0, 0, 0, 0})
	// The gateway must handle packets that cross chunks or WebSocket messages.
	if err := c.wr(hello[:4]); err != nil {
		return nil, err
	}
	if err := c.wr(hello[4:]); err != nil {
		return nil, err
	}
	if _, err := readWire(c.rd, rdgHandshakeResponse); err != nil {
		return nil, err
	}
	if _, err := c.exchange(rdgTunnel, rdgTunnelResponse, []byte{2, 0, 0, 0, 0, 0, 0, 0}); err != nil {
		return nil, err
	}
	client := utf16LE("test-client\x00")
	auth := byteOrder.AppendUint16([]byte{0, 0}, uint16(len(client)))
	authResponse, err := c.exchange(rdgTunnelAuth, rdgTunnelAuthResponse, append(auth, client...))
	if err != nil {
		return nil, err
	}
	if len(authResponse) != 16 || byteOrder.Uint32(authResponse) != 0 || byteOrder.Uint16(authResponse[4:]) != 3 {
		return nil, fmt.Errorf("invalid tunnel authorization response: %x", authResponse)
	}
	if flags := byteOrder.Uint32(authResponse[8:]); flags != 0 {
		return nil, fmt.Errorf("gateway overrides client device redirection (flags %#x)", flags)
	}
	c.idleTimeoutMinutes = byteOrder.Uint32(authResponse[12:])
	body := []byte{1, 0, 0, 0, 3, 0}
	put16(body[2:], port)
	name := utf16LE(alias + "\x00")
	body = byteOrder.AppendUint16(body, uint16(len(name)))
	return c.exchange(rdgChannel, rdgChannelResponse, append(body, name...))
}

func (c *testClient) echo(payload []byte) error {
	c.deadline(time.Now().Add(5 * time.Second))
	msg := byteOrder.AppendUint16(nil, uint16(len(payload)))
	if err := c.wr(packet(rdgData, append(msg, payload...))); err != nil {
		return err
	}
	var received []byte
	for len(received) < len(payload) {
		response, err := readWire(c.rd, rdgData)
		if err != nil {
			return err
		}
		if len(response) < 3 || int(byteOrder.Uint16(response)) != len(response)-2 {
			return fmt.Errorf("invalid data frame")
		}
		received = append(received, response[2:]...)
	}
	if !bytes.Equal(received, payload) {
		return fmt.Errorf("interrupted or corrupted payload")
	}
	return nil
}

func testCert(t *testing.T, s settings, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: []string{s.host},
		Subject: pkix.Name{CommonName: s.host}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(48 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(cert)
	for path, value := range map[string][]byte{s.cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		s.certKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})} {
		if err := os.WriteFile(path, value, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func newTestStore(t *testing.T) (*store, settings) {
	t.Helper()
	dir := t.TempDir()
	s := settings{state: dir, key: filepath.Join(dir, "credential.key"), host: testHost,
		listen: "127.0.0.1:8443", mode: "files", cert: filepath.Join(dir, "tls.pem"),
		certKey: filepath.Join(dir, "tls.key"), idle: 3 * time.Second, maxSessions: 8, perUser: 4,
		maxClients: 64, requireCBT: true}
	if err := createKey(s.key); err != nil {
		t.Fatal(err)
	}
	database, err := openStore(t.Context(), dir, s.key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.db.Close() })
	return database, s
}

func addTestUser(t *testing.T, db *store, name, password string) {
	t.Helper()
	value, err := db.seal(name, ntPasswordHash(password))
	if err != nil {
		t.Fatal(err)
	}
	if err = db.change(t.Context(), "INSERT INTO users VALUES(?,?,1)", name, value); err != nil {
		t.Fatal(err)
	}
}

func TestProtectedTransports(t *testing.T) {
	database, s := newTestStore(t)
	s.idle = 0
	addTestUser(t, database, testUser, unitPassword)
	addTestUser(t, database, "bob", unitPassword)
	for _, query := range []string{
		"INSERT INTO targets VALUES ('pc','pc.test.example',3389,'10.3.0.40:3391','10.3.0.0/24')",
		"INSERT INTO groups VALUES ('operators')",
		"INSERT INTO members VALUES ('operators','alice')",
		"INSERT INTO group_access VALUES ('operators','pc')",
	} {
		if _, err := database.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))
	g := newGateway(s, database, log)
	var dialCount atomic.Int32
	g.dial = func(_ context.Context, network, endpoint string) (net.Conn, error) {
		dialCount.Add(1)
		if network != "tcp" || endpoint != "10.3.0.40:3391" {
			return nil, fmt.Errorf("unexpected endpoint %s", endpoint)
		}
		left, right := net.Pipe()
		go func() { defer right.Close(); io.Copy(right, right) }()
		return left, nil
	}
	options := startWireGateway(t, g)
	for _, variant := range []struct {
		name   string
		modify func(*wireOptions)
	}{
		{"wrong password", func(o *wireOptions) { o.password = "wrong" }},
		{"wrong mic", func(o *wireOptions) { o.badMIC = true }},
		{"wrong channel binding", func(o *wireOptions) { o.badBinding = true }},
		{"missing channel binding", func(o *wireOptions) { o.omitBinding = true }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			opts := options
			variant.modify(&opts)
			if client, err := wireConnect(opts); err == nil {
				client.close()
				t.Fatal("unexpected successful authentication")
			}
		})
	}
	var failures int
	if err := database.db.QueryRow("SELECT failures FROM login_failures WHERE username=?", testUser).Scan(&failures); err != nil || failures != 1 {
		t.Fatalf("expected only the incorrect password to count: failures=%d err=%v", failures, err)
	}
	t.Run("different IN identity", func(t *testing.T) {
		opts := options
		opts.owner, opts.ownerPassword = "bob", unitPassword
		if client, err := wireConnect(opts); err == nil {
			client.close()
			t.Fatal("different IN identity was accepted")
		}
	})
	for _, transport := range []string{"dual_http", "websocket"} {
		t.Run(transport, func(t *testing.T) {
			opts := options
			opts.mode = transport
			c, err := wireConnect(opts)
			if err != nil {
				t.Fatal(err)
			}
			defer c.close()
			result, err := c.open("PC.TEST.EXAMPLE.", 0)
			if err != nil || result != rdgSuccess {
				t.Fatalf("open returned %x: %v", result, err)
			}
			if c.idleTimeoutMinutes != 0 {
				t.Fatalf("disabled idle timeout advertised %d minutes", c.idleTimeoutMinutes)
			}
			if err := c.echo([]byte("bytes from the authorized target")); err != nil {
				t.Fatal(err)
			}
			if g.lookup(c.guid) == nil {
				t.Fatal("session not listed")
			}
			if _, err := c.exchange(rdgClose, rdgCloseResponse, []byte{0, 0, 0, 0}); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, request := range []struct {
		name string
		port uint16
		user string
	}{
		{"missing.test.example", 3389, testUser}, {"pc.test.example", 3391, testUser}, {"pc.test.example", 3389, "bob"},
	} {
		opts := options
		opts.user = request.user
		c, err := wireConnect(opts)
		if err != nil {
			t.Fatal(err)
		}
		result, err := c.open(request.name, request.port)
		c.close()
		if err != nil || result != rdgAccessDenied {
			t.Fatalf("unauthorized channel returned %x: %v", result, err)
		}
	}
	if count := dialCount.Load(); count != 2 {
		t.Fatalf("expected exactly 2 target dials, got %d", count)
	}
	t.Run("account lockout across transports", func(t *testing.T) {
		opts := options
		for i := range passwordFailureLimit {
			opts.mode = "websocket"
			if i%2 == 0 {
				opts.mode = "dual_http"
			}
			opts.password = "wrong"
			expectDenied(t, opts)
		}
		expectDenied(t, options)
		opts.user, opts.password = "bob", unitPassword
		client, err := wireConnect(opts)
		if err != nil {
			t.Fatalf("another account was affected: %v", err)
		}
		client.close()
		if err := usersCommand(t.Context(), database, []string{"unlock", testUser}); err != nil {
			t.Fatal(err)
		}
		client, err = wireConnect(options)
		if err != nil {
			t.Fatalf("unlocked account could not authenticate: %v", err)
		}
		client.close()
	})
	if err := database.change(t.Context(), "UPDATE users SET enabled=0 WHERE username=?", testUser); err != nil {
		t.Fatal(err)
	}
	if c, err := wireConnect(options); err == nil {
		c.close()
		t.Fatal("disabled user connected")
	}
}

func startWireGateway(t *testing.T, g *gateway) wireOptions {
	t.Helper()
	s := g.settings
	roots := x509.NewCertPool()
	testCert(t, s, roots)
	s.ca = s.cert
	_, conf, _, _, err := configureCertificates(t.Context(), s, g.log)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpServer := &http.Server{Handler: g, ConnContext: tlsPeer, TLSConfig: conf, ReadHeaderTimeout: time.Second}
	go httpServer.ServeTLS(boundedListener{listener, make(chan struct{}, s.maxClients)}, "", "")
	t.Cleanup(func() {
		for _, entry := range g.setDrain(true) {
			entry.stop("test_end")
		}
		httpServer.Close()
	})
	return wireOptions{endpoint: listener.Addr().String(), roots: roots, user: testUser, password: unitPassword}
}

func TestDirectRDPTargets(t *testing.T) {
	database, s := newTestStore(t)
	addTestUser(t, database, testUser, unitPassword)
	if _, err := database.db.Exec("INSERT INTO targets VALUES ('pc','alias.test.example',3389,'10.3.0.40:3391','10.3.0.40/32')"); err != nil {
		t.Fatal(err)
	}
	s.directTargets = true
	g := newGateway(s, database, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	g.resolver = fakeResolver{netip.MustParseAddr("192.168.20.25")}
	request := []byte{3, 0, 0, 11, 6, 0xe0, 0, 0, 0, 0, 0}
	confirm := []byte{3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 0, 0}
	dials := make(chan string, 8)
	g.dial = func(_ context.Context, _, endpoint string) (net.Conn, error) {
		dials <- endpoint
		left, right := net.Pipe()
		go func() {
			defer right.Close()
			body := make([]byte, len(request))
			if _, err := io.ReadFull(right, body); err != nil || !bytes.Equal(body, request) {
				return
			}
			if _, err := right.Write(confirm); err == nil {
				_, _ = io.Copy(right, right)
			}
		}()
		return left, nil
	}
	options := startWireGateway(t, g)
	for _, scenario := range []struct {
		host, transport, want string
		port                  uint16
	}{
		{"10.9.8.7", "dual_http", "10.9.8.7:3389", 0},
		{"workstation.test.example", "websocket", "192.168.20.25:7389", 7389},
		{"[fd00::12]", "websocket", "[fd00::12]:3389", 3389},
		{"alias.test.example", "dual_http", "10.3.0.40:3391", 3389},
	} {
		t.Run(scenario.host, func(t *testing.T) {
			options.mode = scenario.transport
			c, err := wireConnect(options)
			if err != nil {
				t.Fatal(err)
			}
			defer c.close()
			if result, err := c.open(scenario.host, scenario.port); err != nil || result != rdgSuccess {
				t.Fatalf("open returned %x: %v", result, err)
			}
			if got := <-dials; got != scenario.want {
				t.Fatalf("dialed %s, want %s", got, scenario.want)
			}
			for _, fragment := range [][]byte{request[:3], request[3:8], request[8:]} {
				data := byteOrder.AppendUint16(nil, uint16(len(fragment)))
				if err := c.wr(packet(rdgData, append(data, fragment...))); err != nil {
					t.Fatal(err)
				}
			}
			if body, err := readWire(c.rd, rdgData); err != nil || len(body) < 2 || !bytes.Equal(body[2:], confirm) {
				t.Fatalf("RDP confirmation failed: %x %v", body, err)
			}
			if err := c.echo([]byte("post-negotiation data")); err != nil {
				t.Fatal(err)
			}
		})
	}
	options.mode = "websocket"
	for _, host := range []string{"203.0.113.8", "127.0.0.1", "169.254.169.254", "100.100.100.200"} {
		c, err := wireConnect(options)
		if err != nil {
			t.Fatal(err)
		}
		result, err := c.open(host, 3389)
		c.close()
		if err != nil || result != rdgAccessDenied || len(dials) != 0 {
			t.Fatalf("protected destination %s returned %x: %v", host, result, err)
		}
	}
	t.Run("non-RDP data", func(t *testing.T) {
		c, err := wireConnect(options)
		if err != nil {
			t.Fatal(err)
		}
		defer c.close()
		if result, err := c.open("10.9.8.7", 3389); err != nil || result != rdgSuccess {
			t.Fatalf("open returned %x: %v", result, err)
		}
		<-dials
		if err := c.echo([]byte("not an RDP request")); err == nil {
			t.Fatal("the direct channel forwarded non-RDP data")
		}
	})
	c, err := wireConnect(options)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := database.change(t.Context(), "UPDATE users SET enabled=0 WHERE username=?", testUser); err != nil {
		t.Fatal(err)
	}
	if result, err := c.open("10.9.8.7", 3389); err != nil || result != rdgAccessDenied || len(dials) != 0 {
		t.Fatalf("disabled account's channel returned %x: %v", result, err)
	}
}

func TestDirectRDPDevice(t *testing.T) {
	address := os.Getenv("RDGWLITE_TEST_DIRECT_ADDRESS")
	if address == "" {
		t.Skip("no RDP device configured")
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	port, err := parsePort(portText)
	if err != nil {
		t.Fatal(err)
	}
	database, s := newTestStore(t)
	addTestUser(t, database, testUser, unitPassword)
	s.directTargets = true
	g := newGateway(s, database, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	client, err := wireConnect(startWireGateway(t, g))
	if err != nil {
		t.Fatal(err)
	}
	defer client.close()
	if result, err := client.open(host, port); err != nil || result != rdgSuccess {
		t.Fatalf("direct channel returned %x: %v", result, err)
	}
	request := []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 11, 0, 0, 0}
	data := byteOrder.AppendUint16(nil, uint16(len(request)))
	confirm, err := client.exchange(rdgData, rdgData, append(data, request...))
	if err != nil || len(confirm) < 13 || int(byteOrder.Uint16(confirm)) != len(confirm)-2 ||
		rdpInitiationLength(confirm[2:], 0xd0) != len(confirm)-2 {
		t.Fatalf("RDP device did not complete X.224 negotiation: %v", err)
	}
}

func expectDenied(t *testing.T, opts wireOptions) {
	t.Helper()
	client, err := wireConnect(opts)
	if err == nil {
		client.close()
		t.Fatal("unexpected successful authentication")
	}
	if !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("expected the generic authentication denial: %v", err)
	}
}

type fakeResolver []netip.Addr

func (r fakeResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r, nil
}

func TestAddressPolicy(t *testing.T) {
	for _, addr := range []string{"127.0.0.2", "169.254.169.254", "100.100.100.200", "::1", "fd00:ec2::254", "192.0.0.192", "10.20.31.2"} {
		target := target{Address: "vpn.test.example:3389", Networks: []string{"10.20.30.0/24"}}
		mixed := fakeResolver{netip.MustParseAddr("10.20.30.12"), netip.MustParseAddr(addr)}
		if _, err := target.resolve(t.Context(), mixed); err == nil {
			t.Errorf("mixed answer accepted: %s", addr)
		}
	}
}

func TestSPNEGONTLMEncoding(t *testing.T) {
	encode := func(value any) []byte {
		t.Helper()
		b, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	type1 := makeType1()
	neg := encode(spnegoInit{Mechanisms: []asn1.ObjectIdentifier{ntlmOID}, Token: type1})
	init := encode(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: neg})
	first := encode(asn1.RawValue{Class: 1, Tag: 0, IsCompound: true, Bytes: append(encode(spnegoOID), init...)})
	if token, ok := unwrapSPNEGO(first); !ok || !bytes.Equal(token, type1) {
		t.Fatal("NTLM-only SPNEGO initial token was rejected")
	}
	kerberos := asn1.ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}
	neg = encode(spnegoInit{Mechanisms: []asn1.ObjectIdentifier{kerberos, ntlmOID}, Token: type1})
	init = encode(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: neg})
	first = encode(asn1.RawValue{Class: 1, Tag: 0, IsCompound: true, Bytes: append(encode(spnegoOID), init...)})
	if _, ok := unwrapSPNEGO(first); ok {
		t.Fatal("multi-mechanism token was accepted without mechanism-list integrity")
	}
	challenge, err := newChallenge(type1, testHost, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var outer asn1.RawValue
	if rest, err := asn1.Unmarshal(wrapSPNEGO(challenge.challenge), &outer); err != nil || len(rest) != 0 {
		t.Fatalf("invalid challenge wrapper: %v", err)
	}
	var response spnegoResponse
	if rest, err := asn1.Unmarshal(outer.Bytes, &response); err != nil || len(rest) != 0 ||
		response.State != 1 || !response.Mechanism.Equal(ntlmOID) || !bytes.Equal(response.Token, challenge.challenge) {
		t.Fatalf("invalid NTLM challenge negotiation: %v", err)
	}
	bind := bytes.Repeat([]byte{0xab}, 16)
	type3 := makeType3(type1, response.Token, testUser, unitPassword, bind, false)
	payload := encode(spnegoResponse{Token: type3})
	answer := encode(asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: payload})
	if token, ok := unwrapSPNEGO(answer); !ok || !bytes.Equal(token, type3) {
		t.Fatal("NTLM-only SPNEGO authenticate token was rejected")
	}
}

func TestNTLMWithoutExplicitKeyExchange(t *testing.T) {
	type1 := makeType1()
	put32(type1[12:], byteOrder.Uint32(type1[12:])|ntSign|ntKey)
	challenge, err := newChallenge(type1, testHost, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if flags := byteOrder.Uint32(challenge.challenge[20:]); flags&(ntSign|ntKey) != ntSign {
		t.Fatalf("unexpected sign and key exchange flags: %#x", flags)
	}
	binding := []byte("test CBT digest!")
	type3 := makeType3(type1, challenge.challenge, testUser, unitPassword, binding, false)
	response, err := parseNTResponse(type3, challenge)
	if err != nil {
		t.Fatal(err)
	}
	if verifyNTResponse(challenge, type3, response, binding, true, ntPasswordHash(unitPassword)) != ntVerified {
		t.Fatal("NTLM response using the derived MIC key was rejected")
	}
	securityBuffer(type3[52:], 16, len(type3))
	type3 = append(type3, make([]byte, 16)...)
	if _, err := parseNTResponse(type3, challenge); err == nil {
		t.Fatal("unexpected encrypted random session key was accepted")
	}
}

func TestGatewayEventKeepsDetailsInAudit(t *testing.T) {
	database, settings := newTestStore(t)
	var output bytes.Buffer
	g := newGateway(settings, database, slog.New(slog.NewJSONHandler(&output, nil)))
	const id, source, resource = "connection-id", "192.0.2.18", "pc.test.example"
	g.event("authorization", id, source, testUser, resource, "allowed", 0)
	log := output.String()
	if !strings.Contains(log, id) || strings.Contains(log, source) || strings.Contains(log, testUser) || strings.Contains(log, resource) {
		t.Fatalf("unexpected operational log: %s", log)
	}
	events, _, err := database.listAudit(t.Context(), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].ConnectionID != id || events[0].SourceIP != source ||
		events[0].Username != testUser || events[0].Resource != resource {
		t.Fatalf("missing audit details: %+v", events)
	}
}

func TestHashAndBackup(t *testing.T) {
	if got := hex.EncodeToString(ntPasswordHash("password")); got != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Fatalf("incorrect NT hash: %s", got)
	}
	database, s := newTestStore(t)
	addTestUser(t, database, testUser, unitPassword)
	restore := t.TempDir()
	dest := filepath.Join(restore, "accounts.sqlite")
	if err := database.backup(t.Context(), dest); err != nil {
		t.Fatal(err)
	}
	if err := database.backup(t.Context(), dest); err == nil {
		t.Fatal("backup overwrote existing data")
	}
	recovered, err := openStore(t.Context(), restore, s.key)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.db.Close()
	allowed, _, err := recovered.checkPassword(t.Context(), testUser, time.Now(), verifyTestPassword)
	if err != nil || !allowed {
		t.Fatalf("restore failed: %v", err)
	}
}

func TestLegacyCredentialMigration(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "credential.key")
	other := filepath.Join(dir, "wrong.key")
	for _, path := range []string{key, other} {
		if err := createKey(path); err != nil {
			t.Fatal(err)
		}
	}
	initial, err := openStore(t.Context(), dir, key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, initial.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sealed := initial.aead.Seal(nil, nonce, []byte(unitPassword), []byte("RDGWLite/1/alice"))
	tagOffset := len(sealed) - initial.aead.Overhead()
	record := append([]byte{1}, nonce...)
	record = append(record, sealed[tagOffset:]...)
	record = append(record, sealed[:tagOffset]...)
	if err := initial.db.Close(); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", filepath.Join(dir, "accounts.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`DROP TRIGGER clear_login_failures_on_password_change;
 DROP TABLE login_failures; PRAGMA user_version=0; INSERT INTO users VALUES('alice',?,0)`, record); err != nil {
		legacy.Close()
		t.Fatal(err)
	}
	legacy.Close()
	if wrong, err := openStore(t.Context(), dir, other); err == nil {
		wrong.db.Close()
		t.Fatal("wrong key migrated the database")
	}
	migrated, err := openStore(t.Context(), dir, key)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.db.Close()
	if allowed, _, err := migrated.checkPassword(t.Context(), testUser, time.Now(), verifyTestPassword); err != nil || allowed {
		t.Fatalf("disabled state did not survive migration: %v", err)
	}
	if err := migrated.change(t.Context(), "UPDATE users SET enabled=1 WHERE username=?", testUser); err != nil {
		t.Fatal(err)
	}
	allowed, _, err := migrated.checkPassword(t.Context(), testUser, time.Now(), verifyTestPassword)
	if err != nil || !allowed {
		t.Fatalf("legacy credential did not migrate: %v", err)
	}
}

func verifyTestPassword(hash []byte) ntVerification {
	if bytes.Equal(hash, ntPasswordHash(unitPassword)) {
		return ntVerified
	}
	return ntBadPassword
}

func TestSessionTimeoutAndQuota(t *testing.T) {
	s := settings{idle: 40 * time.Millisecond, maxSessions: 2, perUser: 1}
	g := newGateway(s, nil, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	entry, err := g.reserve("a", "alice", "10.1.0.1", "dual_http")
	if err != nil {
		t.Fatal(err)
	}
	defer entry.stop("test_end")
	if _, err := g.reserve("b", "alice", "10.1.0.1", "dual_http"); err == nil {
		t.Fatal("per-user quota exceeded")
	}
	idle, err := g.reserve("b", "bob", "10.1.0.2", "websocket")
	if err != nil {
		t.Fatal(err)
	}
	defer idle.stop("test_end")
	if _, err := g.reserve("c", "carol", "10.1.0.3", "dual_http"); err == nil {
		t.Fatal("global quota exceeded")
	}
	entry.created = time.Now().Add(-setupTimeout)
	idle.touch()
	go entry.watch()
	go idle.watch()
	for _, active := range []*session{entry, idle} {
		select {
		case <-active.ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("expired session was not closed")
		}
	}
}

func TestIdleTimeoutSettings(t *testing.T) {
	t.Setenv("RDGWLITE_GATEWAY", testHost)
	t.Setenv("RDGWLITE_TLS", "files")
	for _, tc := range []struct {
		raw  string
		want time.Duration
		bad  bool
	}{
		{"", 10 * time.Minute, false},
		{"0", 0, false},
		{"0m", 0, false},
		{"15m", 15 * time.Minute, false},
		{"1440m", 24 * time.Hour, false},
		{"1441m", 0, true},
		{"-1m", 0, true},
		{"500ms", 0, true},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			t.Setenv("RDGWLITE_IDLE_TIMEOUT", tc.raw)
			s, err := loadSettings()
			if tc.bad && err == nil || !tc.bad && (err != nil || s.idle != tc.want) {
				t.Fatalf("idle timeout = %v, error = %v", s.idle, err)
			}
		})
	}
}

func TestDisabledSessionIdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGateway(settings{maxSessions: 2, perUser: 2}, nil, slog.New(slog.NewJSONHandler(io.Discard, nil)))
		connected, err := g.reserve("connected", "alice", "10.1.0.1", "websocket")
		if err != nil {
			t.Fatal(err)
		}
		defer connected.stop("client_close")
		connected.touch()
		pending, err := g.reserve("pending", "alice", "10.1.0.1", "dual_http")
		if err != nil {
			t.Fatal(err)
		}
		defer pending.stop("test_end")
		go connected.watch()
		go pending.watch()
		time.Sleep(48 * time.Hour)
		synctest.Wait()
		if connected.ctx.Err() != nil || g.lookup(connected.id) == nil {
			t.Fatal("established session closed while idle timeout was disabled")
		}
		if pending.ctx.Err() == nil || g.lookup(pending.id) != nil {
			t.Fatal("incomplete connection was not reclaimed after the setup timeout")
		}
		connected.stop("client_close")
		if connected.ctx.Err() == nil || g.lookup(connected.id) != nil {
			t.Fatal("session was not reclaimed after the client disconnected")
		}
	})
}
