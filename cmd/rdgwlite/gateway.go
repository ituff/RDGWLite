package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

const (
	rdgIn        = "RDG_IN_DATA"
	rdgOut       = "RDG_OUT_DATA"
	setupTimeout = 25 * time.Second
	ioTimeout    = 10 * time.Second
)

type peerKey struct{}

type peer struct {
	net.Conn
	release func()
	once    sync.Once
	binding []byte

	// net/http runs a connection's HTTP/1.1 handlers sequentially.
	challenge            *ntChallenge
	method, guid, scheme string
	user                 string
	authExpires          time.Time
}

func (p *peer) Close() error {
	p.once.Do(p.release)
	return p.Conn.Close()
}

type boundedListener struct {
	net.Listener
	slots chan struct{}
}

func (l boundedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &peer{Conn: c, release: func() { <-l.slots }}, nil
		default:
			c.Close()
		}
	}
}

type rateWindow struct {
	end   time.Time
	count int
}

type rates struct {
	mu        sync.Mutex
	entries   map[string]rateWindow
	lastSweep time.Time
}

func (r *rates) take(key string, max int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if now.Sub(r.lastSweep) >= time.Minute {
		for name, v := range r.entries {
			if !now.Before(v.end) {
				delete(r.entries, name)
			}
		}
		r.lastSweep = now
	}
	window, ok := r.entries[key]
	if !ok && len(r.entries) >= 8192 {
		return false
	}
	if !now.Before(window.end) {
		window = rateWindow{end: now.Add(time.Minute)}
	}
	if window.count >= max {
		return false
	}
	window.count++
	r.entries[key] = window
	return true
}

type gateway struct {
	settings           settings
	webSettings        atomic.Pointer[settings]
	configMu           sync.Mutex
	deploymentRestart  chan *restartForDeployment
	deploying          bool // protected by configMu
	deploymentReverted bool
	store              *store
	log                *slog.Logger
	rates              rates
	resolver           ipResolver
	dial               func(context.Context, string, string) (net.Conn, error)
	mu                 sync.Mutex
	sessions           map[string]*session // indexed by normalized RDG GUID
	udpSessions        map[udpCookie]*udpAuthorization
	perUser            map[string]int
	draining           bool
}

func newGateway(s settings, database *store, log *slog.Logger) *gateway {
	dialer := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
	return &gateway{
		settings: s, store: database, log: log,
		rates:    rates{entries: make(map[string]rateWindow)},
		resolver: net.DefaultResolver, dial: dialer.DialContext,
		sessions: make(map[string]*session), perUser: make(map[string]int),
		udpSessions:       make(map[udpCookie]*udpAuthorization),
		deploymentRestart: make(chan *restartForDeployment, 1),
	}
}

func (g *gateway) runtimeSettings() *settings {
	if current := g.webSettings.Load(); current != nil {
		return current
	}
	return &g.settings
}

func (g *gateway) event(event, id, src, user, resource, result string, duration time.Duration) {
	// Keep account, client address and target details in the local audit database.
	if g.store != nil {
		if err := g.store.recordAudit(event, id, src, user, resource, result, duration); err != nil {
			g.log.Warn("audit_write_failed", "event", event, "error", err)
		}
	}
	g.log.Info(event, "event", event, "id", id, "result", result, "duration_ms", duration.Milliseconds())
}

func sourceIP(addr string) string {
	host, _, _ := net.SplitHostPort(addr)
	return host
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if path.Clean(strings.ToLower(r.URL.Path)) != "/remotedesktopgateway" ||
		(r.Method != rdgIn && r.Method != rdgOut) || r.TLS == nil || r.ProtoMajor != 1 {
		http.NotFound(w, r)
		return
	}
	p, ok := r.Context().Value(peerKey{}).(*peer)
	if !ok {
		http.Error(w, "Connection refused", http.StatusServiceUnavailable)
		return
	}
	guid, err := uuid.Parse(r.Header.Get("Rdg-Connection-Id"))
	if err != nil || guid == uuid.Nil || len(r.Header.Values("Rdg-Connection-Id")) != 1 {
		http.Error(w, "Invalid connection ID", http.StatusBadRequest)
		return
	}
	src := sourceIP(r.RemoteAddr)
	chunked := len(r.TransferEncoding) == 1 && r.TransferEncoding[0] == "chunked"
	if r.ContentLength > 0 || (chunked && r.Method != rdgIn) {
		w.Header().Set("Connection", "close")
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	if chunked && (p.user == "" || p.guid != guid.String() || p.method != rdgIn) {
		w.Header().Set("Connection", "close")
		http.Error(w, "Authenticate the IN channel first", http.StatusUnauthorized)
		return
	}
	user, final := g.authenticate(w, r, p, guid.String(), src)
	if user == "" {
		return
	}
	if r.Method == rdgIn {
		g.handleIn(w, r, guid.String(), user, src, chunked, final)
		return
	}
	g.handleOut(w, r, guid.String(), user, src, final)
}

func authRequired(w http.ResponseWriter, negotiate bool) {
	w.Header().Add("WWW-Authenticate", "NTLM")
	if negotiate {
		w.Header().Add("WWW-Authenticate", "Negotiate")
	}
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusUnauthorized)
}

func (g *gateway) authenticate(w http.ResponseWriter, r *http.Request, p *peer, guid, src string) (string, string) {
	now := time.Now()
	if p.user != "" {
		if p.method == r.Method && p.guid == guid && now.Before(p.authExpires) {
			return p.user, ""
		}
		w.Header().Set("Connection", "close")
		authRequired(w, false)
		return "", ""
	}
	raw := r.Header.Get("Authorization")
	if raw == "" {
		authRequired(w, true)
		return "", ""
	}
	if len(raw) > 16000 || !g.rates.take("source:"+src, 600) {
		http.Error(w, "Authentication rate exceeded", http.StatusTooManyRequests)
		return "", ""
	}
	prefix, token, ok := strings.Cut(raw, " ")
	if !ok || len(r.Header.Values("Authorization")) != 1 {
		authRequired(w, false)
		return "", ""
	}
	var scheme string
	switch strings.ToLower(prefix) {
	case "ntlm":
		scheme = "ntlm"
	case "negotiate":
		scheme = "negotiate"
	default:
		authRequired(w, false)
		return "", ""
	}
	message, err := base64.StdEncoding.Strict().DecodeString(token)
	if err != nil {
		authRequired(w, false)
		return "", ""
	}
	wrapped := scheme == "negotiate" && !ntType(message, 1) && !ntType(message, 3)
	if wrapped {
		message, ok = unwrapSPNEGO(message)
		if !ok {
			p.challenge = nil
			authRequired(w, false)
			return "", ""
		}
		scheme = "spnego"
	}
	if ntType(message, 1) {
		p.challenge, err = newChallenge(message, g.settings.host, now)
		if err != nil {
			authRequired(w, false)
			return "", ""
		}
		p.method, p.guid, p.scheme = r.Method, guid, scheme
		reply := p.challenge.challenge
		header := "NTLM "
		if scheme == "spnego" {
			reply = wrapSPNEGO(reply)
		}
		if scheme != "ntlm" {
			header = "Negotiate "
		}
		w.Header().Set("WWW-Authenticate", header+base64.StdEncoding.EncodeToString(reply))
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusUnauthorized)
		return "", ""
	}

	challenge := p.challenge
	p.challenge = nil
	var response ntResponse
	if challenge != nil && p.method == r.Method && p.guid == guid && p.scheme == scheme {
		response, err = parseNTResponse(message, challenge)
		if err == nil && g.rates.take("account:"+response.username, 160) {
			allowed, lockedUntil, err := g.store.checkPassword(r.Context(), response.username, now, func(hash []byte) ntVerification {
				return verifyNTResponse(challenge, message, response, p.binding, g.settings.requireCBT, hash)
			})
			if err != nil {
				g.log.Warn("password_check_error", "event", "password_check_error", "error", err)
			}
			if !lockedUntil.IsZero() {
				g.log.Warn("account_locked", "event", "account_locked", "id", guid, "locked_until", lockedUntil)
				g.event("account_locked", guid, src, response.username, "", lockedUntil.UTC().Format(time.RFC3339), 0)
			}
			if allowed {
				p.user, p.authExpires = response.username, now.Add(setupTimeout)
				g.event("authentication", guid, src, p.user, "", "allowed:"+scheme, 0)
				final := ""
				if scheme == "spnego" {
					final = "Negotiate " + base64.StdEncoding.EncodeToString(wrapSPNEGO(nil))
				}
				return p.user, final
			}
		}
	}
	g.event("authentication", guid, src, response.username, "", "denied", 0)
	authRequired(w, false)
	return "", ""
}

type session struct {
	g                      *gateway
	id, user, source, kind string
	created                time.Time
	ctx                    context.Context
	cancel                 context.CancelFunc
	mu                     sync.Mutex
	closed, attached       bool
	resource               string
	out, in, upstream      io.Closer
	lastData               atomic.Int64
	udpCookie              udpCookie // protected by g.mu
	udpReady               atomic.Bool
	idle                   time.Duration
	direct                 bool // set by the channel goroutine when it opens the target
}

type sessionView struct {
	ID        string    `json:"id"`
	User      string    `json:"user"`
	Source    string    `json:"source_ip"`
	Transport string    `json:"transport"`
	Target    string    `json:"target,omitempty"`
	Created   time.Time `json:"created"`
}

func (g *gateway) reserve(id, user, source, kind string) (*session, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.draining || len(g.sessions) >= g.settings.maxSessions || g.perUser[user] >= g.settings.perUser {
		return nil, errors.New("session limit reached")
	}
	if g.sessions[id] != nil {
		return nil, errors.New("connection ID already active")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{g: g, id: id, user: user, source: source, kind: kind,
		created: time.Now(), ctx: ctx, cancel: cancel, idle: g.runtimeSettings().idle}
	g.sessions[id] = s
	g.perUser[user]++
	return s, nil
}

func (s *session) attach(c io.Closer, slot *io.Closer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || *slot != nil {
		c.Close()
		return false
	}
	*slot = c
	return true
}

func (s *session) stop(reason string) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.cancel()
	conns := []io.Closer{s.in, s.out, s.upstream}
	resource := s.resource
	s.mu.Unlock()
	for _, c := range conns {
		if c != nil {
			c.Close()
		}
	}
	s.g.mu.Lock()
	delete(s.g.udpSessions, s.udpCookie)
	delete(s.g.sessions, s.id)
	s.g.perUser[s.user]--
	if s.g.perUser[s.user] == 0 {
		delete(s.g.perUser, s.user)
	}
	s.g.mu.Unlock()
	s.g.event("session_closed", s.id, s.source, s.user, resource, reason, time.Since(s.created))
}

func (s *session) watch() {
	idle := s.idle
	if idle == 0 {
		timer := time.NewTimer(time.Until(s.created.Add(setupTimeout)))
		defer timer.Stop()
		select {
		case <-s.ctx.Done():
		case <-timer.C:
			if s.lastData.Load() == 0 {
				s.stop("setup_timeout")
			}
		}
		return
	}
	interval := min(time.Second, idle/4)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			data := s.lastData.Load()
			if data == 0 && now.Sub(s.created) >= setupTimeout {
				s.stop("setup_timeout")
				return
			}
			if data != 0 && now.Sub(s.created)-time.Duration(data) >= idle {
				s.stop("idle_timeout")
				return
			}
		}
	}
}

func (s *session) touch() {
	s.lastData.Store(max(1, int64(time.Since(s.created))))
}

func (g *gateway) lookup(id string) *session {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sessions[id]
}

func (g *gateway) handleOut(w http.ResponseWriter, r *http.Request, id, user, src, final string) {
	upgrade := headerToken(r.Header, "Connection", "upgrade") && headerToken(r.Header, "Upgrade", "websocket")
	kind := "dual_http"
	if upgrade {
		kind = "websocket"
	}
	s, err := g.reserve(id, user, src, kind)
	if err != nil {
		http.Error(w, "Tunnel unavailable", http.StatusServiceUnavailable)
		return
	}
	go s.watch()
	if upgrade {
		if final != "" {
			w.Header().Set("WWW-Authenticate", final)
		}
		headers := w.Header().Clone()
		request := r.Clone(r.Context())
		request.Method = http.MethodGet
		u := websocket.Upgrader{HandshakeTimeout: ioTimeout}
		c, err := u.Upgrade(w, request, headers)
		if err != nil {
			s.stop("upgrade_failed")
			return
		}
		if !s.attach(c, &s.out) {
			return
		}
		c.SetReadLimit(128 << 10)
		ws := &wsReader{conn: c}
		s.process(ws, func(b []byte) error {
			c.SetWriteDeadline(time.Now().Add(ioTimeout))
			return c.WriteMessage(websocket.BinaryMessage, b)
		})
		return
	}
	c, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		s.stop("out_failed")
		return
	}
	if !s.attach(c, &s.out) {
		return
	}
	if err := replyOut(c, rw, final); err != nil {
		s.stop("out_failed")
		return
	}
	// The OUT channel is server-to-client, so a read here detects disconnects.
	// Some clients send one reaffirmation request on the same connection.
	go func() {
		defer s.stop("out_closed")
		defer c.Close()
		if b, err := rw.Reader.Peek(1); err != nil || len(b) == 0 || b[0] != 'R' {
			return
		}
		if _, err := io.CopyN(io.Discard, rw.Reader, 16<<10); err != nil {
			return
		}
	}()
}

func replyOut(c net.Conn, rw *bufio.ReadWriter, final string) error {
	c.SetWriteDeadline(time.Now().Add(ioTimeout))
	if _, err := rw.WriteString("HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n"); err != nil {
		return err
	}
	if final != "" {
		if _, err := fmt.Fprintf(rw, "WWW-Authenticate: %s\r\n", final); err != nil {
			return err
		}
	}
	var seed [10]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return err
	}
	if _, err := rw.WriteString("\r\n"); err != nil {
		return err
	}
	if _, err := rw.Write(seed[:]); err != nil {
		return err
	}
	return rw.Flush()
}

func (g *gateway) handleIn(w http.ResponseWriter, r *http.Request, id, user, src string, chunked bool, final string) {
	s := g.lookup(id)
	if s == nil || s.user != user || s.source != src || s.kind != "dual_http" {
		g.event("channel_pair", id, src, user, "", "denied", 0)
		http.Error(w, "Tunnel unavailable", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	available := s.out != nil && !s.closed && !s.attached
	if available && chunked {
		s.attached = true
	}
	out, _ := s.out.(net.Conn)
	s.mu.Unlock()
	if !available {
		http.Error(w, "Tunnel unavailable", http.StatusConflict)
		return
	}
	if !chunked {
		w.Header().Set("Content-Length", "0")
		if final != "" {
			w.Header().Set("WWW-Authenticate", final)
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	c, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		s.stop("in_failed")
		return
	}
	if !s.attach(c, &s.in) {
		return
	}
	g.event("channel_pair", id, src, user, "", "allowed", 0)
	s.process(httputil.NewChunkedReader(rw.Reader), func(b []byte) error {
		out.SetWriteDeadline(time.Now().Add(ioTimeout))
		return writeAll(out, b)
	})
}

func headerToken(headers http.Header, field, token string) bool {
	for _, line := range headers.Values(field) {
		for value := range strings.SplitSeq(line, ",") {
			if strings.EqualFold(strings.TrimSpace(value), token) {
				return true
			}
		}
	}
	return false
}

func tlsPeer(ctx context.Context, conn net.Conn) context.Context {
	if c, ok := conn.(*tls.Conn); ok {
		if p, ok := c.NetConn().(*peer); ok {
			return context.WithValue(ctx, peerKey{}, p)
		}
	}
	return ctx
}

type wsReader struct {
	conn    *websocket.Conn
	current io.Reader
}

func (w *wsReader) Read(p []byte) (int, error) {
	for {
		if w.current == nil {
			kind, r, err := w.conn.NextReader()
			if err != nil {
				return 0, err
			}
			if kind != websocket.BinaryMessage {
				return 0, errors.New("expected WebSocket binary message")
			}
			w.current = r
		}
		n, err := w.current.Read(p)
		if err == io.EOF {
			w.current = nil
			if n == 0 {
				continue
			}
			err = nil
		}
		return n, err
	}
}
