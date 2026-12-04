package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/google/uuid"
)

type serviceStatus struct {
	Live        bool              `json:"live"`
	Ready       bool              `json:"ready"`
	Draining    bool              `json:"draining"`
	Active      int               `json:"active"`
	TargetMode  string            `json:"target_mode"`
	UDPPort     uint16            `json:"udp_port"`
	Certificate certificateHealth `json:"certificate"`
}

type controlChange struct {
	ID    string `json:"id,omitempty"`
	User  string `json:"user,omitempty"`
	Drain bool   `json:"drain,omitempty"`
}

func service(ctx context.Context, s settings, database *store, log *slog.Logger) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	g := newGateway(s, database, log)
	certs, tlsConfig, acmeHandler, warm, err := configureCertificates(ctx, s, log)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", s.listen)
	if err != nil {
		return err
	}
	defer l.Close()
	var udpConn *net.UDPConn
	if s.udpPort != 0 {
		host, _, _ := net.SplitHostPort(s.listen)
		address, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, fmt.Sprint(s.udpListenPort)))
		if err != nil {
			return fmt.Errorf("resolve UDP listener: %w", err)
		}
		udpConn, err = net.ListenUDP("udp", address)
		if err != nil {
			return fmt.Errorf("open UDP listener: %w", err)
		}
		defer udpConn.Close()
	}
	control, err := openControl(s.controlPath())
	if err != nil {
		return err
	}
	defer control.Close()
	var httpListener net.Listener
	if acmeHandler != nil {
		httpListener, err = net.Listen("tcp", s.httpListen)
		if err != nil {
			return err
		}
		defer httpListener.Close()
	}

	// mstsc can take about 21 seconds after TLS to send its first RDG request.
	gwServer := &http.Server{Handler: g, TLSConfig: tlsConfig, ConnContext: tlsPeer,
		ReadHeaderTimeout: 35 * time.Second, IdleTimeout: setupTimeout, MaxHeaderBytes: 16 << 10,
		WriteTimeout: 15 * time.Second, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		Protocols: &http.Protocols{}}
	gwServer.Protocols.SetHTTP1(true)
	admin := &http.Server{Handler: g.controlHandler(certs), ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 3 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: time.Second,
		MaxHeaderBytes: 4096}
	servers := []*http.Server{gwServer, admin}
	errs := make(chan error, 4)
	if udpConn != nil {
		udpDone := make(chan struct{})
		go func() {
			defer close(udpDone)
			errs <- g.serveUDP(ctx, udpConn, certs)
		}()
		defer func() {
			cancel()
			<-udpDone
		}()
	}
	go func() { errs <- admin.Serve(control) }()
	if httpListener != nil {
		challenges := &http.Server{Handler: acmeHandler, ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout: 8 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 10 * time.Second,
			MaxHeaderBytes: 8192}
		servers = append(servers, challenges)
		go func() { errs <- challenges.Serve(boundedListener{httpListener, make(chan struct{}, 32)}) }()
	}
	go func() { errs <- gwServer.ServeTLS(boundedListener{l, make(chan struct{}, s.maxClients)}, "", "") }()
	if warm != nil {
		if done := warm(); done != nil {
			defer func() {
				cancel()
				<-done
			}()
		}
	}
	log.Info("gateway_started", "event", "gateway_started", "domain", s.host, "tls", s.mode,
		"channel_binding_required", s.requireCBT, "udp_port", s.udpPort)
	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	for _, active := range g.setDrain(true) {
		active.stop("shutdown")
	}
	for _, server := range servers {
		_ = server.Close()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func openControl(path string) (net.Listener, error) {
	listener, err := net.Listen("unix", path)
	if errors.Is(err, syscall.EADDRINUSE) {
		c, probe := net.DialTimeout("unix", path, time.Second)
		if probe == nil {
			c.Close()
			return nil, errors.New("gateway is already running")
		}
		if info, statErr := os.Lstat(path); statErr == nil &&
			info.Mode()&os.ModeSocket != 0 && errors.Is(probe, syscall.ECONNREFUSED) {
			if err := os.Remove(path); err != nil {
				return nil, err
			}
			listener, err = net.Listen("unix", path)
		}
	}
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

func (g *gateway) setDrain(draining bool) []*session {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.draining = draining
	result := make([]*session, 0, len(g.sessions))
	for _, entry := range g.sessions {
		result = append(result, entry)
	}
	return result
}

func (g *gateway) selectSessions(id, user string) []*session {
	g.mu.Lock()
	defer g.mu.Unlock()
	result := make([]*session, 0, len(g.sessions))
	for _, s := range g.sessions {
		if (id == "" && user == "") || s.id == id || s.user == user {
			result = append(result, s)
		}
	}
	return result
}

func (g *gateway) controlHandler(c *certificates) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		draining, total := g.draining, len(g.sessions)
		g.mu.Unlock()
		cert := c.status()
		ready := cert.Ready && !draining && g.store.db.PingContext(r.Context()) == nil
		jsonReply(w, serviceStatus{Live: true, Ready: ready, Draining: draining, Active: total,
			TargetMode: g.settings.targetMode(), UDPPort: g.settings.udpPort, Certificate: cert})
	})
	mux.HandleFunc("GET /sessions", func(w http.ResponseWriter, _ *http.Request) {
		active := g.selectSessions("", "")
		result := make([]sessionView, 0, len(active))
		for _, s := range active {
			s.mu.Lock()
			result = append(result, sessionView{s.id, s.user, s.source, s.kind, s.resource, s.created.UTC()})
			s.mu.Unlock()
		}
		slices.SortFunc(result, func(a, b sessionView) int { return a.Created.Compare(b.Created) })
		jsonReply(w, result)
	})
	mux.HandleFunc("POST /terminate", func(w http.ResponseWriter, r *http.Request) {
		var change controlChange
		if !decodeChange(w, r, &change) {
			return
		}
		if (change.ID == "") == (change.User == "") {
			http.Error(w, "specify one ID or user", http.StatusBadRequest)
			return
		}
		active := g.selectSessions(change.ID, change.User)
		for _, s := range active {
			s.stop("admin_terminated")
		}
		jsonReply(w, map[string]int{"terminated": len(active)})
	})
	mux.HandleFunc("POST /drain", func(w http.ResponseWriter, r *http.Request) {
		var change controlChange
		if decodeChange(w, r, &change) {
			active := g.setDrain(change.Drain)
			jsonReply(w, map[string]any{"draining": change.Drain, "active": len(active)})
		}
	})
	return mux
}

func jsonReply(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func decodeChange(w http.ResponseWriter, r *http.Request, change *controlChange) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(change); err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid control request", http.StatusBadRequest)
		return false
	}
	return true
}

func verifyGateway(ctx context.Context, s settings) error {
	roots, err := rootsFor(s.ca)
	if err != nil {
		return err
	}
	address, port, _ := net.SplitHostPort(s.listen)
	switch address {
	case "", "0.0.0.0":
		address = "127.0.0.1"
	case "::":
		address = "::1"
	}
	dial := tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second},
		Config: &tls.Config{ServerName: s.host, RootCAs: roots, MinVersion: tls.VersionTLS12}}
	conn, err := dial.DialContext(ctx, "tcp", net.JoinHostPort(address, port))
	if err != nil {
		return err
	}
	defer conn.Close()
	tr := &http.Transport{
		DialTLSContext:    func(context.Context, string, string) (net.Conn, error) { return conn, nil },
		DisableKeepAlives: true,
	}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, rdgOut, "https://"+s.host+"/remoteDesktopGateway/", nil)
	if err != nil {
		return err
	}
	req.Header.Set("RDG-Connection-Id", uuid.NewString())
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized || !headerToken(res.Header, "WWW-Authenticate", "NTLM") {
		return fmt.Errorf("unexpected RDGHTTP authentication response: %s", res.Status)
	}
	return nil
}
