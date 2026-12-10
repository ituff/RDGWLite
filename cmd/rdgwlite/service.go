package main

import (
	"context"
	"crypto/sha256"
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
	Live          bool              `json:"live"`
	Ready         bool              `json:"ready"`
	SetupRequired bool              `json:"setup_required,omitempty"`
	Draining      bool              `json:"draining"`
	Active        int               `json:"active"`
	TargetMode    string            `json:"target_mode"`
	UDPPort       uint16            `json:"udp_port"`
	Certificate   certificateHealth `json:"certificate"`
}

type controlChange struct {
	ID    string `json:"id,omitempty"`
	User  string `json:"user,omitempty"`
	Drain bool   `json:"drain,omitempty"`
}

func service(ctx context.Context, base settings, database *store, log *slog.Logger) error {
	active, err := activeDeployment(ctx, database)
	if err != nil {
		return err
	}
	if base.adminListen != "" && base.localCertificate == nil {
		base.localCertificate, err = localSetupCertificate(base.state)
		if err != nil {
			return err
		}
	}
	if base.adminListen != "" {
		log.Info("local_management_certificate", "certificate_sha256",
			fmt.Sprintf("%X", sha256.Sum256(base.localCertificate.Certificate[0])))
	}
	var pending *restartForDeployment
	reverted := false
	for {
		requested := active
		if pending != nil {
			requested = &pending.config
		}
		s, err := requested.apply(base)
		if err == nil {
			err = serveGatewayOnce(ctx, s, database, log, reverted, func() error {
				if pending == nil {
					return nil
				}
				if err := saveDeployment(ctx, database, pending.config); err != nil {
					return err
				}
				pruneWebTLS(base.state, active.assetDirs(), pending.config.assetDirs())
				active, pending, reverted = requested, nil, false
				log.Info("web_deployment_applied", "domain", s.host, "tls", s.mode,
					"channel_binding_required", s.requireCBT, "udp_port", s.udpPort)
				return nil
			})
		}
		var change *restartForDeployment
		if errors.As(err, &change) {
			pending, reverted = change, false
			continue
		}
		if pending == nil {
			return err
		}
		log.Warn("web_deployment_reverted", "error", err)
		pruneWebTLS(base.state, []string{pending.staged}, active.assetDirs())
		pending, reverted = nil, true
		if ctx.Err() != nil {
			return nil
		}
	}
}

func serveGatewayOnce(ctx context.Context, s settings, database *store, log *slog.Logger, reverted bool, commit func() error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	g := newGateway(s, database, log)
	g.deploymentReverted = reverted
	if err := g.loadWebSettings(ctx); err != nil {
		return fmt.Errorf("load saved gateway settings: %w", err)
	}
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
	var webListener net.Listener
	if s.adminListen != "" {
		webListener, err = net.Listen("tcp", s.adminListen)
		if err != nil {
			return fmt.Errorf("open web management listener: %w", err)
		}
		defer webListener.Close()
	}
	if err := commit(); err != nil {
		return err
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
	errs := make(chan error, 5)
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
	var web *http.Server
	if webListener != nil {
		webTLS := tlsConfig.Clone()
		if s.localCertificate != nil {
			webTLS.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if hello.ServerName == "" || setupLocalHost(hello.ServerName) {
					return s.localCertificate, nil
				}
				return tlsConfig.GetCertificate(hello)
			}
		}
		web = managementServer(newAdminWeb(g, certs), webTLS, log)
		servers = append(servers, web)
		go func() { errs <- web.ServeTLS(boundedListener{webListener, make(chan struct{}, 32)}, "", "") }()
		log.Info("web_management_listening", "address", s.adminListen)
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
	case change := <-g.deploymentRestart:
		err = change
		if web != nil {
			shutdown, done := context.WithTimeout(ctx, 2*time.Second)
			_ = web.Shutdown(shutdown)
			done()
		}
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

func managementServer(handler http.Handler, config *tls.Config, log *slog.Logger) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Server{Handler: handler, TLSConfig: config, Protocols: protocols,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 8 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 20 * time.Second,
		MaxHeaderBytes: 8192, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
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
		jsonReply(w, g.status(r.Context(), c))
	})
	mux.HandleFunc("GET /sessions", func(w http.ResponseWriter, _ *http.Request) {
		jsonReply(w, g.sessionViews())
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

func (g *gateway) status(ctx context.Context, c *certificates) serviceStatus {
	g.mu.Lock()
	draining, total := g.draining, len(g.sessions)
	g.mu.Unlock()
	cert := c.status()
	ready := cert.Ready && !draining && g.store.db.PingContext(ctx) == nil
	return serviceStatus{Live: true, Ready: ready, Draining: draining, Active: total,
		TargetMode: g.runtimeSettings().targetMode(), UDPPort: g.settings.udpPort, Certificate: cert}
}

func (g *gateway) sessionViews() []sessionView {
	active := g.selectSessions("", "")
	result := make([]sessionView, 0, len(active))
	for _, s := range active {
		s.mu.Lock()
		result = append(result, sessionView{s.id, s.user, s.source, s.kind, s.resource, s.created.UTC()})
		s.mu.Unlock()
	}
	slices.SortFunc(result, func(a, b sessionView) int { return a.Created.Compare(b.Created) })
	return result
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
