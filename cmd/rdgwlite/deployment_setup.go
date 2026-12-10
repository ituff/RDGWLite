package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type deploymentSettings struct {
	Host, HTTPSPort, UDPPort             string
	TLSMode, ACMEEnv, ACMEEmail, DNSZone string
	ACMETerms, RequireCBT, PrivateCA     bool
	Assets                               string
	MaxSessions, PerUser, MaxClients     string
	Policy                               webSettings
}

func initialDeployment() deploymentSettings {
	return deploymentSettings{
		HTTPSPort: env("HTTPS_PORT", "443"), UDPPort: "0", TLSMode: "files", ACMEEnv: "production",
		RequireCBT: true, MaxSessions: "32", PerUser: "4", MaxClients: "192",
		Policy: webSettings{TargetMode: "registered", Policy: "any", Idle: "10m"},
	}
}

func (c deploymentSettings) settings(base settings) (settings, error) {
	if c.Assets != "" && (!strings.HasPrefix(c.Assets, "setup-tls-") || c.Assets != filepath.Base(c.Assets)) {
		return settings{}, errors.New("invalid setup certificate directory")
	}
	dir := filepath.Join(base.state, c.Assets)
	values := map[string]string{
		"GATEWAY": c.Host, "HTTPS_PORT": c.HTTPSPort, "UDP_PORT": c.UDPPort, "UDP_LISTEN_PORT": "3391",
		"TLS": c.TLSMode, "ACME_DIRECTORY": c.ACMEEnv, "ACME_EMAIL": c.ACMEEmail,
		"ACME_ACCEPT_TERMS": strconv.FormatBool(c.ACMETerms), "ACME_DNS_ZONE_ID": c.DNSZone,
		"ACME_DNS_TOKEN_FILE": filepath.Join(dir, "cloudflare.token"),
		"CERT_FILE":           filepath.Join(dir, "fullchain.pem"), "CERT_KEY_FILE": filepath.Join(dir, "privkey.pem"),
		"REQUIRE_CBT": strconv.FormatBool(c.RequireCBT), "MAX_SESSIONS": c.MaxSessions,
		"PER_USER": c.PerUser, "MAX_CLIENTS": c.MaxClients,
		"STATE_DIR": base.state, "KEY_FILE": base.key, "ADMIN_LISTEN": base.adminListen,
		"CONTROL_SOCKET": base.controlSocket,
	}
	if c.PrivateCA {
		values["CA_FILE"] = filepath.Join(dir, "ca.pem")
	}
	s, err := parseSettings(func(key, fallback string) string {
		if value := values[key]; value != "" {
			return value
		}
		return fallback
	})
	if err != nil {
		return s, err
	}
	return c.Policy.apply(s)
}

type setupTLSInput struct {
	Certificate, Key, CA, Token string
}

func (m setupTLSInput) validate(c deploymentSettings) error {
	if len(m.Certificate)+len(m.Key)+len(m.CA) > 128<<10 {
		return errors.New("证书、私钥和 CA 的总大小不能超过 128 KiB")
	}
	roots, err := rootsFor("")
	if err != nil {
		return err
	}
	if m.CA != "" && !roots.AppendCertsFromPEM([]byte(m.CA)) {
		return errors.New("CA 文件须包含有效的 PEM 证书")
	}
	switch c.TLSMode {
	case "files":
		pair, err := tls.X509KeyPair([]byte(m.Certificate), []byte(m.Key))
		if err != nil {
			return errors.New("请提供完整 PEM 证书链及匹配的未加密私钥")
		}
		verifier := certificates{settings: settings{host: c.Host}, roots: roots}
		if _, err := verifier.verify(&pair); err != nil {
			return fmt.Errorf("证书验证失败：%w", err)
		}
	case "acme", "acme-dns":
		if err := validateACMEOptions(c.ACMEEnv, c.ACMEEmail, c.ACMETerms); err != nil {
			return err
		}
		if c.TLSMode == "acme-dns" && (!cloudflareID.MatchString(c.DNSZone) || !cloudflareToken.MatchString(m.Token)) {
			return errors.New("请填写有效的 Cloudflare 区域 ID 和 DNS API Token")
		}
	default:
		return errors.New("请选择 TLS 证书方式")
	}
	return nil
}

func validateACMEOptions(directory, email string, terms bool) error {
	if !terms || (directory != "production" && directory != "staging") {
		return errors.New("请选择 ACME 环境并接受服务条款")
	}
	if email != "" {
		address, err := mail.ParseAddress(email)
		if err != nil || address.Address != email {
			return errors.New("请输入有效的 ACME 联系邮箱")
		}
	}
	return nil
}

type setupDraft struct {
	Config      deploymentSettings
	TLS         setupTLSInput
	Admin       string
	Secret      []byte
	Target      *target
	GrantTarget bool
}

func loadDeployment(ctx context.Context, db *store) (deploymentSettings, error) {
	var data []byte
	var config deploymentSettings
	if err := db.db.QueryRowContext(ctx, "SELECT config FROM deployment_settings WHERE id=1").Scan(&data); err != nil {
		return config, err
	}
	err := json.Unmarshal(data, &config)
	return config, err
}

func (d setupDraft) commit(ctx context.Context, db *store, base settings) error {
	if err := d.TLS.validate(d.Config); err != nil {
		return err
	}
	config := d.Config
	config.PrivateCA = d.TLS.CA != ""
	dir, err := os.MkdirTemp(base.state, "setup-tls-")
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(dir)
		}
	}()
	config.Assets = filepath.Base(dir)
	if _, err := config.settings(base); err != nil {
		return err
	}
	files := map[string]string{"ca.pem": d.TLS.CA}
	switch config.TLSMode {
	case "files":
		files["fullchain.pem"], files["privkey.pem"] = d.TLS.Certificate, d.TLS.Key
	case "acme-dns":
		files["cloudflare.token"] = d.TLS.Token
	}
	for name, contents := range files {
		if contents != "" {
			if err := writeSetupFile(filepath.Join(dir, name), []byte(contents)); err != nil {
				return err
			}
		}
	}
	data, err := json.Marshal(config)
	if err != nil {
		return err
	}
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var populated bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users)").Scan(&populated); err != nil {
		return err
	}
	if populated {
		return errors.New("首次部署需要全新的数据卷")
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO deployment_settings VALUES(1,?)", string(data)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO users(username,secret,enabled) VALUES(?,?,1)", d.Admin, d.Secret); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO web_admins VALUES(?)", d.Admin); err != nil {
		return err
	}
	if d.Target != nil && config.Policy.TargetMode == "registered" {
		t := d.Target
		if _, err := tx.ExecContext(ctx, "INSERT INTO targets VALUES(?,?,?,?,?)", t.ID, t.Name, t.Port,
			t.Address, strings.Join(t.Networks, ",")); err != nil {
			return err
		}
		if d.GrantTarget {
			if _, err := tx.ExecContext(ctx, "INSERT INTO user_access VALUES(?,?)", d.Admin, t.ID); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

func writeSetupFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = writeAll(f, data)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func setupLocalHost(authority string) bool {
	host, _, err := net.SplitHostPort(authority)
	if err != nil {
		host = authority
	}
	return strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1" || host == "[::1]"
}

func localSetupCertificate(state string) (*tls.Certificate, error) {
	path := filepath.Join(state, "setup-local.pem")
	bundle, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return nil, err
		}
		now := time.Now()
		cert := &x509.Certificate{
			SerialNumber: serial, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(5, 0, 0),
			DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
		if err != nil {
			return nil, err
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		bundle = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
		if err := os.WriteFile(path+".tmp", bundle, 0600); err != nil {
			return nil, err
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	defer clear(bundle)
	cert, err := tls.X509KeyPair(bundle, bundle)
	return &cert, err
}

func runManaged(ctx context.Context, args []string) error {
	base := settings{state: env("STATE_DIR", "/var/lib/rdgwlite/data"), adminListen: env("ADMIN_LISTEN", ":9443"),
		controlSocket: env("CONTROL_SOCKET", "")}
	base.key = filepath.Join(base.state, "credential.key")
	switch args[0] {
	case "health":
		return healthCommand(ctx, base, args[1:])
	case "session":
		return sessionCommand(ctx, base, args[1:])
	}
	serving := len(args) == 1 && args[0] == "serve"
	if serving {
		if err := os.MkdirAll(base.state, 0700); err != nil {
			return err
		}
		if err := os.Chmod(base.state, 0700); err != nil {
			return err
		}
		if _, err := os.Lstat(base.key); errors.Is(err, os.ErrNotExist) {
			if _, err := os.Lstat(filepath.Join(base.state, "accounts.sqlite")); !errors.Is(err, os.ErrNotExist) {
				return errors.New("credential key is missing from the existing state volume")
			}
			if err := createKey(base.key); err != nil {
				return err
			}
		}
	}
	db, err := openStore(ctx, base.state, base.key)
	if err != nil {
		return err
	}
	defer db.db.Close()
	if serving {
		base.localCertificate, err = localSetupCertificate(base.state)
		if err != nil {
			return err
		}
	}
	config, err := loadDeployment(ctx, db)
	if serving {
		log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
		if errors.Is(err, sql.ErrNoRows) {
			var populated bool
			if err := db.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users)").Scan(&populated); err != nil {
				return err
			}
			if populated {
				return errors.New("use compose.setup.yaml with a fresh Docker volume")
			}
			if err := serveSetup(ctx, base, db, log); err != nil || ctx.Err() != nil {
				return err
			}
			config, err = loadDeployment(ctx, db)
		}
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("finish the web setup before running gateway commands")
		}
		return err
	}
	s, err := config.settings(base)
	if err != nil {
		return err
	}
	s.localCertificate = base.localCertificate
	return runWithStore(ctx, args, s, db)
}

func serveSetup(ctx context.Context, base settings, db *store, log *slog.Logger) error {
	control, err := openControl(base.controlPath())
	if err != nil {
		return err
	}
	defer control.Close()
	listener, err := net.Listen("tcp", base.adminListen)
	if err != nil {
		return err
	}
	defer listener.Close()
	wizard := newSetupWeb(base, db, log)
	web := managementServer(wizard.handler(), &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*base.localCertificate},
	}, log)
	defer web.Close()
	local := &http.Server{ReadHeaderTimeout: 2 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		jsonReply(w, serviceStatus{Live: true, SetupRequired: true})
	})}
	defer local.Close()
	failures := make(chan error, 2)
	go func() { failures <- local.Serve(control) }()
	go func() { failures <- web.ServeTLS(boundedListener{listener, make(chan struct{}, 16)}, "", "") }()
	log.Info("setup_required", "setup_code", wizard.code,
		"certificate_sha256", fmt.Sprintf("%X", sha256.Sum256(base.localCertificate.Certificate[0])))
	select {
	case <-ctx.Done():
		return nil
	case err := <-failures:
		return err
	case <-wizard.done:
		shutdown, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return web.Shutdown(shutdown)
	}
}
