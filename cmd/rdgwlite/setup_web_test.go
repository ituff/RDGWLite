package main

import (
	"crypto/x509"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDeploymentSetup(t *testing.T) {
	db, base := newTestStore(t)
	testCert(t, base, x509.NewCertPool())
	cert, err := os.ReadFile(base.cert)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(base.certKey)
	if err != nil {
		t.Fatal(err)
	}
	base.adminListen = ":9443"
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	wizard := newSetupWeb(base, db, log)
	handler := wizard.handler()
	origin := "https://127.0.0.1:9443"
	var cookie *http.Cookie
	request := func(method, path string, fields url.Values, from string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(fields.Encode()))
		if method == "POST" {
			r.Header.Set("Origin", from)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s = %d, want %d\n%s", method, path, w.Code, status, w.Body)
		}
		return w
	}
	post := func(step string, values url.Values, status int) *httptest.ResponseRecorder {
		t.Helper()
		return request("POST", "/setup"+step, values, origin, status)
	}
	request("GET", "/", nil, "", http.StatusSeeOther)
	request("GET", "/setup", nil, "", http.StatusOK)
	post("/6", nil, http.StatusSeeOther)
	code := wizard.code
	request("POST", "/setup", url.Values{"code": {code}}, "https://external.example", http.StatusForbidden)
	post("", url.Values{"code": {"wrong"}}, http.StatusUnauthorized)
	cookie = post("", url.Values{"code": {code}}, http.StatusSeeOther).Result().Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("insecure setup cookie")
	}
	post("/6", nil, http.StatusSeeOther)
	post("/1", url.Values{"host": {base.host}, "https": {"41443"}, "udp": {"43391"}}, http.StatusSeeOther)
	post("/2", url.Values{"tls_mode": {"files"}, "cert": {string(cert)}, "key": {string(key)}}, http.StatusBadRequest)
	post("/2", url.Values{"tls_mode": {"files"}, "cert": {string(cert)}, "key": {string(key)}, "ca": {string(cert)}}, http.StatusSeeOther)
	policy := url.Values{
		"target_mode": {"registered"}, "direct_policy": {"any"}, "idle": {"3m"},
		"max_sessions": {"16"}, "per_user": {"4"}, "max_clients": {"31"}, "cbt": {"on"},
	}
	post("/3", policy, http.StatusBadRequest)
	policy.Set("max_clients", "64")
	post("/3", policy, http.StatusSeeOther)
	post("/4", url.Values{"username": {testUser}, "password": {unitPassword}, "confirmation": {unitPassword}}, http.StatusSeeOther)
	post("/5", url.Values{"id": {"pc"}, "name": {"pc.test.example"}, "address": {"10.23.51.10:3389"},
		"port": {"3389"}, "grant": {"on"}}, http.StatusSeeOther)
	for _, stage := range []string{"1", "2", "3", "4", "5", "6"} {
		body := request("GET", "/setup/"+stage, nil, "", http.StatusOK).Body.String()
		if strings.Contains(body, "BEGIN PRIVATE KEY") || strings.Contains(body, unitPassword) || strings.Contains(body, code) {
			t.Fatal("page exposed setup secrets")
		}
	}
	request("HEAD", "/setup/6", nil, "", http.StatusOK)
	if _, err := loadDeployment(t.Context(), db); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("wizard saved config before finishing: %v", err)
	}
	post("/6", nil, http.StatusOK)
	post("", url.Values{"code": {code}}, http.StatusSeeOther)
	config, err := loadDeployment(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	s, err := config.settings(base)
	if err != nil {
		t.Fatal(err)
	}
	if s.authority != base.host+":41443" || s.udpPort != 43391 || s.udpListenPort != 3391 ||
		s.maxSessions != 16 || s.maxClients != 64 || s.idle != 3*time.Minute || !s.requireCBT {
		t.Fatalf("wrong saved configuration: %+v", s)
	}
	roots, err := rootsFor(s.ca)
	if err != nil {
		t.Fatal(err)
	}
	certs := &certificates{settings: s, roots: roots, log: log}
	if err := certs.loadFiles(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.authorizedTarget(t.Context(), testUser, "pc.test.example", 3389); err != nil {
		t.Fatalf("missing initial grant: %v", err)
	}
	g := newGateway(s, db, log)
	local, err := localSetupCertificate(base.state)
	if err != nil {
		t.Fatal(err)
	}
	g.settings.localCertificate = local
	handler = newAdminWeb(g, certs)
	request("POST", "/admin/login", url.Values{"username": {testUser}, "password": {unitPassword}}, origin, http.StatusSeeOther)
}

func TestSetupACMEOptions(t *testing.T) {
	cfg := initialDeployment()
	cfg.Host, cfg.TLSMode = testHost, "acme"
	material := setupTLSInput{}
	if err := material.validate(cfg); err == nil {
		t.Fatal("ACME without accepting terms was allowed")
	}
	cfg.ACMETerms, cfg.ACMEEnv = true, "staging"
	cfg.ACMEEmail = "ops@example.test"
	if err := material.validate(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.TLSMode, cfg.DNSZone = "acme-dns", strings.Repeat("a", 32)
	if err := material.validate(cfg); err == nil {
		t.Fatal("DNS-01 without a token was allowed")
	}
	material.Token = strings.Repeat("a", 40)
	if err := material.validate(cfg); err != nil {
		t.Fatal(err)
	}
}
