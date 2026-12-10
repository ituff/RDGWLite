package main

import (
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestWebDeploymentRequest(t *testing.T) {
	t.Setenv("RDGWLITE_UDP_LISTEN_PORT", "3391")
	db, s := newTestStore(t)
	s.authority, s.adminListen, s.httpListen = s.host, ":9443", ":8080"
	s.ca = s.cert
	testCert(t, s, x509.NewCertPool())
	addTestUser(t, db, testUser, unitPassword)
	if err := db.changeAdminUser(t.Context(), "admin", testUser, false); err != nil {
		t.Fatal(err)
	}
	g := newGateway(s, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	handler := newAdminWeb(g, &certificates{})
	origin := "https://" + s.host + ":9443"
	var cookie *http.Cookie
	call := func(method, path string, form url.Values, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(form.Encode()))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s returned %d, want %d\n%s", method, path, w.Code, status, w.Body)
		}
		return w
	}
	call("GET", "/admin/deployment", nil, http.StatusSeeOther)
	cookie = call("POST", "/admin/login", url.Values{"username": {testUser}, "password": {unitPassword}},
		http.StatusSeeOther).Result().Cookies()[0]
	call("GET", "/admin/deployment", nil, http.StatusOK)
	form := url.Values{"host": {"other.example"}, "https": {"4443"}, "udp": {"43391"}, "tls_mode": {"files"}}
	call("POST", "/admin/deployment", form, http.StatusBadRequest)
	select {
	case <-g.deploymentRestart:
		t.Fatal("certificate mismatch queued a reload")
	default:
	}
	form.Set("host", s.host)
	form.Set("cert", "invalid")
	form.Set("key", "invalid")
	call("POST", "/admin/deployment", form, http.StatusBadRequest)
	if files, err := os.ReadDir(s.state); err != nil {
		t.Fatal(err)
	} else {
		for _, entry := range files {
			if strings.HasPrefix(entry.Name(), webTLSDirPrefix) {
				t.Fatal("rejected TLS files left in the state directory")
			}
		}
	}
	form.Del("cert")
	form.Del("key")
	call("POST", "/admin/deployment", form, http.StatusAccepted)
	if config, err := activeDeployment(t.Context(), db); err != nil || config != nil {
		t.Fatalf("request committed before the listeners opened: %v", err)
	}
	var request *restartForDeployment
	select {
	case request = <-g.deploymentRestart:
	default:
		t.Fatal("accepted settings did not queue a reload")
	}
	if err := saveDeployment(t.Context(), db, request.config); err != nil {
		t.Fatal(err)
	}
	config, err := activeDeployment(t.Context(), db)
	if err != nil || config == nil {
		t.Fatalf("cannot load saved deployment: %v", err)
	}
	result, err := config.apply(s)
	if err != nil {
		t.Fatal(err)
	}
	if result.authority != s.host+":4443" || result.udpPort != 43391 || result.udpListenPort != 3391 || result.requireCBT ||
		result.cert != s.cert || result.certKey != s.certKey || result.ca != s.ca ||
		result.adminListen != s.adminListen || result.listen != s.listen {
		t.Fatalf("incorrect effective deployment: %+v", result)
	}
}
