package main

import (
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAdminWeb(t *testing.T) {
	db, s := newTestStore(t)
	addTestUser(t, db, testUser, unitPassword)
	addTestUser(t, db, "bob", unitPassword)
	if err := usersCommand(t.Context(), db, []string{"admin", testUser}); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	g := newGateway(s, db, log)
	handler := newAdminWeb(g, &certificates{})
	origin := "https://" + s.host + ":9443"
	request := func(method, path, from string, values url.Values, cookie *http.Cookie, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", from)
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
	login := func(username, password string, status int) *http.Cookie {
		t.Helper()
		w := request("POST", "/admin/login", origin, url.Values{"username": {username}, "password": {password}}, nil, status)
		if status != http.StatusSeeOther {
			return nil
		}
		return w.Result().Cookies()[0]
	}
	get := func(path string, cookie *http.Cookie, status int) *httptest.ResponseRecorder {
		t.Helper()
		return request("GET", path, "", nil, cookie, status)
	}
	post := func(path string, cookie *http.Cookie, values url.Values, status int) {
		t.Helper()
		request("POST", path, origin, values, cookie, status)
	}
	userAction := func(username, action string, cookie *http.Cookie, status int) {
		t.Helper()
		post("/admin/users", cookie, url.Values{"username": {username}, "action": {action}}, status)
	}

	get("/admin/users", nil, http.StatusSeeOther)
	get("/admin/about", nil, http.StatusSeeOther)
	get("/admin/wechat-one.png", nil, http.StatusSeeOther)
	get("/admin/login", nil, http.StatusOK)
	login("bob", unitPassword, http.StatusUnauthorized)
	cookie := login(testUser, unitPassword, http.StatusSeeOther)
	if cookie.Name != adminCookie || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
		t.Fatal("unsafe admin session cookie")
	}
	for _, path := range []string{"status", "settings", "users", "targets", "logs"} {
		get("/admin/"+path, cookie, http.StatusOK)
	}
	for _, path := range []string{"status", "logs"} {
		page := get("/admin/"+path, cookie, http.StatusOK)
		if !strings.Contains(page.Body.String(), `/admin/iplocation.js`) || !strings.Contains(page.Header().Get("Content-Security-Policy"), "connect-src 'self' https://ipwho.is") {
			t.Fatalf("%s does not enable IP location lookup", path)
		}
	}
	if strings.Contains(get("/admin/settings", cookie, http.StatusOK).Header().Get("Content-Security-Policy"), "ipwho.is") {
		t.Fatal("unrelated admin page permits external IP lookups")
	}
	about := get("/admin/about", cookie, http.StatusOK)
	for _, item := range []string{release, "https://github.com/ituff/RDGWLite", "GNU GPL v3.0", "ONE生产力", "/admin/wechat-one.png"} {
		if !strings.Contains(html.UnescapeString(about.Body.String()), item) {
			t.Fatalf("about page missing %q", item)
		}
	}
	authorImage := get("/admin/wechat-one.png", cookie, http.StatusOK)
	if authorImage.Header().Get("Content-Type") != "image/png" || !strings.HasPrefix(authorImage.Body.String(), "\x89PNG\r\n\x1a\n") {
		t.Fatal("about page did not serve a valid PNG")
	}
	request("POST", "/admin/users", "https://"+s.host, url.Values{
		"username": {"bob"}, "action": {"admin"},
	}, cookie, http.StatusForbidden)
	userAction(testUser, "unadmin", cookie, http.StatusBadRequest)
	userAction("bob", "admin", cookie, http.StatusSeeOther)
	bob := login("bob", unitPassword, http.StatusSeeOther)
	userAction("bob", "unadmin", cookie, http.StatusSeeOther)
	userAction("bob", "admin", cookie, http.StatusSeeOther)
	get("/admin/users", bob, http.StatusSeeOther)
	bob = login("bob", unitPassword, http.StatusSeeOther)
	userAction("bob", "disable", cookie, http.StatusSeeOther)
	userAction("bob", "enable", cookie, http.StatusSeeOther)
	get("/admin/users", bob, http.StatusSeeOther)

	values := url.Values{"target_mode": {"direct"}, "direct_policy": {"allowlist"}, "idle": {"5m"}}
	post("/admin/settings", cookie, values, http.StatusBadRequest)
	values.Set("allowlist", "10.54.0.20")
	post("/admin/settings", cookie, values, http.StatusSeeOther)
	if current := g.runtimeSettings(); !current.directTargets || !current.directTargetAllowed("10.54.0.20") ||
		current.directTargetAllowed("10.54.0.21") || current.idle != 5*time.Minute {
		t.Fatal("saved web settings were not applied")
	}
	restarted := newGateway(s, db, log)
	if err := restarted.loadWebSettings(t.Context()); err != nil {
		t.Fatal(err)
	}
	if current := restarted.runtimeSettings(); !current.directTargets || current.idle != 5*time.Minute {
		t.Fatal("web settings did not survive a restart")
	}

	post("/admin/targets", cookie, url.Values{
		"action": {"add_target"}, "id": {"pc"}, "name": {"pc.example.test"},
		"port": {"3389"}, "address": {"10.54.0.20:3389"},
	}, http.StatusSeeOther)
	post("/admin/targets", cookie, url.Values{"action": {"add_group"}, "id": {"team"}}, http.StatusSeeOther)
	post("/admin/targets", cookie, url.Values{"action": {"add_member"}, "id": {"team"}, "username": {"bob"}}, http.StatusSeeOther)
	post("/admin/targets", cookie, url.Values{"action": {"grant"}, "id": {"pc"}, "principal": {"group:team"}}, http.StatusSeeOther)
	get("/admin/targets", cookie, http.StatusOK)
	get("/admin/rdp/pc", nil, http.StatusSeeOther)
	rdp := get("/admin/rdp/pc", cookie, http.StatusOK)
	if !strings.Contains(rdp.Body.String(), "pc.example.test") || !strings.Contains(rdp.Header().Get("Content-Disposition"), "pc.rdp") {
		t.Fatal("unexpected exported profile")
	}
	if _, err := db.authorizedTarget(t.Context(), "bob", "pc.example.test", 3389); err != nil {
		t.Fatalf("web grant did not authorize the target: %v", err)
	}

	bob = login("bob", unitPassword, http.StatusSeeOther)
	post("/admin/logout", bob, nil, http.StatusSeeOther)
	get("/admin/users", bob, http.StatusSeeOther)
	for range passwordFailureLimit {
		login(testUser, "wrong", http.StatusUnauthorized)
	}
	login(testUser, unitPassword, http.StatusUnauthorized)
	get("/admin/users", cookie, http.StatusSeeOther)
	if err := db.changeUser(t.Context(), "unlock", testUser); err != nil {
		t.Fatal(err)
	}
	login(testUser, unitPassword, http.StatusSeeOther)

	rdgRequest := httptest.NewRequest("GET", origin+"/admin/login", nil)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, rdgRequest)
	if w.Code != http.StatusNotFound {
		t.Fatalf("gateway served management route: %d", w.Code)
	}
}
