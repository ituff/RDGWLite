package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const setupCookie = "__Host-rdgwlite-setup"

var setupTitles = [...]string{"网关与端口", "TLS 证书", "访问与会话", "首个管理员", "远程桌面目标", "确认并启动"}

type setupWeb struct {
	base  settings
	db    *store
	log   *slog.Logger
	code  string
	done  chan struct{}
	rates rates

	mu       sync.Mutex
	token    string
	expires  time.Time
	next     int
	draft    setupDraft
	finished bool
}

type setupPage struct {
	Config                                  deploymentSettings
	Step, Previous                          int
	Titles                                  []string
	Error, HTTPSMap, HTTPMap, UDPMap        string
	Username, Networks                      string
	Target                                  *target
	GrantTarget, HasTLS, HasCA, HasPassword bool
	Done                                    bool
}

func setupToken(length int) string {
	data := make([]byte, length)
	_, _ = rand.Read(data)
	return base64.RawURLEncoding.EncodeToString(data)
}

func newSetupWeb(base settings, db *store, log *slog.Logger) *setupWeb {
	return &setupWeb{base: base, db: db, log: log, code: setupToken(18), done: make(chan struct{}),
		rates: rates{entries: make(map[string]rateWindow)}, next: 1,
		draft: setupDraft{Config: initialDeployment()}}
}

func (a *setupWeb) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /admin/style.css", serveAdminAsset("style.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /admin/setup.js", serveAdminAsset("setup.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /setup", a.entry)
	mux.HandleFunc("POST /setup", a.claim)
	mux.HandleFunc("GET /setup/{step}", a.step)
	mux.HandleFunc("POST /setup/{step}", a.step)
	return protectManagement(mux, 512<<10, setupLocalHost)
}

func (a *setupWeb) hasSession(r *http.Request) bool {
	cookie, err := r.Cookie(setupCookie)
	return err == nil && a.token != "" && time.Now().Before(a.expires) &&
		subtle.ConstantTimeCompare([]byte(a.token), []byte(cookie.Value)) == 1
}

func (a *setupWeb) entry(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.finished {
		http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
		return
	}
	if a.hasSession(r) {
		http.Redirect(w, r, fmt.Sprintf("/setup/%d", a.next), http.StatusSeeOther)
		return
	}
	a.render(w, http.StatusOK, 0, "")
}

func (a *setupWeb) claim(w http.ResponseWriter, r *http.Request) {
	if !a.rates.take("ip:"+sourceIP(r.RemoteAddr), 10) || !a.rates.take("all", 60) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "尝试过多，请稍后重试", http.StatusTooManyRequests)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.finished {
		http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
		return
	}
	code := strings.TrimSpace(r.PostForm.Get("code"))
	if subtle.ConstantTimeCompare([]byte(code), []byte(a.code)) != 1 {
		a.render(w, http.StatusUnauthorized, 0, "安装口令有误，请查看当前容器的启动日志。")
		return
	}
	a.token = setupToken(32)
	a.expires = time.Now().Add(time.Hour)
	http.SetCookie(w, &http.Cookie{Name: setupCookie, Value: a.token, Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 3600})
	http.Redirect(w, r, fmt.Sprintf("/setup/%d", a.next), http.StatusSeeOther)
}

func (a *setupWeb) step(w http.ResponseWriter, r *http.Request) {
	step, err := strconv.Atoi(r.PathValue("step"))
	if err != nil || step < 1 || step > len(setupTitles) {
		http.NotFound(w, r)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.finished {
		http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
		return
	}
	if !a.hasSession(r) {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if step > a.next {
		http.Redirect(w, r, fmt.Sprintf("/setup/%d", a.next), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		a.render(w, http.StatusOK, step, "")
		return
	}
	if step == len(setupTitles) {
		if err := a.draft.commit(r.Context(), a.db, a.base); err != nil {
			a.log.Warn("setup_commit_failed", "error", err)
			a.render(w, http.StatusBadRequest, step, "应用配置失败。请检查证书和配置，或查看容器日志。")
			return
		}
		a.finished = true
		a.code, a.token = "", ""
		a.draft.TLS = setupTLSInput{}
		clear(a.draft.Secret)
		a.draft.Secret = nil
		http.SetCookie(w, &http.Cookie{Name: setupCookie, Path: "/", Secure: true, HttpOnly: true,
			SameSite: http.SameSiteStrictMode, MaxAge: -1})
		a.render(w, http.StatusOK, step, "")
		close(a.done)
		return
	}
	if err := a.saveStep(r.Context(), step, r.PostForm); err != nil {
		a.render(w, http.StatusBadRequest, step, err.Error())
		return
	}
	a.next = step + 1
	http.Redirect(w, r, fmt.Sprintf("/setup/%d", a.next), http.StatusSeeOther)
}

func (a *setupWeb) saveStep(ctx context.Context, step int, form url.Values) error {
	get := func(name string) string { return strings.TrimSpace(form.Get(name)) }
	config := a.draft.Config
	switch step {
	case 1:
		host, err := dnsName(get("host"), true)
		if err != nil || setupLocalHost(host) {
			return errors.New("请输入客户端使用的完整网关域名")
		}
		https, err := parsePort(get("https"))
		if err != nil {
			return errors.New("HTTPS 端口须为 1–65535")
		}
		udp := get("udp")
		if udp != "0" {
			port, err := parsePort(udp)
			if err != nil {
				return errors.New("UDP 端口须为 1–65535，输入 0 可关闭")
			}
			udp = strconv.Itoa(int(port))
		}
		config.Host, config.HTTPSPort, config.UDPPort = host, strconv.Itoa(int(https)), udp
	case 2:
		config.TLSMode, config.ACMEEnv, config.ACMEEmail = get("tls_mode"), get("acme_env"), get("email")
		config.ACMETerms, config.DNSZone = get("terms") == "on", strings.ToLower(get("zone"))
		material := setupTLSInput{Certificate: get("cert"), Key: get("key"), CA: get("ca"), Token: get("token")}
		if config.TLSMode == a.draft.Config.TLSMode {
			if material.Certificate == "" && material.Key == "" {
				material.Certificate, material.Key = a.draft.TLS.Certificate, a.draft.TLS.Key
			}
			if material.Token == "" {
				material.Token = a.draft.TLS.Token
			}
		}
		if get("clear_ca") == "on" {
			material.CA = ""
		} else if material.CA == "" {
			material.CA = a.draft.TLS.CA
		}
		if err := material.validate(config); err != nil {
			return err
		}
		a.draft.TLS = material
	case 3:
		config.Policy = webSettings{TargetMode: get("target_mode"), Policy: get("direct_policy"),
			Allowlist: get("allowlist"), Idle: get("idle")}
		if config.Policy.TargetMode == "registered" {
			config.Policy.Policy, config.Policy.Allowlist = "any", ""
		}
		config.RequireCBT, config.MaxSessions = get("cbt") == "on", get("max_sessions")
		config.PerUser, config.MaxClients = get("per_user"), get("max_clients")
		if config.MaxSessions == "" || config.PerUser == "" || config.MaxClients == "" {
			return errors.New("请填写会话和连接上限")
		}
		if _, err := config.settings(a.base); err != nil {
			return err
		}
	case 4:
		user, err := identifier(get("username"))
		if err != nil {
			return err
		}
		password, confirm := form.Get("password"), form.Get("confirmation")
		if password == "" && confirm == "" && a.draft.Admin == user && len(a.draft.Secret) > 0 {
			return nil
		}
		if password != confirm {
			return errors.New("两次输入的密码不同")
		}
		hash, err := validatedPasswordHash(password)
		if err != nil {
			return errors.New("请输入 8–32 个 UTF-16 字符单位，且不含控制字符的密码")
		}
		defer clear(hash)
		secret, err := a.db.seal(user, hash)
		if err != nil {
			return err
		}
		clear(a.draft.Secret)
		a.draft.Admin, a.draft.Secret = user, secret
	case 5:
		if config.Policy.TargetMode == "direct" || get("action") == "skip" {
			a.draft.Target, a.draft.GrantTarget = nil, false
			return nil
		}
		t, err := makeTarget(get("id"), get("name"), get("address"), get("port"), get("networks"))
		if err != nil {
			return err
		}
		probe, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if _, err := t.resolve(probe, net.DefaultResolver); err != nil {
			return err
		}
		a.draft.Target, a.draft.GrantTarget = &t, get("grant") == "on"
	}
	a.draft.Config = config
	return nil
}

func (a *setupWeb) render(w http.ResponseWriter, status, step int, message string) {
	page := setupPage{Config: a.draft.Config, Step: step, Previous: step - 1,
		Titles: setupTitles[:], Error: message, Done: a.finished, Username: a.draft.Admin,
		Target: a.draft.Target, GrantTarget: a.draft.GrantTarget, HasPassword: len(a.draft.Secret) > 0,
		HasTLS:   a.draft.TLS.Certificate != "" || a.draft.TLS.Token != "",
		HasCA:    a.draft.TLS.CA != "",
		HTTPSMap: env("HTTPS_PORT", "443"), HTTPMap: env("SETUP_HTTP_PORT", "80"), UDPMap: env("SETUP_UDP_PORT", "3391")}
	if page.Target != nil {
		page.Networks = strings.Join(page.Target.Networks, ",")
	}
	var html bytes.Buffer
	if err := adminHTML.ExecuteTemplate(&html, "setup.html", page); err != nil {
		a.log.Error("setup_render_failed", "error", err)
		http.Error(w, "页面加载失败", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = html.WriteTo(w)
}
