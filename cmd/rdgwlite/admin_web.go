package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"modernc.org/sqlite"
)

//go:embed web/*.html web/*.css web/*.js web/wechat-one.png
var adminAssets embed.FS

var adminHTML = template.Must(template.New("admin.html").Funcs(template.FuncMap{
	"date": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") },
	"failed": func(e auditEvent) bool {
		return e.Event == "account_locked" || strings.HasPrefix(e.Result, "denied") || strings.HasSuffix(e.Result, "_failed")
	},
}).ParseFS(adminAssets, "web/*.html"))

const (
	adminCookie   = "__Host-rdgwlite-admin"
	auditPageSize = 50
)

type adminWeb struct {
	*gateway
	certs    *certificates
	attempts rates
}

type adminPage struct {
	Page, Title, User, Error, Release string
	Saved                             bool
	Settings                          webSettings
	Authority, Mode                   string
	CBT, DeploymentReverted           bool
	Deployment                        webDeployment
	HasCA, HasToken                   bool
	Reopen                            string
	Status                            serviceStatus
	Sessions                          []sessionView
	Users, Targets, Groups, Grants    []map[string]any
	Events                            []auditEvent
	Offset, Total, Previous, Next     int
}

var adminPages = map[string]string{
	"status": "运行状态", "settings": "网关设置", "users": "用户管理", "targets": "设备与授权", "logs": "访问日志",
	"deployment": "部署设置",
	"about":      "关于 RDGWLite",
}

func newAdminWeb(g *gateway, c *certificates) http.Handler {
	a := &adminWeb{gateway: g, certs: c, attempts: rates{entries: make(map[string]rateWindow)}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/status", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /admin/{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/status", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /admin/style.css", serveAdminAsset("style.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /admin/actions.js", serveAdminAsset("actions.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /admin/setup.js", serveAdminAsset("setup.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /admin/iplocation.js", func(w http.ResponseWriter, _ *http.Request) {
		data, _ := adminAssets.ReadFile("web/iplocation.js")
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write([]byte("var ipLocation = (function(baseclass) {\n"))
		_, _ = w.Write(data)
		_, _ = w.Write([]byte("\n})({extend: function(methods) { return methods; }});\ndocument.querySelectorAll('[data-source-ip]').forEach(function(el) { ipLocation.show(el, el.dataset.sourceIp); });\n"))
	})
	authorImage := serveAdminAsset("wechat-one.png", "image/png")
	mux.HandleFunc("GET /admin/wechat-one.png", func(w http.ResponseWriter, r *http.Request) {
		if a.requireAdmin(w, r) != "" {
			authorImage(w, r)
		}
	})
	mux.HandleFunc("GET /admin/login", func(w http.ResponseWriter, r *http.Request) {
		a.render(w, http.StatusOK, adminPage{Page: "login", Title: "管理员登录"})
	})
	mux.HandleFunc("POST /admin/login", a.login)
	mux.HandleFunc("POST /admin/logout", a.logout)
	mux.HandleFunc("GET /admin/rdp/{id}", a.exportRDP)
	mux.HandleFunc("GET /admin/{page}", a.page)
	mux.HandleFunc("POST /admin/{page}", a.update)
	return protectManagement(mux, 64<<10, func(host string) bool {
		return normalizedHost(host) == g.settings.host || (g.settings.localCertificate != nil && setupLocalHost(host))
	})
}

func protectManagement(next http.Handler, bodyLimit int64, acceptHost func(string) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		policy := "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
		if r.URL.Path == "/admin/logs" || r.URL.Path == "/admin/status" {
			policy += "; connect-src 'self' https://ipwho.is"
		}
		w.Header().Set("Content-Security-Policy", policy)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		if r.TLS == nil || !acceptHost(r.Host) {
			http.Error(w, "请用 HTTPS 和管理界面指定的地址访问", http.StatusMisdirectedRequest)
			return
		}
		if r.Method == http.MethodPost {
			if len(r.Header.Values("Origin")) != 1 || !strings.EqualFold(r.Header.Get("Origin"), "https://"+r.Host) {
				http.Error(w, "请求来源无效", http.StatusForbidden)
				return
			}
			limit := bodyLimit
			if r.URL.Path == "/admin/deployment" {
				limit = 512 << 10
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "请求格式错误或内容过长", http.StatusBadRequest)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func serveAdminAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		data, _ := adminAssets.ReadFile("web/" + name)
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(data)
	}
}

func (a *adminWeb) render(w http.ResponseWriter, status int, page adminPage) {
	page.Release = release
	var body bytes.Buffer
	if err := adminHTML.Execute(&body, page); err != nil {
		a.log.Error("admin_render_failed", "error", err)
		http.Error(w, "页面加载失败", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = body.WriteTo(w)
}

func setAdminCookie(w http.ResponseWriter, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: adminCookie, Value: value, Path: "/", MaxAge: age,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func adminSessionHash(r *http.Request) []byte {
	cookie, err := r.Cookie(adminCookie)
	if err != nil || len(cookie.Value) != base64.RawURLEncoding.EncodedLen(32) {
		return nil
	}
	token, err := base64.RawURLEncoding.Strict().DecodeString(cookie.Value)
	if err != nil {
		return nil
	}
	hash := sha256.Sum256(token)
	return hash[:]
}

func (a *adminWeb) login(w http.ResponseWriter, r *http.Request) {
	src := sourceIP(r.RemoteAddr)
	page := adminPage{Page: "login", Title: "管理员登录"}
	if !a.attempts.take("ip:"+src, 30) || !a.attempts.take("all", 240) {
		w.Header().Set("Retry-After", "60")
		page.Error = "登录尝试过多，请稍后重试。"
		a.render(w, http.StatusTooManyRequests, page)
		return
	}
	username, err := identifier(r.PostForm.Get("username"))
	if err == nil {
		password := ntPasswordHash(r.PostForm.Get("password"))
		defer clear(password)
		var token [32]byte
		_, _ = rand.Read(token[:])
		hash := sha256.Sum256(token[:])
		allowed, lockedUntil, err := a.store.checkAccountPassword(r.Context(), username, time.Now(), func(candidate []byte) ntVerification {
			if subtle.ConstantTimeCompare(password, candidate) == 1 {
				return ntVerified
			}
			return ntBadPassword
		}, hash[:])
		if err != nil {
			a.log.Warn("admin_password_check_failed", "error", err)
			page.Error = "暂时无法登录，请稍后重试。"
			a.render(w, http.StatusServiceUnavailable, page)
			return
		}
		if !lockedUntil.IsZero() {
			a.event("account_locked", "", src, username, "", lockedUntil.Format(time.RFC3339), 0)
		}
		if allowed {
			a.event("admin_login", "", src, username, "", "allowed", 0)
			setAdminCookie(w, base64.RawURLEncoding.EncodeToString(token[:]), int(adminSessionLife.Seconds()))
			http.Redirect(w, r, "/admin/status", http.StatusSeeOther)
			return
		}
		a.event("admin_login", "", src, username, "", "denied", 0)
	}
	page.Error = "登录失败。请检查网关账号、密码及管理员权限。"
	a.render(w, http.StatusUnauthorized, page)
}

func (a *adminWeb) requireAdmin(w http.ResponseWriter, r *http.Request) string {
	if hash := adminSessionHash(r); hash != nil {
		username, err := a.store.adminSession(r.Context(), hash)
		if err == nil {
			return username
		}
		if !errors.Is(err, sql.ErrNoRows) {
			a.log.Warn("admin_session_check_failed", "error", err)
			http.Error(w, "暂时无法验证会话", http.StatusServiceUnavailable)
			return ""
		}
		setAdminCookie(w, "", -1)
	}
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
	return ""
}

func (a *adminWeb) logout(w http.ResponseWriter, r *http.Request) {
	if hash := adminSessionHash(r); hash != nil {
		if _, err := a.store.db.ExecContext(r.Context(), "DELETE FROM web_sessions WHERE token_hash=?", hash); err != nil {
			a.log.Warn("admin_logout_failed", "error", err)
			http.Error(w, "退出失败，请重试", http.StatusServiceUnavailable)
			return
		}
	}
	setAdminCookie(w, "", -1)
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
}

func (a *adminWeb) page(w http.ResponseWriter, r *http.Request) {
	if name := a.requireAdmin(w, r); name != "" {
		a.show(w, r, name, "")
	}
}

func (a *adminWeb) show(w http.ResponseWriter, r *http.Request, user, message string) {
	key := r.PathValue("page")
	title, ok := adminPages[key]
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	p := adminPage{Page: key, Title: title, User: user, Error: message, Saved: message == "" && r.URL.Query().Get("saved") == "1"}
	var err error
	switch key {
	case "status":
		p.Status = a.status(ctx, a.certs)
		p.Sessions = a.sessionViews()
	case "settings":
		s := a.runtimeSettings()
		p.Authority, p.Mode, p.CBT, p.Status.UDPPort = s.authority, s.mode, s.requireCBT, s.udpPort
		p.Settings = webSettings{s.targetMode(), s.directPolicy, strings.Join(s.directAllowlist, "\n"), s.idle.String()}
	case "deployment":
		p.Deployment = deploymentFromSettings(a.settings)
		p.HasCA, p.HasToken = a.settings.ca != "", a.settings.acmeDNSToken != ""
		p.DeploymentReverted = a.deploymentReverted
	case "users":
		p.Users, err = a.store.queryList(ctx, listUsersQuery)
	case "targets":
		p.Settings.TargetMode = a.runtimeSettings().targetMode()
		p.Targets, err = a.store.queryList(ctx, "SELECT id,name,port,address,networks FROM targets ORDER BY id")
		if err == nil {
			p.Users, err = a.store.queryList(ctx, listUsersQuery)
		}
		if err == nil {
			p.Groups, err = a.store.queryList(ctx, listGroupsQuery)
		}
		if err == nil {
			p.Grants, err = a.store.queryList(ctx, listAccessQuery)
		}
	case "logs":
		offset := r.URL.Query().Get("offset")
		if offset != "" {
			p.Offset, err = strconv.Atoi(offset)
			if err != nil || p.Offset < 0 || p.Offset > 1_000_000_000 {
				http.Error(w, "日志页码无效", http.StatusBadRequest)
				return
			}
		}
		p.Events, p.Total, err = a.store.listAudit(ctx, p.Offset, auditPageSize)
		p.Previous = max(0, p.Offset-auditPageSize)
		if p.Offset+len(p.Events) < p.Total {
			p.Next = p.Offset + auditPageSize
		}
	}
	if err != nil {
		a.log.Warn("admin_page_failed", "page", key, "error", err)
		http.Error(w, "读取失败，请稍后重试", http.StatusServiceUnavailable)
		return
	}
	status := http.StatusOK
	if message != "" {
		status = http.StatusBadRequest
	}
	a.render(w, status, p)
}

func (a *adminWeb) update(w http.ResponseWriter, r *http.Request) {
	user := a.requireAdmin(w, r)
	if user == "" {
		return
	}
	page := r.PathValue("page")
	action := r.PostForm.Get("action")
	ctx := r.Context()
	var err error
	switch page {
	case "settings":
		get := r.PostForm.Get
		action = "save_settings"
		err = a.saveWebSettings(ctx, webSettings{get("target_mode"), get("direct_policy"), get("allowlist"), get("idle")})
	case "deployment":
		a.updateDeployment(w, r, user)
		return
	case "users":
		err = a.updateUser(ctx, r.PostForm)
	case "targets":
		err = a.updateTarget(ctx, r.PostForm)
	case "status":
		switch action {
		case "drain", "resume":
			a.setDrain(action == "drain")
		case "terminate":
			var id uuid.UUID
			id, err = uuid.Parse(r.PostForm.Get("id"))
			if err == nil {
				for _, s := range a.selectSessions(id.String(), "") {
					s.stop("admin_terminated")
				}
			}
		default:
			err = errors.New("无效的会话操作")
		}
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		message := err.Error()
		var dbError *sqlite.Error
		if errors.As(err, &dbError) {
			a.log.Warn("admin_change_failed", "page", page, "error", err)
			message = "保存失败。请检查是否已有同名记录，或关联的记录是否存在。"
		}
		a.show(w, r, user, message)
		return
	}
	var subject string
	switch page {
	case "users":
		subject, _ = identifier(r.PostForm.Get("username"))
	case "targets":
		subject, _ = identifier(r.PostForm.Get("id"))
	case "status":
		if action == "terminate" {
			subject = r.PostForm.Get("id")
		}
	}
	a.event("admin_change", "", sourceIP(r.RemoteAddr), user, subject, action, 0)
	http.Redirect(w, r, "/admin/"+page+"?saved=1", http.StatusSeeOther)
}

func (a *adminWeb) updateDeployment(w http.ResponseWriter, r *http.Request, user string) {
	a.configMu.Lock()
	defer a.configMu.Unlock()
	if a.deploying {
		a.show(w, r, user, "网关正在应用部署设置，请稍后刷新。")
		return
	}
	change, err := a.prepareDeployment(r.Context(), r.PostForm)
	if err != nil {
		a.show(w, r, user, err.Error())
		return
	}
	reopen := "/admin/deployment"
	if !setupLocalHost(r.Host) && change.config.Host != a.settings.host {
		host := change.config.Host
		if _, port, err := net.SplitHostPort(r.Host); err == nil {
			host = net.JoinHostPort(host, port)
		}
		reopen = "https://" + host + reopen
	}
	a.deploying = true
	a.event("admin_change", "", sourceIP(r.RemoteAddr), user, change.config.Host, "deployment_requested", 0)
	a.render(w, http.StatusAccepted, adminPage{Page: "deployment-applying", Title: "正在重载网关", User: user, Reopen: reopen})
	a.deploymentRestart <- change
}

func (a *adminWeb) updateUser(ctx context.Context, form url.Values) error {
	user, err := identifier(form.Get("username"))
	if err != nil {
		return err
	}
	switch action := form.Get("action"); action {
	case "add", "passwd":
		password := form.Get("password")
		if password != form.Get("confirmation") {
			return errors.New("两次输入的密码不同")
		}
		hash, err := validatedPasswordHash(password)
		if err != nil {
			return errors.New("请输入 8–32 个 UTF-16 字符单位，且不含控制字符的密码")
		}
		defer clear(hash)
		return a.store.setUserPassword(ctx, user, hash, action == "add")
	case "enable", "disable", "unlock", "remove", "admin", "unadmin":
		return a.store.changeAdminUser(ctx, action, user, true)
	default:
		return errors.New("无效的用户操作")
	}
}

func (a *adminWeb) updateTarget(ctx context.Context, form url.Values) error {
	id, err := identifier(form.Get("id"))
	if err != nil {
		return err
	}
	switch action := form.Get("action"); action {
	case "add_target", "edit_target":
		t, err := makeTarget(id, form.Get("name"), form.Get("address"), form.Get("port"), form.Get("networks"))
		if err != nil {
			return err
		}
		return a.store.saveTarget(ctx, t, action == "edit_target")
	case "remove_target":
		return a.store.change(ctx, "DELETE FROM targets WHERE id=?", id)
	case "add_group", "remove_group":
		return a.store.changeGroup(ctx, id, action == "add_group")
	case "add_member", "remove_member":
		user, err := identifier(form.Get("username"))
		if err != nil {
			return err
		}
		return a.store.changeMember(ctx, id, user, action == "add_member")
	case "grant", "revoke":
		kind, principal, ok := strings.Cut(form.Get("principal"), ":")
		if !ok || (kind != "user" && kind != "group") {
			return errors.New("请选择授权用户或用户组")
		}
		principal, err := identifier(principal)
		if err != nil {
			return err
		}
		return a.store.changeAccess(ctx, principal, id, kind == "group", action == "grant")
	default:
		return errors.New("无效的设备或授权操作")
	}
}

func (a *adminWeb) exportRDP(w http.ResponseWriter, r *http.Request) {
	if a.requireAdmin(w, r) == "" {
		return
	}
	id, err := identifier(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	t, err := a.store.targetByID(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.log.Warn("admin_rdp_export_failed", "error", err)
		http.Error(w, "导出失败，请稍后重试", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/x-rdp")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.rdp"`, id))
	_, _ = fmt.Fprint(w, a.settings.profile(t))
}
