package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const webTLSDirPrefix = "web-tls-"

type webDeployment struct {
	Host, TLSMode, ACMEEnv, ACMEEmail, DNSZone string
	HTTPSPort, UDPPort                         uint16
	ACMETerms, RequireCBT, ClearCA             bool
	CertDir, CADir, TokenDir                   string
}

type restartForDeployment struct {
	config webDeployment
	staged string
}

func (*restartForDeployment) Error() string { return "reload requested by web administrator" }

func activeDeployment(ctx context.Context, db *store) (*webDeployment, error) {
	var data []byte
	err := db.db.QueryRowContext(ctx, "SELECT config FROM web_deployment WHERE id=1").Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var config webDeployment
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, err
	}
	return &config, nil
}

func saveDeployment(ctx context.Context, db *store, config webDeployment) error {
	data, err := json.Marshal(config)
	if err != nil {
		return err
	}
	return db.change(ctx, `INSERT INTO web_deployment VALUES(1,?)
 ON CONFLICT(id) DO UPDATE SET config=excluded.config`, string(data))
}

func deploymentFromSettings(s settings) webDeployment {
	publicPort := uint16(443)
	if _, port, err := net.SplitHostPort(s.authority); err == nil {
		publicPort, _ = parsePort(port)
	}
	return webDeployment{
		Host: s.host, HTTPSPort: publicPort, UDPPort: s.udpPort, TLSMode: s.mode,
		ACMEEnv: s.acmeDirectory, ACMEEmail: s.acmeEmail, DNSZone: s.acmeDNSZoneID,
		ACMETerms: s.acmeTerms, RequireCBT: s.requireCBT,
	}
}

func webTLSDir(state, name string) string {
	if name == "" || !strings.HasPrefix(name, webTLSDirPrefix) || filepath.Base(name) != name {
		return ""
	}
	return filepath.Join(state, name)
}

func (c *webDeployment) apply(base settings) (settings, error) {
	if c == nil {
		return base, nil
	}
	host, err := dnsName(c.Host, true)
	if err != nil || setupLocalHost(host) || c.HTTPSPort == 0 {
		return base, errors.New("请填写有效的网关域名和客户端 HTTPS 端口")
	}
	base.host, base.authority = host, gatewayAuthority(host, c.HTTPSPort)
	base.udpPort, base.requireCBT = c.UDPPort, c.RequireCBT
	if base.udpPort != 0 && base.udpListenPort == 0 {
		base.udpListenPort, err = parsePort(env("UDP_LISTEN_PORT", "3391"))
		if err != nil {
			return base, fmt.Errorf("RDGWLITE_UDP_LISTEN_PORT: %w", err)
		}
	}
	base.mode, base.acmeDirectory, base.acmeEmail = c.TLSMode, c.ACMEEnv, c.ACMEEmail
	base.acmeTerms, base.acmeDNSZoneID = c.ACMETerms, c.DNSZone
	for _, dir := range []string{c.CertDir, c.CADir, c.TokenDir} {
		if dir != "" && webTLSDir(base.state, dir) == "" {
			return base, errors.New("invalid web TLS directory")
		}
	}
	if dir := webTLSDir(base.state, c.CertDir); dir != "" {
		base.cert, base.certKey = filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	}
	if dir := webTLSDir(base.state, c.CADir); dir != "" {
		base.ca = filepath.Join(dir, "ca.pem")
	} else if c.ClearCA {
		base.ca = ""
	}
	if dir := webTLSDir(base.state, c.TokenDir); dir != "" {
		base.acmeDNSToken = filepath.Join(dir, "cloudflare.token")
	}
	if err := base.validateTLSMode(); err != nil {
		return base, err
	}
	return base, base.validateListeners()
}

func validateDeploymentTLS(s settings) error {
	roots, err := rootsFor(s.ca)
	if err != nil {
		return err
	}
	if s.mode == "files" {
		pair, err := tls.LoadX509KeyPair(s.cert, s.certKey)
		if err != nil {
			return errors.New("请提供完整的 PEM 证书链和匹配的未加密私钥")
		}
		certs := certificates{settings: s, roots: roots}
		if _, err := certs.verify(&pair); err != nil {
			return fmt.Errorf("证书验证失败：%w", err)
		}
		return nil
	}
	if err := validateACMEOptions(s.acmeDirectory, s.acmeEmail, s.acmeTerms); err != nil {
		return err
	}
	if s.mode == "acme-dns" {
		if _, err := readDNSAPIToken(s.acmeDNSToken); err != nil {
			return fmt.Errorf("Cloudflare API Token：%w", err)
		}
	}
	return nil
}

func (g *gateway) prepareDeployment(ctx context.Context, form url.Values) (*restartForDeployment, error) {
	current, err := activeDeployment(ctx, g.store)
	if err != nil {
		return nil, err
	}
	config := deploymentFromSettings(g.settings)
	if current != nil {
		config.CertDir, config.CADir, config.TokenDir = current.CertDir, current.CADir, current.TokenDir
		config.ClearCA = current.ClearCA
	}
	get := func(name string) string { return strings.TrimSpace(form.Get(name)) }
	config.Host, err = dnsName(get("host"), true)
	if err != nil || setupLocalHost(config.Host) {
		return nil, errors.New("请输入有效的网关完整域名")
	}
	config.HTTPSPort, err = parsePort(get("https"))
	if err != nil {
		return nil, errors.New("客户端 HTTPS 端口须为 1–65535")
	}
	config.UDPPort = 0
	if udp := get("udp"); udp != "0" {
		config.UDPPort, err = parsePort(udp)
		if err != nil {
			return nil, errors.New("客户端 UDP 端口须为 1–65535，输入 0 可关闭")
		}
	}
	config.TLSMode, config.RequireCBT = get("tls_mode"), get("cbt") == "on"
	if config.TLSMode != "files" {
		config.ACMEEnv, config.ACMEEmail, config.ACMETerms = get("acme_env"), get("email"), get("terms") == "on"
		if config.TLSMode == "acme-dns" {
			config.DNSZone = strings.ToLower(get("zone"))
		}
	}
	files := make(map[string]string)
	if config.TLSMode == "files" {
		cert, key := get("cert"), get("key")
		if (cert == "") != (key == "") {
			return nil, errors.New("请同时填写证书链和私钥")
		}
		if cert != "" {
			files["fullchain.pem"], files["privkey.pem"] = cert, key
		}
	}
	if ca := get("ca"); ca != "" {
		files["ca.pem"], config.ClearCA = ca, false
	} else if get("clear_ca") == "on" {
		config.CADir, config.ClearCA = "", true
	}
	if token := get("token"); config.TLSMode == "acme-dns" && token != "" {
		if !cloudflareToken.MatchString(token) {
			return nil, errors.New("Cloudflare API Token 格式无效")
		}
		files["cloudflare.token"] = token
	}
	if len(files["fullchain.pem"])+len(files["privkey.pem"])+len(files["ca.pem"]) > 128<<10 {
		return nil, errors.New("证书、私钥和 CA 的总大小不能超过 128 KiB")
	}
	request := &restartForDeployment{config: config}
	keep := false
	defer func() {
		if !keep {
			pruneWebTLS(g.settings.state, []string{request.staged}, nil)
		}
	}()
	if len(files) > 0 {
		dir, err := os.MkdirTemp(g.settings.state, webTLSDirPrefix)
		if err != nil {
			return nil, err
		}
		request.staged = filepath.Base(dir)
		for name, content := range files {
			if err := writeSetupFile(filepath.Join(dir, name), []byte(content)); err != nil {
				return nil, err
			}
		}
		if files["fullchain.pem"] != "" {
			request.config.CertDir = request.staged
		}
		if files["ca.pem"] != "" {
			request.config.CADir = request.staged
		}
		if files["cloudflare.token"] != "" {
			request.config.TokenDir = request.staged
		}
	}
	s, err := request.config.apply(g.settings)
	if err != nil {
		return nil, err
	}
	if err := validateDeploymentTLS(s); err != nil {
		return nil, err
	}
	keep = true
	return request, nil
}

func (c *webDeployment) assetDirs() []string {
	if c == nil {
		return nil
	}
	return []string{c.CertDir, c.CADir, c.TokenDir}
}

func pruneWebTLS(state string, old, keep []string) {
	for _, name := range old {
		dir := webTLSDir(state, name)
		if dir != "" && !slices.Contains(keep, name) {
			_ = os.RemoveAll(dir)
		}
	}
}
