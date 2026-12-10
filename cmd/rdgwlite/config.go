package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type settings struct {
	host, listen, httpListen, authority string
	state, key, cert, certKey, ca       string
	controlSocket, adminListen          string
	mode, acmeDirectory, acmeEmail      string
	acmeDNSZoneID, acmeDNSToken         string
	requireCBT, acmeTerms               bool
	directTargets                       bool
	directPolicy                        string
	directAllowlist                     []string
	udpPort, udpListenPort              uint16
	maxSessions, perUser, maxClients    int
	idle                                time.Duration
	localCertificate                    *tls.Certificate
}

func env(key, fallback string) string {
	if value := os.Getenv("RDGWLITE_" + key); value != "" {
		return value
	}
	return fallback
}

func loadSettings() (settings, error) {
	return parseSettings(env)
}

func parseSettings(get func(string, string) string) (settings, error) {
	var s settings
	var err error
	if s.host, err = dnsName(get("GATEWAY", ""), true); err != nil {
		return s, fmt.Errorf("RDGWLITE_GATEWAY: %w", err)
	}
	s.state = get("STATE_DIR", "/var/lib/rdgwlite")
	s.controlSocket = get("CONTROL_SOCKET", "")
	s.key = get("KEY_FILE", "/secrets/credential.key")
	s.cert = get("CERT_FILE", "/certs/fullchain.pem")
	s.certKey = get("CERT_KEY_FILE", "/certs/privkey.pem")
	s.ca = get("CA_FILE", "")
	s.mode = get("TLS", "files")
	s.acmeDirectory = get("ACME_DIRECTORY", "production")
	s.acmeEmail = get("ACME_EMAIL", "")
	s.acmeTerms = get("ACME_ACCEPT_TERMS", "false") == "true"
	s.acmeDNSZoneID = strings.ToLower(get("ACME_DNS_ZONE_ID", ""))
	s.acmeDNSToken = get("ACME_DNS_TOKEN_FILE", "")
	switch get("TARGET_MODE", "registered") {
	case "registered":
	case "direct":
		s.directTargets = true
	default:
		return s, errors.New("RDGWLITE_TARGET_MODE must be registered or direct")
	}
	s.directPolicy = get("DIRECT_POLICY", "any")
	if s.directPolicy != "any" {
		if s.directPolicy != "allowlist" {
			return s, errors.New("RDGWLITE_DIRECT_POLICY must be any or allowlist")
		}
		s.directAllowlist, err = parseDirectAllowlist(get("DIRECT_ALLOWLIST", ""), true)
		if err != nil {
			return s, fmt.Errorf("RDGWLITE_DIRECT_ALLOWLIST: %w", err)
		}
	}
	if err := s.validateTLSMode(); err != nil {
		return s, err
	}
	s.requireCBT, err = strconv.ParseBool(get("REQUIRE_CBT", "true"))
	if err != nil {
		return s, errors.New("invalid REQUIRE_CBT")
	}
	s.listen = get("LISTEN", ":8443")
	s.httpListen = get("HTTP_LISTEN", ":8080")
	s.adminListen = get("ADMIN_LISTEN", "")
	if port := get("UDP_PORT", "0"); port != "0" {
		s.udpPort, err = parsePort(port)
		if err != nil {
			return s, fmt.Errorf("RDGWLITE_UDP_PORT: %w (or 0 to disable)", err)
		}
		s.udpListenPort, err = parsePort(get("UDP_LISTEN_PORT", strconv.Itoa(int(s.udpPort))))
		if err != nil {
			return s, fmt.Errorf("RDGWLITE_UDP_LISTEN_PORT: %w", err)
		}
	}
	if err := s.validateListeners(); err != nil {
		return s, err
	}
	if p, err := parsePort(get("HTTPS_PORT", "443")); err != nil {
		return s, err
	} else {
		s.authority = gatewayAuthority(s.host, p)
	}
	limits := []struct {
		key, fallback string
		min, max      int
		out           *int
	}{
		{"MAX_SESSIONS", "32", 1, 128, &s.maxSessions},
		{"PER_USER", "4", 1, 128, &s.perUser},
		{"MAX_CLIENTS", "192", 2, 1024, &s.maxClients},
	}
	for _, limit := range limits {
		n, err := strconv.Atoi(get(limit.key, limit.fallback))
		if err != nil || n < limit.min || n > limit.max {
			return s, fmt.Errorf("invalid RDGWLITE_%s", limit.key)
		}
		*limit.out = n
	}
	if s.perUser > s.maxSessions || s.maxClients < 2*s.maxSessions {
		return s, errors.New("session limits must fit the global connection budget")
	}
	s.idle, err = parseIdleTimeout(get("IDLE_TIMEOUT", "10m"))
	return s, err
}

func gatewayAuthority(host string, port uint16) string {
	if port == 443 {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

func (s settings) validateTLSMode() error {
	switch s.mode {
	case "files", "acme":
	case "acme-dns":
		if !cloudflareID.MatchString(s.acmeDNSZoneID) {
			return errors.New("DNS-01 requires a 32-character Cloudflare zone ID")
		}
		if s.acmeDNSToken == "" {
			return errors.New("DNS-01 requires a Cloudflare API token file")
		}
	default:
		return errors.New("TLS mode must be files, acme or acme-dns")
	}
	if s.mode != "files" && s.acmeDirectory != "production" && s.acmeDirectory != "staging" {
		return errors.New("ACME directory must be production or staging")
	}
	return nil
}

func (s settings) validateListeners() error {
	listeners := []string{s.listen}
	if s.adminListen != "" {
		listeners = append(listeners, s.adminListen)
	}
	if s.mode != "acme-dns" {
		listeners = append(listeners, s.httpListen)
	}
	for _, address := range listeners {
		_, p, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		if _, err := parsePort(p); err != nil {
			return err
		}
	}
	return nil
}

func parseIdleTimeout(value string) (time.Duration, error) {
	idle, err := time.ParseDuration(value)
	if err != nil || (idle != 0 && (idle < time.Second || idle > 24*time.Hour)) {
		return 0, errors.New("IDLE_TIMEOUT must be 0 (disabled) or between 1s and 24h")
	}
	return idle, nil
}

func parseDirectAllowlist(value string, required bool) ([]string, error) {
	var list []string
	for _, entry := range strings.Fields(value) {
		address, err := targetHost(entry)
		if err != nil || len(list) >= 256 {
			return nil, errors.New("allowlist must contain at most 256 valid IP addresses or hostnames")
		}
		if !slices.Contains(list, address) {
			list = append(list, address)
		}
	}
	if required && len(list) == 0 {
		return nil, errors.New("allowlist cannot be empty when allowlist mode is enabled")
	}
	return list, nil
}

func (s settings) controlPath() string {
	if s.controlSocket != "" {
		return s.controlSocket
	}
	return filepath.Join(s.state, "control.sock")
}

func (s settings) targetMode() string {
	if s.directTargets {
		return "direct"
	}
	return "registered"
}

func (s settings) directTargetAllowed(host string) bool {
	if s.directPolicy != "allowlist" {
		return true
	}
	address, err := targetHost(host)
	return err == nil && slices.Contains(s.directAllowlist, address)
}

var labelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var idPattern = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)

func identifier(value string) (string, error) {
	value = strings.ToLower(value)
	if !idPattern.MatchString(value) {
		return "", errors.New("identifier must start with a letter and have 1–32 ASCII letters, digits, dots, underscores or hyphens")
	}
	return value, nil
}

func dnsName(value string, fqdn bool) (string, error) {
	value = strings.TrimSuffix(strings.ToLower(value), ".")
	labels := strings.Split(value, ".")
	if len(value) > 253 || (fqdn && len(labels) < 2) {
		return "", errors.New("invalid DNS name")
	}
	for _, label := range labels {
		if !labelPattern.MatchString(label) {
			return "", errors.New("invalid DNS name")
		}
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return "", errors.New("expected a DNS name")
	}
	return value, nil
}

func parsePort(value string) (uint16, error) {
	port, err := strconv.ParseUint(value, 10, 16)
	if err != nil || port == 0 {
		return 0, errors.New("port must be between 1 and 65535")
	}
	return uint16(port), nil
}

func targetHost(value string) (string, error) {
	if unbracketed, ok := strings.CutPrefix(value, "["); ok {
		if host, ok := strings.CutSuffix(unbracketed, "]"); ok {
			value = host
		}
	}
	if ip, err := netip.ParseAddr(value); err == nil && ip.Zone() == "" {
		return ip.Unmap().String(), nil
	}
	return dnsName(value, false)
}

type target struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Port     uint16   `json:"port"`
	Address  string   `json:"address"`
	Networks []string `json:"networks"`
}

func makeTarget(id, name, endpoint, clientPort, networks string) (target, error) {
	var t target
	var err error
	if t.ID, err = identifier(id); err != nil {
		return t, err
	}
	if t.Name, err = dnsName(name, false); err != nil {
		return t, err
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return t, errors.New("address requires a host and TCP port")
	}
	if _, err := parsePort(port); err != nil {
		return t, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	} else if host, err = dnsName(host, false); err != nil {
		return t, err
	}
	if t.Port, err = parsePort(clientPort); err != nil {
		return t, err
	}
	t.Address = net.JoinHostPort(host, port)
	if networks == "" {
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return t, errors.New("DNS addresses require --networks with allowed CIDRs")
		}
		networks = netip.PrefixFrom(ip, ip.BitLen()).String()
	}
	for _, entry := range strings.Split(networks, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(entry))
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() || len(t.Networks) == 32 {
			return t, errors.New("invalid target CIDR or too many networks")
		}
		t.Networks = append(t.Networks, prefix.Masked().String())
	}
	return t, nil
}

var blockedTargetIPs = map[netip.Addr]bool{
	netip.MustParseAddr("100.100.100.200"): true,
	netip.MustParseAddr("168.63.129.16"):   true,
	netip.MustParseAddr("192.0.0.192"):     true,
	netip.MustParseAddr("fd00:ec2::254"):   true,
}

var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

type ipResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

func (t target) resolve(ctx context.Context, resolver ipResolver) ([]string, error) {
	return t.resolvePolicy(ctx, resolver, false)
}

func (t target) resolvePolicy(ctx context.Context, resolver ipResolver, direct bool) ([]string, error) {
	host, port, err := net.SplitHostPort(t.Address)
	if err != nil {
		return nil, err
	}
	if _, err := parsePort(port); err != nil {
		return nil, err
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		ips, err = resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 || len(ips) > 32 {
		return nil, errors.New("invalid number of target addresses")
	}
	prefixes := make([]netip.Prefix, 0, len(t.Networks))
	for _, network := range t.Networks {
		prefix, err := netip.ParsePrefix(network)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return nil, errors.New("invalid stored network")
		}
		prefixes = append(prefixes, prefix)
	}
	var endpoints []string
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.Zone() != "" || blockedTargetIPs[ip] {
			return nil, errors.New("target resolved to a prohibited address")
		}
		if direct && !ip.IsPrivate() && !sharedAddressSpace.Contains(ip) {
			return nil, errors.New("direct target must resolve to internal addresses")
		}
		allowed := direct && t.Networks == nil
		for _, prefix := range prefixes {
			allowed = allowed || prefix.Contains(ip)
		}
		if !allowed {
			return nil, errors.New("target resolved outside the registered networks")
		}
		endpoints = append(endpoints, net.JoinHostPort(ip.String(), port))
	}
	return endpoints, nil
}

func (s settings) profile(t target) string {
	return strings.Join([]string{
		"full address:s:" + net.JoinHostPort(t.Name, strconv.Itoa(int(t.Port))),
		"gatewayhostname:s:" + s.authority,
		"gatewayusagemethod:i:1", "gatewayprofileusagemethod:i:1",
		"gatewaycredentialssource:i:0", "promptcredentialonce:i:0",
		"enablecredsspsupport:i:1", "authentication level:i:1",
		"redirectclipboard:i:0", "redirectprinters:i:0", "drivestoredirect:s:", "",
	}, "\r\n")
}
