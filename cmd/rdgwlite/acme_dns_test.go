package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDNS01SettingsDoNotRequireHTTPPort(t *testing.T) {
	t.Setenv("RDGWLITE_GATEWAY", "rdgw.test.example")
	t.Setenv("RDGWLITE_TLS", "acme-dns")
	t.Setenv("RDGWLITE_ACME_DNS_ZONE_ID", strings.Repeat("a", 32))
	t.Setenv("RDGWLITE_ACME_DNS_TOKEN_FILE", "cloudflare.token")
	t.Setenv("RDGWLITE_HTTP_LISTEN", "unused")
	if _, err := loadSettings(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RDGWLITE_TLS", "acme")
	if _, err := loadSettings(); err == nil {
		t.Fatal("HTTP-01 accepted an invalid HTTP listener address")
	}
}

type dnsFallbackTransport struct{ hosts []string }

func (f *dnsFallbackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.hosts = append(f.hosts, req.URL.Host)
	if req.URL.Host == "cloudflare-dns.com" {
		return nil, errors.New("fixture primary resolver unavailable")
	}
	if req.URL.Host != "doh.pub" || req.URL.Query().Get("name") != "_acme-challenge.rdgw.example.net" ||
		req.URL.Query().Get("type") != "TXT" || req.Header.Get("Accept") != "application/dns-json" ||
		req.Header.Get("Authorization") != "" {
		return nil, errors.New("unexpected fallback request")
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(
		`{"Status":0,"Answer":[{"name":"_acme-challenge.rdgw.example.net.","type":16,"data":"\"fixture-value\""}]}`,
	))}, nil
}

func TestPublicTXTResolverFallback(t *testing.T) {
	transport := &dnsFallbackTransport{}
	dns := cloudflareDNS{token: "fixture-token", http: &http.Client{Transport: transport}}
	found, err := dns.lookupTXT(t.Context(), "_acme-challenge.rdgw.example.net", "fixture-value")
	if err != nil || !found || strings.Join(transport.hosts, ",") != "cloudflare-dns.com,doh.pub" {
		t.Fatalf("DNS fallback failed: found=%t error=%v hosts=%v", found, err, transport.hosts)
	}
}

type pebbleDNSTransport struct {
	pebble     *pebbleTransport
	management string
	browser    *http.Client
	name       string
	value      string
	adds       atomic.Int64
	deletes    atomic.Int64
}

func (p *pebbleDNSTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	reply := func(value any) (*http.Response, error) {
		body, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
	}
	switch req.URL.Hostname() {
	case "acme-staging-v02.api.letsencrypt.org":
		return p.pebble.RoundTrip(req)
	case "api.cloudflare.com":
		if req.Header.Get("Authorization") != "Bearer "+strings.Repeat("t", 40) {
			return nil, errors.New("fixture did not receive the API token")
		}
		const id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		switch req.Method {
		case http.MethodPost:
			var record struct{ Type, Name, Content string }
			if err := json.NewDecoder(req.Body).Decode(&record); err != nil {
				return nil, err
			}
			if record.Type != "TXT" || record.Name != "_acme-challenge."+testHost {
				return nil, errors.New("unexpected DNS challenge record")
			}
			if err := p.updateDNS(req.Context(), "set-txt", map[string]string{"host": record.Name + ".", "value": record.Content}); err != nil {
				return nil, err
			}
			p.name, p.value = record.Name, record.Content
			p.adds.Add(1)
		case http.MethodDelete:
			if !strings.HasSuffix(req.URL.Path, "/"+id) {
				return nil, errors.New("cleanup attempted to delete an unexpected record ID")
			}
			if err := p.updateDNS(req.Context(), "clear-txt", map[string]string{"host": p.name + "."}); err != nil {
				return nil, err
			}
			p.name, p.value = "", ""
			p.deletes.Add(1)
		default:
			return nil, errors.New("unexpected Cloudflare method")
		}
		return reply(map[string]any{"success": true, "result": map[string]string{"id": id}})
	case "cloudflare-dns.com":
		if req.Header.Get("Authorization") != "" || req.URL.Query().Get("name") != p.name || p.value == "" {
			return nil, errors.New("unexpected public TXT lookup")
		}
		records := []map[string]any{{"name": p.name + ".", "type": 16, "data": fmt.Sprintf("%q", p.value)}}
		return reply(map[string]any{"Status": 0, "Answer": records})
	default:
		return nil, errors.New("unexpected network destination in DNS-01 fixture")
	}
}

func (p *pebbleDNSTransport) updateDNS(ctx context.Context, method string, record map[string]string) error {
	body, err := json.Marshal(record)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+p.management+"/"+method, bytes.NewReader(body))
	if err != nil {
		return err
	}
	resp, err := p.browser.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("test DNS management returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func TestPebbleDNSACME(t *testing.T) {
	api := os.Getenv("RDGWLITE_TEST_PEBBLE_API")
	management := os.Getenv("RDGWLITE_TEST_PEBBLE_DNS_MANAGEMENT")
	if api == "" || management == "" {
		t.Skip("Pebble DNS fixture")
	}
	for _, address := range []string{api, management} {
		if host, _, err := net.SplitHostPort(address); err != nil || host != "127.0.0.1" {
			t.Fatal("use loopback Pebble and test DNS endpoints")
		}
	}
	roots, err := rootsFor(os.Getenv("RDGWLITE_TEST_PEBBLE_API_CA"))
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", api)
		},
	}
	defer transport.CloseIdleConnections()
	managementTransport := &http.Transport{}
	defer managementTransport.CloseIdleConnections()
	fixture := &pebbleDNSTransport{
		pebble: &pebbleTransport{endpoint: api, http: transport}, management: management,
		browser: &http.Client{Transport: managementTransport, Timeout: 3 * time.Second},
	}
	original := http.DefaultTransport
	http.DefaultTransport = fixture
	defer func() { http.DefaultTransport = original }()

	store, s := newTestStore(t)
	s.mode, s.acmeDirectory, s.acmeTerms = "acme-dns", "staging", true
	s.ca = os.Getenv("RDGWLITE_TEST_PEBBLE_ROOT")
	s.acmeDNSZoneID, s.acmeDNSToken = strings.Repeat("a", 32), filepath.Join(s.state, "cloudflare.token")
	s.listen = freeLoopback(t)
	if err := os.WriteFile(s.acmeDNSToken, []byte(strings.Repeat("t", 40)), 0600); err != nil {
		t.Fatal(err)
	}
	obstructed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer obstructed.Close()
	s.httpListen = obstructed.Addr().String()
	issuerRoots, err := rootsFor(s.ca)
	if err != nil {
		t.Fatal(err)
	}

	start := func() func() {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- service(ctx, s, store, slog.Default()) }()
		return func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("gateway stopped with error: %v", err)
				}
			case <-time.After(6 * time.Second):
				t.Error("gateway did not stop")
			}
		}
	}
	fetch := func(previous *x509.Certificate, timeout time.Duration) *x509.Certificate {
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", s.listen, &tls.Config{
				ServerName: s.host, RootCAs: issuerRoots, MinVersion: tls.VersionTLS12,
			})
			if err == nil {
				leaf := conn.ConnectionState().PeerCertificates[0]
				conn.Close()
				if previous == nil || leaf.SerialNumber.Cmp(previous.SerialNumber) != 0 {
					return leaf
				}
			}
			time.Sleep(150 * time.Millisecond)
		}
		t.Fatal("expected a newly issued DNS-01 certificate")
		return nil
	}

	var renewed *x509.Certificate
	func() {
		stop := start()
		defer stop()
		first := fetch(nil, 15*time.Second)
		renewed = fetch(first, 55*time.Second)
	}()
	if fixture.adds.Load() < 2 || fixture.adds.Load() != fixture.deletes.Load() {
		t.Fatalf("expected issuance and renewal to clean up their TXT records, got %d additions and %d deletions",
			fixture.adds.Load(), fixture.deletes.Load())
	}
	fixture.pebble.offline.Store(true)
	stop := start()
	defer stop()
	afterRestart := fetch(nil, 5*time.Second)
	if afterRestart.SerialNumber.Cmp(renewed.SerialNumber) != 0 {
		t.Fatal("gateway did not serve the cached renewed certificate after restart")
	}
}
