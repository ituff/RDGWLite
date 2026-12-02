package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

type pebbleTransport struct {
	endpoint string
	offline  atomic.Bool
	failures atomic.Int64
	http     *http.Transport
}

func (p *pebbleTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Hostname() != "acme-staging-v02.api.letsencrypt.org" {
		return nil, errors.New("unexpected ACME fixture host")
	}
	if p.offline.Load() {
		p.failures.Add(1)
		return nil, errors.New("isolated ACME fixture is unavailable")
	}
	if r.URL.Path == "/directory" {
		r = r.Clone(r.Context())
		r.URL.Path = "/dir"
	}
	return p.http.RoundTrip(r)
}

func TestPebbleACME(t *testing.T) {
	endpoint := os.Getenv("RDGWLITE_TEST_PEBBLE_API")
	if endpoint == "" {
		t.Skip("Pebble fixture")
	}
	apiHost, _, err := net.SplitHostPort(endpoint)
	if err != nil || apiHost != "127.0.0.1" {
		t.Fatal("use a loopback Pebble fixture")
	}
	apiCA, err := rootsFor(os.Getenv("RDGWLITE_TEST_PEBBLE_API_CA"))
	if err != nil {
		t.Fatal(err)
	}
	transport := &pebbleTransport{endpoint: endpoint}
	transport.http = &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: apiCA, ServerName: "localhost", MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", transport.endpoint)
		},
	}
	original := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = original; transport.http.CloseIdleConnections() })

	database, s := newTestStore(t)
	s.mode, s.acmeDirectory, s.acmeTerms = "acme", "staging", true
	s.ca = os.Getenv("RDGWLITE_TEST_PEBBLE_ROOT")
	s.listen, s.httpListen = freeLoopback(t), freeLoopback(t)
	validationAddress := os.Getenv("RDGWLITE_TEST_PEBBLE_CHALLENGE")
	validationHost, _, err := net.SplitHostPort(validationAddress)
	if err != nil || validationHost != "127.0.0.1" {
		t.Fatal("use a loopback Pebble validation port")
	}
	validationListener, err := net.Listen("tcp", validationAddress)
	if err != nil {
		t.Fatal(err)
	}
	var validated atomic.Int64
	proxy := &httputil.ReverseProxy{
		Transport: &http.Transport{},
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "http", Host: s.httpListen})
			r.Out.Host = r.In.Host
			// Emulate the Host header on the standard HTTP-01 port (80).
			if host, _, err := net.SplitHostPort(r.In.Host); err == nil {
				r.Out.Host = host
			}
		},
		ModifyResponse: func(r *http.Response) error {
			if r.StatusCode == http.StatusOK {
				validated.Add(1)
			}
			return nil
		},
	}
	validation := &http.Server{Handler: proxy, ReadHeaderTimeout: 2 * time.Second}
	go validation.Serve(validationListener)
	t.Cleanup(func() { _ = validation.Close() })
	serverRoots, err := rootsFor(s.ca)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	start := func() func() {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- service(ctx, s, database, log) }()
		return func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("service exited with error: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Error("service did not shut down")
			}
		}
	}
	fetch := func() (*x509.Certificate, error) {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", s.listen, &tls.Config{
			ServerName: s.host, RootCAs: serverRoots, MinVersion: tls.VersionTLS12,
		})
		if err != nil {
			return nil, err
		}
		defer c.Close()
		return c.ConnectionState().PeerCertificates[0], nil
	}
	waitFor := func(timeout time.Duration, previous *x509.Certificate) *x509.Certificate {
		t.Helper()
		var last error
		for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
			cert, err := fetch()
			if err != nil {
				last = err
				continue
			}
			if previous == nil || cert.SerialNumber.Cmp(previous.SerialNumber) != 0 {
				return cert
			}
		}
		t.Fatalf("certificate issuance or renewal timed out: %v", last)
		return nil
	}
	stop := start()
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	first := waitFor(45*time.Second, nil)
	if validated.Load() == 0 {
		t.Fatal("no HTTP-01 validation requests succeeded")
	}
	t.Logf("HTTP-01 certificate issued with %s validity", first.NotAfter.Sub(first.NotBefore))
	if err := verifyGateway(t.Context(), s); err != nil {
		t.Fatal(err)
	}

	renewed := waitFor(150*time.Second, first)
	t.Logf("HTTP-01 certificate renewed at %s", renewed.NotBefore.UTC())
	transport.offline.Store(true)
	for deadline := time.Now().Add(100 * time.Second); transport.failures.Load() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("renewal did not attempt to contact the offline CA")
		}
		time.Sleep(250 * time.Millisecond)
	}
	stillValid, err := fetch()
	if err != nil || stillValid.SerialNumber.Cmp(renewed.SerialNumber) != 0 {
		t.Fatalf("renewal failure interrupted existing certificate service: %v", err)
	}
	t.Log("a renewal error retained the existing valid certificate")
	stop()
	stop = nil

	stop = start()
	cached := waitFor(15*time.Second, nil)
	if cached.SerialNumber.Cmp(renewed.SerialNumber) != 0 {
		t.Fatal("restart did not reuse the renewed certificate while the CA was offline")
	}
	if err := verifyGateway(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	t.Log("the renewed certificate survived service restart with an unavailable CA")
}

func freeLoopback(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}
