package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

type certificates struct {
	settings  settings
	log       *slog.Logger
	roots     *x509.CertPool
	mu        sync.RWMutex
	file      *tls.Certificate
	current   *x509.Certificate
	lastError string
}

type certificateHealth struct {
	Ready   bool      `json:"ready"`
	Expires time.Time `json:"expires,omitempty"`
	Warning string    `json:"warning,omitempty"`
}

func rootsFor(file string) (*x509.CertPool, error) {
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	if file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(data) {
			return nil, errors.New("CA file does not contain a certificate")
		}
	}
	return roots, nil
}

func (c *certificates) verify(pair *tls.Certificate) (*x509.Certificate, error) {
	if len(pair.Certificate) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: c.settings.host,
		Roots: c.roots, Intermediates: intermediates}); err != nil {
		return nil, err
	}
	return leaf, nil
}

func (c *certificates) record(pair *tls.Certificate, leaf *x509.Certificate, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		if c.lastError != err.Error() {
			c.log.Warn("certificate_error", "event", "certificate_error", "error", err.Error())
		}
		c.lastError = err.Error()
		return
	}
	if pair != nil {
		c.file = pair
	}
	if c.current == nil || !bytes.Equal(c.current.Raw, leaf.Raw) || c.lastError != "" {
		c.log.Info("certificate_loaded", "event", "certificate_loaded", "expires", leaf.NotAfter.UTC())
	}
	c.current, c.lastError = leaf, ""
}

func (c *certificates) status() certificateHealth {
	c.mu.RLock()
	defer c.mu.RUnlock()
	s := certificateHealth{Warning: c.lastError}
	if c.current != nil {
		s.Expires = c.current.NotAfter.UTC()
		s.Ready = time.Now().Before(s.Expires)
		if s.Warning == "" && time.Until(s.Expires) < 14*24*time.Hour {
			s.Warning = "certificate expires within 14 days"
		}
	}
	return s
}

func (c *certificates) loadFiles() error {
	pair, err := tls.LoadX509KeyPair(c.settings.cert, c.settings.certKey)
	if err != nil {
		c.record(nil, nil, err)
		return err
	}
	leaf, err := c.verify(&pair)
	c.record(&pair, leaf, err)
	return err
}

func (c *certificates) periodic(ctx context.Context, period time.Duration, work func()) {
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			work()
		}
	}
}

func certificateBinding(leaf *x509.Certificate) []byte {
	var digest []byte
	switch leaf.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		sum := sha512.Sum384(leaf.Raw)
		digest = sum[:]
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		sum := sha512.Sum512(leaf.Raw)
		digest = sum[:]
	default:
		sum := sha256.Sum256(leaf.Raw)
		digest = sum[:]
	}
	data := append([]byte("tls-server-end-point:"), digest...)
	binding := make([]byte, 20, 20+len(data))
	put32(binding[16:], uint32(len(data)))
	sum := md5.Sum(append(binding, data...))
	return sum[:]
}

type acmeTransport struct{ log *slog.Logger }

func (t acmeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	reply, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		t.log.Warn("acme_request_failed", "event", "acme_request_failed", "error", err.Error())
	} else if reply.StatusCode >= 400 {
		t.log.Warn("acme_http_error", "event", "acme_http_error", "status", reply.StatusCode)
	}
	return reply, err
}

func acmeDirectoryURL(directory string) string {
	if directory == "staging" {
		return "https://acme-staging-v02.api.letsencrypt.org/directory"
	}
	return acme.LetsEncryptURL
}

func configureCertificates(ctx context.Context, s settings, log *slog.Logger) (*certificates, *tls.Config, http.Handler, func() <-chan struct{}, error) {
	roots, err := rootsFor(s.ca)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	c := &certificates{settings: s, log: log, roots: roots}
	var handler http.Handler
	var warm func() <-chan struct{}
	getPair := func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) { return currentFile(c) }
	switch s.mode {
	case "files":
		if err := c.loadFiles(); err != nil {
			return nil, nil, nil, nil, err
		}
		go c.periodic(ctx, 2*time.Second, func() { _ = c.loadFiles() })
	case "acme":
		cache := filepath.Join(s.state, "acme-"+s.acmeDirectory)
		if err := os.MkdirAll(cache, 0700); err != nil {
			return nil, nil, nil, nil, err
		}
		manager := autocert.Manager{
			Prompt: func(string) bool { return s.acmeTerms },
			Cache:  autocert.DirCache(cache), Email: s.acmeEmail, HostPolicy: autocert.HostWhitelist(s.host),
			Client: &acme.Client{DirectoryURL: acmeDirectoryURL(s.acmeDirectory),
				HTTPClient: &http.Client{Transport: acmeTransport{log}}},
		}
		handler = manager.HTTPHandler(http.NotFoundHandler())
		getPair = manager.GetCertificate
		probe := func() {
			pair, err := getPair(&tls.ClientHelloInfo{ServerName: s.host})
			if err != nil {
				c.record(nil, nil, err)
				return
			}
			leaf, err := c.verify(pair)
			c.record(pair, leaf, err)
		}
		warm = func() <-chan struct{} {
			go probe()
			go c.periodic(ctx, 5*time.Minute, probe)
			return nil
		}
	case "acme-dns":
		manager := newDNSCertificateManager(c)
		if err := manager.load(ctx); err != nil && !errors.Is(err, autocert.ErrCacheMiss) {
			c.record(nil, nil, err)
		}
		warm = func() <-chan struct{} {
			done := make(chan struct{})
			go func() {
				defer close(done)
				manager.run(ctx)
			}()
			return done
		}
	}
	t := &tls.Config{
		MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
		SessionTicketsDisabled: true,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != "" && normalizedHost(hello.ServerName) != s.host {
				return nil, errors.New("unexpected gateway server name")
			}
			pair, err := getPair(hello)
			var leaf *x509.Certificate
			if s.mode == "acme" {
				if err == nil {
					leaf, err = c.verify(pair)
				}
				c.record(pair, leaf, err)
				if err != nil {
					fallback, oldErr := currentFile(c)
					if oldErr != nil || hello.SupportsCertificate(fallback) != nil {
						return nil, fmt.Errorf("ACME certificate unavailable: %w", err)
					}
					pair = fallback
				}
			} else if err != nil {
				return nil, err
			}
			if leaf == nil {
				leaf = pair.Leaf
			}
			if leaf == nil {
				leaf, err = x509.ParseCertificate(pair.Certificate[0])
				if err != nil {
					return nil, err
				}
			}
			if p, ok := hello.Conn.(*peer); ok {
				p.binding = certificateBinding(leaf)
			}
			return pair, nil
		},
	}
	return c, t, handler, warm, nil
}

func currentFile(c *certificates) (*tls.Certificate, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.file == nil || !time.Now().Before(c.current.NotAfter) {
		return nil, errors.New("no valid gateway certificate")
	}
	return c.file, nil
}
