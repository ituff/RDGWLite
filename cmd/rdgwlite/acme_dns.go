package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

type dnsCertificateManager struct {
	certs    *certificates
	cache    autocert.DirCache
	certName string
	http     *http.Client
}

func newDNSCertificateManager(c *certificates) *dnsCertificateManager {
	return &dnsCertificateManager{
		certs:    c,
		cache:    autocert.DirCache(filepath.Join(c.settings.state, "acme-dns-"+c.settings.acmeDirectory)),
		certName: fmt.Sprintf("%x.pem", sha256.Sum256([]byte(c.settings.host))),
		http:     &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

func (m *dnsCertificateManager) load(ctx context.Context) error {
	data, err := m.cache.Get(ctx, m.certName)
	if err != nil {
		return err
	}
	return m.accept(ctx, data, false)
}

func (m *dnsCertificateManager) accept(ctx context.Context, data []byte, save bool) error {
	pair, err := tls.X509KeyPair(data, data)
	if err != nil {
		return err
	}
	leaf, err := m.certs.verify(&pair)
	if err != nil {
		return err
	}
	if save {
		if err := m.cache.Put(ctx, m.certName, data); err != nil {
			return err
		}
	}
	m.certs.record(&pair, leaf, nil)
	return nil
}

func (m *dnsCertificateManager) renewalAt() time.Time {
	m.certs.mu.RLock()
	defer m.certs.mu.RUnlock()
	leaf := m.certs.current
	if leaf == nil {
		return time.Time{}
	}
	renewBefore := min(30*24*time.Hour, leaf.NotAfter.Sub(leaf.NotBefore)/3)
	return leaf.NotAfter.Add(-renewBefore)
}

func (m *dnsCertificateManager) run(ctx context.Context) {
	retry := 5 * time.Minute
	for ctx.Err() == nil {
		delay := min(time.Hour, time.Until(m.renewalAt()))
		if delay <= 0 {
			attempt, cancel := context.WithTimeout(ctx, 9*time.Minute)
			data, err := m.obtain(attempt)
			if err == nil {
				err = m.accept(attempt, data, true)
			}
			cancel()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				m.certs.record(nil, nil, fmt.Errorf("DNS-01: %w", err))
				delay = retry
				retry = min(time.Hour, 2*retry)
			} else {
				retry = 5 * time.Minute
				delay = min(time.Hour, time.Until(m.renewalAt()))
				if delay <= 0 {
					delay = retry
				}
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (m *dnsCertificateManager) accountKey(ctx context.Context) (*ecdsa.PrivateKey, error) {
	const name = "account.key"
	data, err := m.cache.Get(ctx, name)
	if errors.Is(err, autocert.ErrCacheMiss) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		data, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
		return key, m.cache.Put(ctx, name, data)
	}
	if err != nil {
		return nil, err
	}
	return x509.ParseECPrivateKey(data)
}

func (m *dnsCertificateManager) obtain(ctx context.Context) ([]byte, error) {
	s := m.certs.settings
	if !s.acmeTerms {
		return nil, errors.New("accept the ACME terms before requesting a certificate")
	}
	token, err := readDNSAPIToken(s.acmeDNSToken)
	if err != nil {
		return nil, err
	}
	key, err := m.accountKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("ACME account key: %w", err)
	}
	issuer := &acme.Client{
		Key: key, DirectoryURL: acmeDirectoryURL(s.acmeDirectory),
		HTTPClient: &http.Client{Transport: acmeTransport{m.certs.log}, Timeout: 30 * time.Second},
	}
	account := &acme.Account{}
	if s.acmeEmail != "" {
		account.Contact = []string{"mailto:" + s.acmeEmail}
	}
	if _, err := issuer.Register(ctx, account, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("register ACME account: %w", err)
	}
	order, err := issuer.AuthorizeOrder(ctx, acme.DomainIDs(s.host))
	if err != nil {
		return nil, fmt.Errorf("create ACME order: %w", err)
	}
	dns := cloudflareDNS{zoneID: s.acmeDNSZoneID, token: token, http: m.http}
	for _, authURL := range order.AuthzURLs {
		if err := m.authorize(ctx, issuer, dns, authURL); err != nil {
			return nil, err
		}
	}
	if _, err := issuer.WaitOrder(ctx, order.URI); err != nil {
		return nil, fmt.Errorf("wait for ACME order: %w", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{s.host}}, leafKey)
	if err != nil {
		return nil, err
	}
	chain, _, err := issuer.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return nil, fmt.Errorf("finalize ACME order: %w", err)
	}
	der, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, err
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	for _, cert := range chain {
		data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})...)
	}
	return data, nil
}

func (m *dnsCertificateManager) authorize(ctx context.Context, issuer *acme.Client, dns cloudflareDNS, authURL string) error {
	auth, err := issuer.GetAuthorization(ctx, authURL)
	if err != nil {
		return fmt.Errorf("read ACME authorization: %w", err)
	}
	host := m.certs.settings.host
	if auth.Identifier.Type != "dns" || auth.Identifier.Value != host {
		return errors.New("unexpected ACME authorization identifier")
	}
	if auth.Status == acme.StatusValid {
		return nil
	}
	for _, challenge := range auth.Challenges {
		if challenge.Type != "dns-01" {
			continue
		}
		record, err := issuer.DNS01ChallengeRecord(challenge.Token)
		if err != nil {
			return err
		}
		name := "_acme-challenge." + host
		id, err := dns.createTXT(ctx, name, record)
		if err != nil {
			return fmt.Errorf("publish DNS-01 TXT record: %w", err)
		}
		defer func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
			defer cancel()
			if err := dns.deleteTXT(cleanup, id); err != nil {
				m.certs.log.Warn("dns_challenge_cleanup_failed", "name", name, "error", err)
			}
		}()
		if err := dns.waitForTXT(ctx, name, record); err != nil {
			return err
		}
		if _, err := issuer.Accept(ctx, challenge); err != nil {
			return fmt.Errorf("submit DNS-01 challenge: %w", err)
		}
		if _, err := issuer.WaitAuthorization(ctx, authURL); err != nil {
			return fmt.Errorf("validate DNS-01 challenge: %w", err)
		}
		return nil
	}
	return errors.New("ACME server did not offer DNS-01 validation")
}
