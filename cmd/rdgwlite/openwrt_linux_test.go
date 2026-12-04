package main

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestOpenWrtCredentialKeyInitialization(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "credential.key")
	var calls sync.WaitGroup
	for range 8 {
		calls.Go(func() {
			if err := ensureOpenWrtKey(key); err != nil {
				t.Error(err)
			}
		})
	}
	calls.Wait()
	if _, err := readKey(key); err != nil {
		t.Fatal(err)
	}
	store, err := openStore(t.Context(), dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if err := ensureOpenWrtKey(key); err == nil {
		t.Fatal("generated a replacement key for an existing database")
	}
	if _, err := os.Lstat(key); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected credential key after rejected initialization: %v", err)
	}
}

func TestOpenWrtCertificateImportKeepsValidBundle(t *testing.T) {
	dir := t.TempDir()
	source := t.TempDir()
	s := settings{host: testHost, cert: filepath.Join(source, "cert.pem"), certKey: filepath.Join(source, "key.pem")}
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	upload := func() openWrtRPCRequest {
		testCert(t, s, x509.NewCertPool())
		cert := read(s.cert)
		return openWrtRPCRequest{Certificate: cert, Key: read(s.certKey), CA: cert}
	}
	first := upload()
	if err := installOpenWrtCertificate(dir, s.host, first); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(dir, "current")
	if got := read(filepath.Join(current, "privkey.pem")); got != first.Key {
		t.Fatal("published private key differs from upload")
	}
	second := upload()
	rejected := second
	rejected.Key = first.Key
	if err := installOpenWrtCertificate(dir, s.host, rejected); err == nil {
		t.Fatal("accepted a certificate with the wrong private key")
	}
	if got := read(filepath.Join(current, "fullchain.pem")); got != first.Certificate {
		t.Fatal("failed upload replaced the active certificate")
	}
	if err := installOpenWrtCertificate(dir, s.host, second); err != nil {
		t.Fatal(err)
	}
	if got := read(filepath.Join(current, "fullchain.pem")); got != second.Certificate {
		t.Fatal("certificate rotation did not publish the new certificate")
	}
	if bundles, err := filepath.Glob(filepath.Join(dir, "bundle-*")); err != nil || len(bundles) != 1 {
		t.Fatalf("unexpected certificate generations: %v, %v", bundles, err)
	}
}
