package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var (
	cloudflareID    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	cloudflareToken = regexp.MustCompile(`^[A-Za-z0-9._~+/\-]{20,256}={0,2}$`)
)

func readDNSAPIToken(path string) (string, error) {
	if path == "" {
		return "", errors.New("Cloudflare API token file is not configured")
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", errors.New("save a Cloudflare API token before requesting a DNS-01 certificate")
	}
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return "", errors.New("Cloudflare API token file must be private")
	}
	data, err := io.ReadAll(io.LimitReader(file, 512))
	if err != nil {
		return "", err
	}
	defer clear(data)
	token := strings.TrimSpace(string(data))
	if len(data) == 512 || !cloudflareToken.MatchString(token) {
		return "", errors.New("invalid Cloudflare API token format")
	}
	return token, nil
}

type cloudflareDNS struct {
	zoneID, token string
	http          *http.Client
}

func (d cloudflareDNS) createTXT(ctx context.Context, name, value string) (string, error) {
	body, err := json.Marshal(map[string]any{"type": "TXT", "name": name, "content": value, "ttl": 60})
	if err != nil {
		return "", err
	}
	id, err := d.request(ctx, http.MethodPost, "", body)
	if err == nil && !cloudflareID.MatchString(id) {
		return "", errors.New("Cloudflare did not return a valid TXT record ID")
	}
	return id, err
}

func (d cloudflareDNS) deleteTXT(ctx context.Context, id string) error {
	_, err := d.request(ctx, http.MethodDelete, "/"+id, nil)
	return err
}

func (d cloudflareDNS) request(ctx context.Context, method, suffix string, body []byte) (string, error) {
	endpoint := "https://api.cloudflare.com/client/v4/zones/" + d.zoneID + "/dns_records" + suffix
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+d.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var result struct {
		Success bool
		Result  struct{ ID string }
		Errors  []struct{ Code int }
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&result); err != nil {
		return "", fmt.Errorf("invalid Cloudflare DNS API response (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode/100 != 2 || !result.Success {
		if len(result.Errors) != 0 {
			return "", fmt.Errorf("Cloudflare DNS API rejected %s (HTTP %d, code %d)", method, resp.StatusCode, result.Errors[0].Code)
		}
		return "", fmt.Errorf("Cloudflare DNS API rejected %s (HTTP %d)", method, resp.StatusCode)
	}
	return result.Result.ID, nil
}

func (d cloudflareDNS) waitForTXT(ctx context.Context, name, value string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	var lastErr error
	for {
		found, err := d.lookupTXT(ctx, name, value)
		if found {
			return nil
		}
		if err != nil {
			lastErr = err
		}
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(fmt.Errorf("DNS-01 TXT record was not visible on public DNS: %w", ctx.Err()), lastErr)
		case <-timer.C:
		}
	}
}

func (d cloudflareDNS) lookupTXT(ctx context.Context, name, value string) (bool, error) {
	var failures error
	var answered bool
	for _, endpoint := range []string{"https://cloudflare-dns.com/dns-query", "https://doh.pub/dns-query"} {
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		found, err := d.lookupTXTAt(attempt, endpoint, name, value)
		cancel()
		if found {
			return true, nil
		}
		if err == nil {
			answered = true
		} else {
			failures = errors.Join(failures, err)
		}
	}
	if answered {
		return false, nil
	}
	return false, failures
}

func (d cloudflareDNS) lookupTXTAt(ctx context.Context, endpoint, name, value string) (bool, error) {
	query := url.Values{"name": {name}, "type": {"TXT"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+query.Encode(), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := d.http.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("%s returned HTTP %d", req.URL.Host, resp.StatusCode)
	}
	var result struct {
		Status *int
		Answer []struct {
			Name string
			Type int
			Data string
		}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&result); err != nil {
		return false, err
	}
	if result.Status == nil {
		return false, fmt.Errorf("%s returned no DNS response status", req.URL.Host)
	}
	if *result.Status == 3 {
		return false, nil
	}
	if *result.Status != 0 {
		return false, fmt.Errorf("%s returned DNS status %d", req.URL.Host, *result.Status)
	}
	for _, entry := range result.Answer {
		if entry.Type == 16 && strings.EqualFold(strings.TrimSuffix(entry.Name, "."), name) &&
			strings.Trim(entry.Data, "\"") == value {
			return true, nil
		}
	}
	return false, nil
}
