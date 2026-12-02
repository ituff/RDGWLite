package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEchoFixture(t *testing.T) {
	if os.Getenv("RDGWLITE_TEST_ECHO") != "1" {
		t.Skip("Docker fixture")
	}
	l, err := net.Listen("tcp", ":3389")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	fmt.Println("RDGWLITE_ECHO_READY")
	for {
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("RDGWLITE_ECHO_ACCEPT")
		go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(c)
	}
}

func deployedOptions(t *testing.T) wireOptions {
	t.Helper()
	endpoint := os.Getenv("RDGWLITE_TEST_ENDPOINT")
	if endpoint == "" {
		t.Skip("Docker integration")
	}
	roots, err := rootsFor(os.Getenv("RDGWLITE_TEST_CA"))
	if err != nil {
		t.Fatal(err)
	}
	password, err := os.ReadFile(os.Getenv("RDGWLITE_TEST_PASSWORD_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	return wireOptions{endpoint: endpoint, roots: roots, user: "alice", password: string(bytes.TrimSpace(password))}
}

func TestDeployedGateway(t *testing.T) {
	opts := deployedOptions(t)
	alias := os.Getenv("RDGWLITE_TEST_TARGET")
	if alias == "" {
		alias = "pc.test.example"
	}
	phase := os.Getenv("RDGWLITE_TEST_PHASE")
	switch phase {
	case "disabled", "wrong-password", "revoked", "drained":
		if phase == "wrong-password" {
			opts.password = "deliberately invalid"
		}
		for _, kind := range []string{"dual_http", "websocket"} {
			opts.mode = kind
			c, err := wireConnect(opts)
			if phase == "revoked" {
				if err != nil {
					t.Fatal(err)
				}
				res, err := c.open(alias, 3389)
				c.close()
				if err != nil || res != rdgAccessDenied {
					t.Fatalf("revoked channel returned %x: %v", res, err)
				}
			} else {
				if err == nil {
					c.close()
					t.Fatalf("%s allowed over %s", phase, kind)
				}
				if !strings.Contains(err.Error(), "HTTP 401") && !strings.Contains(err.Error(), "HTTP 503") {
					t.Fatal(err)
				}
			}
		}
	case "unregistered":
		for _, request := range []struct {
			name string
			port uint16
		}{{"other.test.example", 3389}, {alias, 3390}} {
			c, err := wireConnect(opts)
			if err != nil {
				t.Fatal(err)
			}
			res, err := c.open(request.name, request.port)
			c.close()
			if err != nil || res != rdgAccessDenied {
				t.Fatalf("unauthorized channel returned %x: %v", res, err)
			}
		}
	default:
		for _, kind := range []string{"dual_http", "websocket"} {
			t.Run(kind, func(t *testing.T) {
				opts.mode = kind
				c, err := wireConnect(opts)
				if err != nil {
					t.Fatal(err)
				}
				defer c.close()
				code, err := c.open(alias, 3389)
				if err != nil || code != rdgSuccess {
					t.Fatalf("channel returned %x: %v", code, err)
				}
				if err := c.echo(bytes.Repeat([]byte("RDGWLITE"), 2048)); err != nil {
					t.Fatal(err)
				}
				if _, err := c.exchange(rdgClose, rdgCloseResponse, []byte{0, 0, 0, 0}); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestDeployedContinuity(t *testing.T) {
	opts := deployedOptions(t)
	dir := os.Getenv("RDGWLITE_TEST_SIGNALS")
	if dir == "" {
		t.Skip("continuity coordination disabled")
	}
	opts.mode = "dual_http"
	client, err := wireConnect(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer client.close()
	alias := os.Getenv("RDGWLITE_TEST_TARGET")
	if alias == "" {
		alias = "pc.test.example"
	}
	code, err := client.open(alias, 3389)
	if err != nil || code != rdgSuccess {
		t.Fatalf("channel returned %x: %v", code, err)
	}
	if err := os.WriteFile(dir+"/open", []byte(client.guid), 0600); err != nil {
		t.Fatal(err)
	}
	ping := []byte("long lived test connection")
	for deadline := time.Now().Add(40 * time.Second); time.Now().Before(deadline); {
		if _, err := os.Stat(dir + "/rotated"); err == nil {
			if err := client.echo(ping); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dir+"/confirmed", []byte("ok"), 0600); err != nil {
				t.Fatal(err)
			}
			for time.Now().Before(deadline) {
				if err := client.echo(ping); err != nil {
					if _, signalErr := os.Stat(dir + "/terminate"); signalErr == nil {
						return
					}
					t.Fatal(err)
				}
				time.Sleep(100 * time.Millisecond)
			}
			break
		}
		if err := client.echo(ping); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("certificate rotation or session termination not confirmed")
}

func TestDeployedLoad(t *testing.T) {
	opts := deployedOptions(t)
	raw := os.Getenv("RDGWLITE_TEST_DURATION")
	if raw == "" {
		t.Skip("load test disabled")
	}
	duration, err := time.ParseDuration(raw)
	if err != nil || duration < time.Second {
		t.Fatal("invalid load test duration")
	}
	count := 20
	if raw := os.Getenv("RDGWLITE_TEST_CONCURRENCY"); raw != "" {
		count, err = strconv.Atoi(raw)
		if err != nil || count < 1 || count > 64 {
			t.Fatal("invalid concurrency")
		}
	}
	results := make([]time.Duration, count)
	errs := make(chan error, count)
	ready := make(chan struct{}, count)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var begin time.Time
	alias := os.Getenv("RDGWLITE_TEST_TARGET")
	if alias == "" {
		alias = "pc.test.example"
	}
	for i := range count {
		wg.Add(1)
		go func(i int, o wireOptions) {
			defer wg.Done()
			if i%2 == 0 {
				o.mode = "websocket"
			}
			started := time.Now()
			c, err := wireConnect(o)
			if err == nil {
				defer c.close()
				var result uint32
				result, err = c.open(alias, 3389)
				if err == nil && result != rdgSuccess {
					err = fmt.Errorf("channel status %x", result)
				}
			}
			results[i] = time.Since(started)
			ready <- struct{}{}
			if err != nil {
				errs <- fmt.Errorf("session %d setup: %w", i, err)
				return
			}
			<-start
			payload := bytes.Repeat([]byte{byte(i), 'r', 'd', 'g'}, 4096)
			interval := 125 * time.Millisecond
			for next := begin; next.Before(begin.Add(duration)); next = next.Add(interval) {
				if wait := time.Until(next); wait > 0 {
					time.Sleep(wait)
				}
				if time.Since(next) > 2*interval {
					errs <- fmt.Errorf("session %d did not sustain the requested rate", i)
					return
				}
				if err := c.echo(payload); err != nil {
					errs <- fmt.Errorf("session %d: %w", i, err)
					return
				}
			}
		}(i, opts)
	}
	for range count {
		<-ready
	}
	begin = time.Now()
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	for i := 1; i < len(results); i++ {
		for j := i; j > 0 && results[j] < results[j-1]; j-- {
			results[j], results[j-1] = results[j-1], results[j]
		}
	}
	t.Logf("sessions=%d duration=%s rate_per_direction_per_session=1048576bps handshake_p95=%s",
		count, duration, results[(count*95+99)/100-1])
}
