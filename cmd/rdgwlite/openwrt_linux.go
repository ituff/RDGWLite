package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/sys/unix"
)

const openWrtRPCMethods = `{
	"status":{}, "users":{}, "sessions":{}, "events":{"offset":0,"limit":100},
	"add_user":{"username":"","password":""}, "set_password":{"username":"","password":""},
	"set_enabled":{"username":"","enabled":true}, "unlock_user":{"username":""}, "remove_user":{"username":""},
	"terminate_session":{"session_id":""}, "import_certificate":{"certificate":"","key":"","ca":""},
	"save_dns_token":{"token":""}, "update_check":{}, "update_status":{}, "update_install":{}, "restart":{}
}`

func openWrtCommand(ctx context.Context, args []string) error {
	switch {
	case len(args) == 2 && args[0] == "init-key":
		return ensureOpenWrtKey(args[1])
	case len(args) >= 3 && args[0] == "run-as":
		account, err := user.Lookup(args[1])
		if err != nil {
			return err
		}
		uid, uidErr := strconv.ParseUint(account.Uid, 10, 32)
		gid, gidErr := strconv.ParseUint(account.Gid, 10, 32)
		if uidErr != nil || gidErr != nil || uid == 0 || gid == 0 {
			return errors.New("invalid OpenWrt service identity")
		}
		executable, err := os.Executable()
		if err != nil {
			return err
		}
		cmd := exec.CommandContext(ctx, executable, args[2:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		return cmd.Run()
	case len(args) == 2 && args[0] == "rpc" && args[1] == "list":
		_, err := fmt.Println(openWrtRPCMethods)
		return err
	case len(args) == 2 && args[0] == "update-worker":
		return runOpenWrtUpdate(ctx)
	case len(args) == 3 && args[0] == "rpc" && args[1] == "call":
		return serveOpenWrtRPC(ctx, args[2], os.Stdin, os.Stdout)
	default:
		return errors.New("invalid OpenWrt command")
	}
}

func ensureOpenWrtKey(path string) error {
	if path == "" {
		return errors.New("OpenWrt credential key path is required")
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	if _, err := os.Lstat(filepath.Join(dir, "accounts.sqlite")); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return errors.New("the existing database requires its original credential key")
		} else {
			return err
		}
	}
	stage, err := os.MkdirTemp(dir, ".key-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	key := filepath.Join(stage, "credential.key")
	if err := createKey(key); err != nil {
		return err
	}
	err = os.Link(key, path)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	return err
}

type openWrtRPCRequest struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	Enabled     *bool  `json:"enabled"`
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	CA          string `json:"ca"`
	Token       string `json:"token"`
	SessionID   string `json:"session_id"`
	Offset      int    `json:"offset"`
	Limit       int    `json:"limit"`
}

func serveOpenWrtRPC(ctx context.Context, method string, input io.Reader, output io.Writer) error {
	var request openWrtRPCRequest
	result, err := runOpenWrtRPC(ctx, method, input, &request)
	if err != nil {
		result = map[string]any{"error": err.Error()}
	}
	return json.NewEncoder(output).Encode(result)
}

func runOpenWrtRPC(ctx context.Context, method string, input io.Reader, req *openWrtRPCRequest) (map[string]any, error) {
	if err := json.NewDecoder(io.LimitReader(input, 96<<10)).Decode(req); err != nil {
		return nil, errors.New("invalid RDGWLite management request")
	}
	result := map[string]any{"ok": true}
	switch method {
	case "status":
		_, tokenErr := readDNSAPIToken(env("ACME_DNS_TOKEN_FILE", ""))
		result["dns_token_set"] = tokenErr == nil
		s := settings{controlSocket: env("CONTROL_SOCKET", "")}
		var status serviceStatus
		if err := control(ctx, s, "GET", "/health", nil, &status); err != nil {
			var dialErr *net.OpError
			if errors.As(err, &dialErr) && (errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED)) {
				return result, nil
			}
			return nil, err
		}
		result["status"] = status
		result["version"] = release
		return result, nil
	case "sessions":
		var sessions []sessionView
		if err := control(ctx, settings{controlSocket: env("CONTROL_SOCKET", "")}, "GET", "/sessions", nil, &sessions); err != nil {
			return nil, err
		}
		result["sessions"] = sessions
		return result, nil
	case "terminate_session":
		if req.SessionID == "" || len(req.SessionID) > 64 {
			return nil, errors.New("invalid session ID")
		}
		var stopped map[string]int
		if err := control(ctx, settings{controlSocket: env("CONTROL_SOCKET", "")}, "POST", "/terminate", &controlChange{ID: req.SessionID}, &stopped); err != nil {
			return nil, err
		}
		result["terminated"] = stopped["terminated"]
		return result, nil
	case "events":
		limit := req.Limit
		if limit == 0 {
			limit = 100
		}
		database, err := openOpenWrtStore(ctx)
		if err != nil {
			return nil, err
		}
		defer database.db.Close()
		events, total, err := database.listAudit(ctx, req.Offset, limit)
		result["events"], result["total"], result["offset"], result["limit"] = events, total, req.Offset, limit
		return result, err
	case "update_check":
		info, err := inspectOpenWrtUpdate(ctx)
		if err != nil {
			return nil, err
		}
		result["update"] = info
		return result, nil
	case "update_status":
		status, err := readOpenWrtUpdateStatus()
		if err != nil {
			return nil, err
		}
		result["update_status"] = status
		return result, nil
	case "update_install":
		return result, startOpenWrtUpdate()
	case "save_dns_token":
		path := env("ACME_DNS_TOKEN_FILE", "")
		if !filepath.IsAbs(path) {
			return nil, errors.New("Cloudflare API token file is not configured")
		}
		token := strings.TrimSpace(req.Token)
		if !cloudflareToken.MatchString(token) {
			return nil, errors.New("invalid Cloudflare API token format")
		}
		return result, autocert.DirCache(filepath.Dir(path)).Put(ctx, filepath.Base(path), []byte(token+"\n"))
	case "import_certificate":
		host, err := dnsName(env("GATEWAY", ""), true)
		if err != nil {
			return nil, errors.New("save and apply a valid gateway domain before importing a certificate")
		}
		return result, installOpenWrtCertificate(env("OPENWRT_TLS_DIR", ""), host, *req)
	case "users", "add_user", "set_password", "set_enabled", "unlock_user", "remove_user":
		return openWrtUsers(ctx, method, *req)
	default:
		return nil, errors.New("unknown RDGWLite management method")
	}
}

func openWrtUsers(ctx context.Context, method string, req openWrtRPCRequest) (map[string]any, error) {
	state, key := env("STATE_DIR", ""), env("KEY_FILE", "")
	if err := ensureOpenWrtKey(key); err != nil {
		return nil, err
	}
	database, err := openStore(ctx, state, key)
	if err != nil {
		return nil, err
	}
	defer database.db.Close()
	result := map[string]any{"ok": true}
	if method == "users" {
		result["users"], err = database.queryList(ctx, listUsersQuery)
		return result, err
	}
	name, err := identifier(req.Username)
	if err != nil {
		return nil, err
	}
	switch method {
	case "add_user", "set_password":
		hash, err := validatedPasswordHash(req.Password)
		if err != nil {
			return nil, err
		}
		defer clear(hash)
		return result, database.setUserPassword(ctx, name, hash, method == "add_user")
	case "set_enabled":
		if req.Enabled == nil {
			return nil, errors.New("account state is required")
		}
		action := "disable"
		if *req.Enabled {
			action = "enable"
		}
		return result, database.changeUser(ctx, action, name)
	case "unlock_user":
		return result, database.changeUser(ctx, "unlock", name)
	default:
		return result, database.changeUser(ctx, "remove", name)
	}
}

func installOpenWrtCertificate(dir, host string, req openWrtRPCRequest) error {
	if !filepath.IsAbs(dir) || len(req.Certificate)+len(req.Key)+len(req.CA) > 32<<10 {
		return errors.New("certificate files must total at most 32 KiB")
	}
	pair, err := tls.X509KeyPair([]byte(req.Certificate), []byte(req.Key))
	if err != nil {
		return fmt.Errorf("invalid certificate or private key: %w", err)
	}
	roots, err := rootsFor("")
	if err != nil {
		return err
	}
	if req.CA != "" && !roots.AppendCertsFromPEM([]byte(req.CA)) {
		return errors.New("the CA file must contain PEM certificates")
	}
	certs := certificates{settings: settings{host: host}, roots: roots}
	if _, err := certs.verify(&pair); err != nil {
		return fmt.Errorf("certificate verification failed: %w", err)
	}

	lock, err := os.OpenFile(filepath.Join(dir, ".update"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.New("another certificate upload is in progress")
	}
	stage, err := os.MkdirTemp(dir, "bundle-")
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(stage)
		}
	}()
	for name, contents := range map[string]string{"fullchain.pem": req.Certificate, "privkey.pem": req.Key, "ca.pem": req.CA} {
		if err := os.WriteFile(filepath.Join(stage, name), []byte(contents), 0600); err != nil {
			return err
		}
	}
	link := stage + ".link"
	if err := os.Symlink(filepath.Base(stage), link); err != nil {
		return err
	}
	defer os.Remove(link)
	current := filepath.Join(dir, "current")
	previous, _ := os.Readlink(current)
	if err := os.Rename(link, current); err != nil {
		return err
	}
	published = true
	if previous == filepath.Base(previous) && strings.HasPrefix(previous, "bundle-") {
		_ = os.RemoveAll(filepath.Join(dir, previous))
	}
	return nil
}
