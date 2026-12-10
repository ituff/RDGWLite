package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/google/uuid"
	"golang.org/x/term"
)

var release = "0.1.0-rc.5"

const usage = `rdgwlite serve | version | keygen PATH | health [--live] | doctor [--probe]
rdgwlite user add|passwd|enable|disable|unlock|remove NAME | user list
rdgwlite user admin|unadmin NAME
rdgwlite group add|remove NAME | group list | group member add|remove GROUP USER
rdgwlite target add ID --name ALIAS --address HOST:PORT [--port 3389] [--networks CIDR,CIDR]
rdgwlite target list | target remove ID | rdp export ID
rdgwlite access grant|revoke (--user NAME | --group NAME) --target ID | access list
rdgwlite session list | session terminate [ID | --user NAME]
rdgwlite session drain | session resume | backup PATH
`

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "rdgwlite:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || len(args) == 1 && (args[0] == "help" || args[0] == "--help") {
		fmt.Print(usage)
		return nil
	}
	if len(args) == 1 && args[0] == "version" {
		fmt.Println(release)
		return nil
	}
	if len(args) == 2 && args[0] == "keygen" {
		return createKey(args[1])
	}
	if args[0] == "openwrt" {
		return openWrtCommand(ctx, args[1:])
	}
	if env("SETUP", "") == "true" {
		return runManaged(ctx, args)
	}
	s, err := loadSettings()
	if err != nil {
		return err
	}
	switch args[0] {
	case "health":
		return healthCommand(ctx, s, args[1:])
	case "session":
		return sessionCommand(ctx, s, args[1:])
	}
	if err := os.MkdirAll(s.state, 0700); err != nil {
		return err
	}
	database, err := openStore(ctx, s.state, s.key)
	if err != nil {
		return err
	}
	defer database.db.Close()
	return runWithStore(ctx, args, s, database)
}

func runWithStore(ctx context.Context, args []string, s settings, database *store) error {
	if args[0] == "rdp" || args[0] == "doctor" {
		config, err := activeDeployment(ctx, database)
		if err != nil {
			return err
		}
		s, err = config.apply(s)
		if err != nil {
			return err
		}
	}
	switch args[0] {
	case "serve":
		if len(args) == 1 {
			return service(ctx, s, database, slog.New(slog.NewJSONHandler(os.Stdout, nil)))
		}
	case "user":
		return usersCommand(ctx, database, args[1:])
	case "group":
		return groupsCommand(ctx, database, args[1:])
	case "target":
		return targetsCommand(ctx, database, args[1:])
	case "access":
		return accessCommand(ctx, database, args[1:])
	case "rdp":
		if len(args) == 3 && args[1] == "export" {
			id, err := identifier(args[2])
			if err != nil {
				return err
			}
			t, err := database.targetByID(ctx, id)
			if err != nil {
				return err
			}
			_, err = fmt.Print(s.profile(t))
			return err
		}
	case "backup":
		if len(args) == 2 {
			return database.backup(ctx, args[1])
		}
	case "doctor":
		return doctorCommand(ctx, s, database, args[1:])
	}
	return errors.New("invalid arguments. See rdgwlite --help")
}

func createKey(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	key := make([]byte, 32)
	defer clear(key)
	if _, err = rand.Read(key); err == nil {
		err = writeAll(f, key)
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func passwordHash() ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("password entry requires an interactive terminal")
	}
	read := func(prompt string) ([]byte, error) {
		fmt.Fprint(os.Stderr, prompt)
		line, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return line, err
	}
	first, err := read("Password: ")
	defer clear(first)
	if err != nil {
		return nil, err
	}
	confirm, err := read("Confirm password: ")
	defer clear(confirm)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(first, confirm) {
		return nil, errors.New("passwords differ")
	}
	return validatedPasswordHash(string(first))
}

func validatedPasswordHash(password string) ([]byte, error) {
	length := len(utf16LE(password)) / 2
	if length < 8 || length > 32 || strings.ContainsRune(password, unicode.ReplacementChar) ||
		strings.ContainsFunc(password, unicode.IsControl) {
		return nil, errors.New("use 8–32 UTF-16 code units without control characters")
	}
	return ntPasswordHash(password), nil
}

type sqlExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func change(ctx context.Context, db sqlExecer, query string, args ...any) error {
	res, err := db.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	count, err := res.RowsAffected()
	if err == nil && count == 0 {
		return errors.New("no matching record")
	}
	return err
}

func (s *store) change(ctx context.Context, query string, args ...any) error {
	return change(ctx, s.db, query, args...)
}

func (s *store) list(ctx context.Context, query string) error {
	result, err := s.queryList(ctx, query)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func (s *store) queryList(ctx context.Context, query string) ([]map[string]any, error) {
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	result := make([]map[string]any, 0)
	for rows.Next() {
		values := make([]any, len(columns))
		dest := make([]any, len(columns))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		row := make(map[string]any, len(columns))
		for i, name := range columns {
			row[name] = values[i]
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

const listUsersQuery = `SELECT u.username,u.enabled,
 EXISTS (SELECT 1 FROM web_admins a WHERE a.username=u.username) AS admin,
 CASE WHEN f.locked_until>unixepoch() THEN strftime('%Y-%m-%dT%H:%M:%SZ',f.locked_until,'unixepoch') END AS locked_until
 FROM users u LEFT JOIN login_failures f USING(username) ORDER BY u.username`

func usersCommand(ctx context.Context, s *store, args []string) error {
	if len(args) == 1 && args[0] == "list" {
		return s.list(ctx, listUsersQuery)
	}
	if len(args) != 2 {
		return errors.New("use user add|passwd|enable|disable|unlock|remove|admin|unadmin NAME or user list")
	}
	user, err := identifier(args[1])
	if err != nil {
		return err
	}
	switch args[0] {
	case "admin", "unadmin":
		return s.changeAdminUser(ctx, args[0], user, false)
	case "add", "passwd":
		hash, err := passwordHash()
		if err != nil {
			return err
		}
		defer clear(hash)
		return s.setUserPassword(ctx, user, hash, args[0] == "add")
	default:
		return s.changeUser(ctx, args[0], user)
	}
}

func (s *store) setUserPassword(ctx context.Context, user string, hash []byte, create bool) error {
	secret, err := s.seal(user, hash)
	if err != nil {
		return err
	}
	if create {
		return s.change(ctx, "INSERT INTO users(username,secret,enabled) VALUES(?,?,1)", user, secret)
	}
	return s.change(ctx, "UPDATE users SET secret=? WHERE username=?", secret, user)
}

func (s *store) changeUser(ctx context.Context, action, user string) error {
	return changeUser(ctx, s.db, action, user)
}

func changeUser(ctx context.Context, db sqlExecer, action, user string) error {
	switch action {
	case "enable", "disable":
		return change(ctx, db, "UPDATE users SET enabled=? WHERE username=?", action == "enable", user)
	case "unlock":
		_, err := db.ExecContext(ctx, "DELETE FROM login_failures WHERE username=?", user)
		return err
	case "remove":
		return change(ctx, db, "DELETE FROM users WHERE username=?", user)
	default:
		return errors.New("unknown user command")
	}
}

func groupsCommand(ctx context.Context, s *store, args []string) error {
	if len(args) == 1 && args[0] == "list" {
		return s.list(ctx, listGroupsQuery)
	}
	if len(args) == 2 {
		id, err := identifier(args[1])
		if err != nil {
			return err
		}
		switch args[0] {
		case "add":
			return s.changeGroup(ctx, id, true)
		case "remove":
			return s.changeGroup(ctx, id, false)
		}
	}
	if len(args) == 4 && args[0] == "member" {
		group, err := identifier(args[2])
		if err != nil {
			return err
		}
		user, err := identifier(args[3])
		if err != nil {
			return err
		}
		switch args[1] {
		case "add":
			return s.changeMember(ctx, group, user, true)
		case "remove":
			return s.changeMember(ctx, group, user, false)
		}
	}
	return errors.New("use group add|remove NAME, group list or group member add|remove GROUP USER")
}

func (s *store) changeGroup(ctx context.Context, id string, create bool) error {
	if create {
		return s.change(ctx, "INSERT INTO groups VALUES(?)", id)
	}
	return s.change(ctx, "DELETE FROM groups WHERE id=?", id)
}

func (s *store) changeMember(ctx context.Context, group, user string, add bool) error {
	if add {
		return s.change(ctx, "INSERT INTO members VALUES(?,?) ON CONFLICT DO NOTHING", group, user)
	}
	return s.change(ctx, "DELETE FROM members WHERE group_id=? AND username=?", group, user)
}

func (s *store) targetByID(ctx context.Context, id string) (target, error) {
	return scanTarget(s.db.QueryRowContext(ctx, "SELECT id,name,port,address,networks FROM targets WHERE id=?", id))
}

func targetsCommand(ctx context.Context, s *store, args []string) error {
	if len(args) == 1 && args[0] == "list" {
		return s.list(ctx, "SELECT * FROM targets ORDER BY id")
	}
	if len(args) == 2 && args[0] == "remove" {
		id, err := identifier(args[1])
		if err != nil {
			return err
		}
		return s.change(ctx, "DELETE FROM targets WHERE id=?", id)
	}
	if len(args) < 2 || args[0] != "add" {
		return errors.New("use target add ID --name ALIAS --address HOST:PORT or target list")
	}
	flags := flag.NewFlagSet("target add", flag.ContinueOnError)
	name := flags.String("name", "", "client alias")
	addr := flags.String("address", "", "registered address")
	port := flags.String("port", "3389", "port accepted in the client request")
	networks := flags.String("networks", "", "comma-separated allowed CIDRs")
	if err := parseFlags(flags, args[2:]); err != nil {
		return err
	}
	t, err := makeTarget(args[1], *name, *addr, *port, *networks)
	if err != nil {
		return err
	}
	return s.saveTarget(ctx, t, false)
}

func (s *store) saveTarget(ctx context.Context, t target, update bool) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := t.resolve(ctx, net.DefaultResolver); err != nil {
		return err
	}
	if update {
		return s.change(ctx, "UPDATE targets SET name=?,port=?,address=?,networks=? WHERE id=?",
			t.Name, t.Port, t.Address, strings.Join(t.Networks, ","), t.ID)
	}
	return s.change(ctx, "INSERT INTO targets(id,name,port,address,networks) VALUES(?,?,?,?,?)", t.ID, t.Name, t.Port, t.Address, strings.Join(t.Networks, ","))
}

const listGroupsQuery = `SELECT g.id, m.username FROM groups g
 LEFT JOIN members m ON m.group_id=g.id ORDER BY g.id,m.username`

const listAccessQuery = `SELECT 'user' AS kind,username AS name,target FROM user_access
 UNION ALL SELECT 'group',group_id,target FROM group_access ORDER BY kind,name,target`

func accessCommand(ctx context.Context, s *store, args []string) error {
	if len(args) == 1 && args[0] == "list" {
		return s.list(ctx, listAccessQuery)
	}
	if len(args) == 0 || (args[0] != "grant" && args[0] != "revoke") {
		return errors.New("use access grant|revoke (--user NAME | --group NAME) --target ID")
	}
	flags := flag.NewFlagSet("access "+args[0], flag.ContinueOnError)
	user := flags.String("user", "", "username")
	group := flags.String("group", "", "group")
	targetID := flags.String("target", "", "target")
	if err := parseFlags(flags, args[1:]); err != nil {
		return err
	}
	if (*user == "") == (*group == "") {
		return errors.New("specify exactly one --user or --group")
	}
	target, err := identifier(*targetID)
	if err != nil {
		return err
	}
	input := *user
	if *group != "" {
		input = *group
	}
	principal, err := identifier(input)
	if err != nil {
		return err
	}
	return s.changeAccess(ctx, principal, target, *group != "", args[0] == "grant")
}

func (s *store) changeAccess(ctx context.Context, principal, target string, group, grant bool) error {
	table, column := "user_access", "username"
	if group {
		table, column = "group_access", "group_id"
	}
	if grant {
		return s.change(ctx, "INSERT INTO "+table+" VALUES(?,?) ON CONFLICT DO NOTHING", principal, target)
	}
	return s.change(ctx, "DELETE FROM "+table+" WHERE "+column+"=? AND target=?", principal, target)
}

func parseFlags(flags *flag.FlagSet, args []string) error {
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	return nil
}

func control(ctx context.Context, s settings, method, path string, change *controlChange, result any) error {
	var body io.Reader
	if change != nil {
		payload, err := json.Marshal(change)
		if err != nil {
			return err
		}
		body = bytes.NewReader(payload)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", s.controlPath())
		},
	}}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, body)
	if err != nil {
		return err
	}
	if change != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	reply, err := client.Do(req)
	if err != nil {
		return err
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusOK {
		return fmt.Errorf("gateway control returned %s", reply.Status)
	}
	return json.NewDecoder(io.LimitReader(reply.Body, 1<<20)).Decode(result)
}

func sessionCommand(ctx context.Context, s settings, args []string) error {
	var method, path string
	var change *controlChange
	switch {
	case len(args) == 1 && args[0] == "list":
		method, path = "GET", "/sessions"
	case len(args) == 1 && (args[0] == "drain" || args[0] == "resume"):
		method, path = "POST", "/drain"
		change = &controlChange{Drain: args[0] == "drain"}
	case len(args) == 2 && args[0] == "terminate":
		id, err := uuid.Parse(args[1])
		if err != nil {
			return err
		}
		method, path = "POST", "/terminate"
		change = &controlChange{ID: id.String()}
	case len(args) == 3 && args[0] == "terminate" && args[1] == "--user":
		user, err := identifier(args[2])
		if err != nil {
			return err
		}
		method, path = "POST", "/terminate"
		change = &controlChange{User: user}
	default:
		return errors.New("see rdgwlite --help for session commands")
	}
	var output any
	if err := control(ctx, s, method, path, change, &output); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(output)
}

func healthCommand(ctx context.Context, s settings, args []string) error {
	live := len(args) == 1 && args[0] == "--live"
	if len(args) != 0 && !live {
		return errors.New("use health [--live]")
	}
	var status serviceStatus
	if err := control(ctx, s, "GET", "/health", nil, &status); err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(status); err != nil {
		return err
	}
	if !status.Live || (!live && !status.Ready) {
		return errors.New("gateway health check failed")
	}
	return nil
}

func doctorCommand(ctx context.Context, s settings, database *store, args []string) error {
	probe := len(args) == 1 && args[0] == "--probe"
	if len(args) != 0 && !probe {
		return errors.New("use doctor [--probe]")
	}
	var consistency string
	if err := database.db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&consistency); err != nil {
		return err
	}
	if consistency != "ok" {
		return errors.New("SQLite integrity check failed")
	}
	rows, err := database.db.QueryContext(ctx, "SELECT id,name,port,address,networks FROM targets ORDER BY id")
	if err != nil {
		return err
	}
	var targets []target
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			rows.Close()
			return err
		}
		targets = append(targets, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var status serviceStatus
	var failures error
	if err := control(ctx, s, "GET", "/health", nil, &status); err != nil {
		failures = errors.Join(failures, err)
	}
	if err := verifyGateway(ctx, s); err != nil {
		failures = errors.Join(failures, err)
	}
	for _, t := range targets {
		targetCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		endpoints, err := t.resolve(targetCtx, net.DefaultResolver)
		if err == nil && probe {
			for _, endpoint := range endpoints {
				c, dialErr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(targetCtx, "tcp", endpoint)
				if dialErr != nil {
					err = errors.Join(err, dialErr)
				} else {
					c.Close()
				}
			}
		}
		cancel()
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("target %s: %w", t.ID, err))
		}
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"gateway": s.host, "database": filepath.Join(s.state, "accounts.sqlite"), "sqlite": consistency,
		"status": status, "targets_checked": len(targets), "tcp_probe": probe,
	})
	return failures
}
