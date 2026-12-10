package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// These additive tables allow databases from older releases to keep their
// existing user, grant and lockout records without giving anyone a web role.
const adminSchema = `
CREATE TABLE IF NOT EXISTS web_admins (
 username TEXT PRIMARY KEY REFERENCES users ON DELETE CASCADE
) STRICT;
CREATE TABLE IF NOT EXISTS web_sessions (
 token_hash BLOB PRIMARY KEY,
 username TEXT NOT NULL REFERENCES web_admins ON DELETE CASCADE,
 expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS web_sessions_username ON web_sessions(username, expires);
CREATE TRIGGER IF NOT EXISTS revoke_web_sessions_on_user_change
AFTER UPDATE OF secret, enabled ON users WHEN OLD.secret != NEW.secret OR NEW.enabled=0
BEGIN
 DELETE FROM web_sessions WHERE username=NEW.username;
END;
CREATE TABLE IF NOT EXISTS web_settings (
 id INTEGER PRIMARY KEY CHECK(id=1),
 config TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS deployment_settings (
 id INTEGER PRIMARY KEY CHECK(id=1),
 config TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS web_deployment (
 id INTEGER PRIMARY KEY CHECK(id=1),
 config TEXT NOT NULL
) STRICT;
`

const adminSessionLife = 8 * time.Hour

func saveAdminSession(ctx context.Context, tx *sql.Tx, username string, hash []byte, now time.Time) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM web_sessions WHERE expires<=?", now.Unix()); err != nil {
		return err
	}
	// Keep the newest sessions for a user and leave space for the new one.
	if _, err := tx.ExecContext(ctx, `DELETE FROM web_sessions WHERE token_hash IN (
 SELECT token_hash FROM web_sessions WHERE username=? ORDER BY expires DESC, rowid DESC LIMIT -1 OFFSET 7
)`, username); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO web_sessions VALUES(?,?,?)", hash, username, now.Add(adminSessionLife).Unix())
	return err
}

func (s *store) adminSession(ctx context.Context, hash []byte) (string, error) {
	var name string
	err := s.db.QueryRowContext(ctx, `SELECT ws.username FROM web_sessions ws
 JOIN web_admins a USING(username) JOIN users u USING(username)
 LEFT JOIN login_failures f USING(username)
 WHERE ws.token_hash=? AND ws.expires>unixepoch() AND u.enabled=1
 AND COALESCE(f.locked_until,0)<=unixepoch()`, hash).Scan(&name)
	return name, err
}

func (s *store) changeAdminUser(ctx context.Context, action, username string, protectLast bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if protectLast && (action == "unadmin" || action == "disable" || action == "remove") {
		var last bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (
 SELECT 1 FROM web_admins a JOIN users u USING(username) WHERE u.username=? AND u.enabled=1
 ) AND NOT EXISTS (
 SELECT 1 FROM web_admins a JOIN users u USING(username) WHERE u.username<>? AND u.enabled=1
 )`, username, username).Scan(&last)
		if err != nil {
			return err
		}
		if last {
			return errors.New("请先启用另一个管理员账号")
		}
	}
	switch action {
	case "admin":
		_, err = tx.ExecContext(ctx, "INSERT INTO web_admins VALUES(?) ON CONFLICT DO NOTHING", username)
	case "unadmin":
		_, err = tx.ExecContext(ctx, "DELETE FROM web_admins WHERE username=?", username)
	default:
		err = changeUser(ctx, tx, action, username)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

type webSettings struct {
	TargetMode string
	Policy     string
	Allowlist  string
	Idle       string
}

func (c webSettings) apply(base settings) (settings, error) {
	switch c.TargetMode {
	case "registered", "direct":
		base.directTargets = c.TargetMode == "direct"
	default:
		return base, errors.New("请选择登记目标或直连目标")
	}
	if c.Policy != "any" && c.Policy != "allowlist" {
		return base, errors.New("请选择内网访问范围")
	}
	var err error
	base.directPolicy = c.Policy
	base.directAllowlist, err = parseDirectAllowlist(c.Allowlist, c.Policy == "allowlist")
	if err != nil {
		return base, err
	}
	base.idle, err = parseIdleTimeout(c.Idle)
	return base, err
}

func (g *gateway) loadWebSettings(ctx context.Context) error {
	var data []byte
	err := g.store.db.QueryRowContext(ctx, "SELECT config FROM web_settings WHERE id=1").Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var config webSettings
	if err := json.Unmarshal(data, &config); err != nil {
		return err
	}
	current, err := config.apply(g.settings)
	if err != nil {
		return err
	}
	g.webSettings.Store(&current)
	return nil
}

func (g *gateway) saveWebSettings(ctx context.Context, config webSettings) error {
	current, err := config.apply(g.settings)
	if err != nil {
		return err
	}
	config.Allowlist = strings.Join(current.directAllowlist, "\n")
	data, err := json.Marshal(config)
	if err != nil {
		return err
	}
	g.configMu.Lock()
	defer g.configMu.Unlock()
	if err := g.store.change(ctx, `INSERT INTO web_settings VALUES(1,?)
 ON CONFLICT(id) DO UPDATE SET config=excluded.config`, string(data)); err != nil {
		return err
	}
	g.webSettings.Store(&current)
	return nil
}
