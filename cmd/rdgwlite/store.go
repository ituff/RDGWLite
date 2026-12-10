package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, secret BLOB NOT NULL,
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1))) STRICT;
CREATE TABLE IF NOT EXISTS groups (id TEXT PRIMARY KEY) STRICT;
CREATE TABLE IF NOT EXISTS members (group_id TEXT NOT NULL REFERENCES groups ON DELETE CASCADE,
 username TEXT NOT NULL REFERENCES users ON DELETE CASCADE, PRIMARY KEY(group_id,username)) STRICT;
CREATE TABLE IF NOT EXISTS targets (id TEXT PRIMARY KEY, name TEXT NOT NULL, port INTEGER NOT NULL,
 address TEXT NOT NULL, networks TEXT NOT NULL, UNIQUE(name,port)) STRICT;
CREATE TABLE IF NOT EXISTS user_access (username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
 target TEXT NOT NULL REFERENCES targets ON DELETE CASCADE, PRIMARY KEY(username,target)) STRICT;
CREATE TABLE IF NOT EXISTS group_access (group_id TEXT NOT NULL REFERENCES groups ON DELETE CASCADE,
 target TEXT NOT NULL REFERENCES targets ON DELETE CASCADE, PRIMARY KEY(group_id,target)) STRICT;
`

const loginSchema = `
CREATE TABLE login_failures (
 username TEXT PRIMARY KEY REFERENCES users ON DELETE CASCADE,
 failures INTEGER NOT NULL, window_start INTEGER NOT NULL, locked_until INTEGER NOT NULL
) STRICT;
CREATE TRIGGER clear_login_failures_on_password_change AFTER UPDATE OF secret ON users
BEGIN
 DELETE FROM login_failures WHERE username=NEW.username;
END;
PRAGMA user_version=2;
`

const (
	passwordFailureLimit  = 5
	passwordFailureWindow = 10 * time.Minute
	passwordLockDuration  = 15 * time.Minute
)

type store struct {
	db   *sql.DB
	aead cipher.AEAD
}

func readKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != 32 || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("credential key must be a private 32-byte regular file")
	}
	return os.ReadFile(path)
}

func openStore(ctx context.Context, dir, keyPath string) (*store, error) {
	key, err := readKey(keyPath)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	path, err := filepath.Abs(filepath.Join(dir, "accounts.sqlite"))
	if err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
			return nil, errors.New("database must be a private regular file")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err == nil {
			if err := f.Close(); err != nil {
				return nil, err
			}
		} else if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	} else {
		return nil, err
	}
	uriPath := filepath.ToSlash(path)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	dsn := (&url.URL{Scheme: "file", Path: uriPath, RawQuery: "_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_txlock=immediate"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &store{db: db, aead: aead}
	if err := s.initialize(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

type sealedAccount struct {
	name string
	blob []byte
}

func (s *store) initialize(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, "PRAGMA journal_mode=WAL"); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > 2 {
		return errors.New("database schema is newer than this binary")
	}
	if version == 0 {
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT username,secret FROM users")
		if err != nil {
			return err
		}
		var existing []sealedAccount
		for rows.Next() {
			var account sealedAccount
			if err := rows.Scan(&account.name, &account.blob); err != nil {
				rows.Close()
				return err
			}
			existing = append(existing, account)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, account := range existing {
			pw, err := s.unseal(account.name, account.blob, 1)
			if err != nil {
				return err
			}
			hash := ntPasswordHash(string(pw))
			clear(pw)
			sealed, err := s.seal(account.name, hash)
			clear(hash)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "UPDATE users SET secret=? WHERE username=?", sealed, account.name); err != nil {
				return err
			}
		}
	}
	if version < 2 {
		if _, err := tx.ExecContext(ctx, loginSchema); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, auditSchema); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, adminSchema); err != nil {
		return err
	}
	var a sealedAccount
	err = tx.QueryRowContext(ctx, "SELECT username,secret FROM users ORDER BY username LIMIT 1").Scan(&a.name, &a.blob)
	if err == nil {
		hash, err := s.unseal(a.name, a.blob, 2)
		clear(hash)
		if err != nil {
			return err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return tx.Commit()
}

func (s *store) seal(user string, hash []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(append([]byte{2}, nonce...), nonce, hash, []byte("RDGWLite/2/"+user)), nil
}

func (s *store) unseal(user string, blob []byte, version byte) ([]byte, error) {
	nonceEnd := 1 + s.aead.NonceSize()
	tagEnd := nonceEnd + s.aead.Overhead()
	if len(blob) <= tagEnd || blob[0] != version {
		return nil, errors.New("invalid credential format")
	}
	ciphertext := blob[nonceEnd:]
	if version == 1 {
		ciphertext = slices.Concat(blob[tagEnd:], blob[nonceEnd:tagEnd])
	}
	secret, err := s.aead.Open(nil, blob[1:nonceEnd], ciphertext, fmt.Appendf(nil, "RDGWLite/%d/%s", version, user))
	if err != nil || (version == 2 && len(secret) != 16) {
		clear(secret)
		return nil, errors.New("credential record authentication failed")
	}
	return secret, nil
}

func (s *store) checkPassword(ctx context.Context, user string, now time.Time,
	verify func([]byte) ntVerification,
) (allowed bool, newlyLockedUntil time.Time, err error) {
	return s.checkAccountPassword(ctx, user, now, verify, nil)
}

func (s *store) checkAccountPassword(ctx context.Context, user string, now time.Time,
	verify func([]byte) ntVerification, webSession []byte,
) (allowed bool, newlyLockedUntil time.Time, err error) {
	// The immediate transaction orders verification and updates against concurrent
	// attempts, password changes and administrative disable or unlock.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, time.Time{}, err
	}
	defer tx.Rollback()
	var value []byte
	var failures int
	var windowStart, lockedUntil int64
	err = tx.QueryRowContext(ctx, `
SELECT u.secret, COALESCE(f.failures,0), COALESCE(f.window_start,0), COALESCE(f.locked_until,0)
FROM users u LEFT JOIN login_failures f USING(username)
WHERE u.username=? AND u.enabled=1
AND (? OR EXISTS (SELECT 1 FROM web_admins a WHERE a.username=u.username))`,
		user, webSession == nil).Scan(&value, &failures, &windowStart, &lockedUntil)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && lockedUntil > now.Unix()) {
		verify(make([]byte, 16))
		return false, time.Time{}, nil
	}
	if err != nil {
		return false, time.Time{}, err
	}
	hash, err := s.unseal(user, value, 2)
	if err != nil {
		return false, time.Time{}, err
	}
	defer clear(hash)
	switch verify(hash) {
	case ntVerified:
		if failures != 0 {
			if _, err := tx.ExecContext(ctx, "DELETE FROM login_failures WHERE username=?", user); err != nil {
				return false, time.Time{}, err
			}
		}
		if webSession != nil {
			if err := saveAdminSession(ctx, tx, user, webSession, now); err != nil {
				return false, time.Time{}, err
			}
		} else if failures == 0 {
			return true, time.Time{}, nil
		}
		err := tx.Commit()
		return err == nil, time.Time{}, err
	case ntBadPassword:
		if failures == 0 || lockedUntil != 0 || !now.Before(time.Unix(windowStart, 0).Add(passwordFailureWindow)) {
			failures, windowStart = 0, now.Unix()
		}
		failures++
		lockedUntil = 0
		if failures >= passwordFailureLimit {
			newlyLockedUntil = now.Add(passwordLockDuration).UTC().Truncate(time.Second)
			lockedUntil = newlyLockedUntil.Unix()
			if _, err := tx.ExecContext(ctx, "DELETE FROM web_sessions WHERE username=?", user); err != nil {
				return false, time.Time{}, err
			}
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO login_failures(username, failures, window_start, locked_until) VALUES(?,?,?,?)
ON CONFLICT(username) DO UPDATE SET failures=excluded.failures,
window_start=excluded.window_start, locked_until=excluded.locked_until`, user, failures, windowStart, lockedUntil); err != nil {
			return false, time.Time{}, err
		}
		if err := tx.Commit(); err != nil {
			return false, time.Time{}, err
		}
		return false, newlyLockedUntil, nil
	default:
		return false, time.Time{}, nil
	}
}

func (s *store) authorizedTarget(ctx context.Context, user, alias string, port uint16) (target, error) {
	return scanTarget(s.db.QueryRowContext(ctx, `
SELECT t.id,t.name,t.port,t.address,t.networks
FROM targets AS t JOIN users AS u ON u.username=? AND u.enabled=1
WHERE t.name=? AND t.port=? AND NOT EXISTS (
 SELECT 1 FROM login_failures f WHERE f.username=u.username AND f.locked_until>?
) AND (
 EXISTS (SELECT 1 FROM user_access a WHERE a.target=t.id AND a.username=u.username)
 OR EXISTS (SELECT 1 FROM group_access g JOIN members m USING(group_id)
  WHERE g.target=t.id AND m.username=u.username))`, user, alias, port, time.Now().Unix()))
}

func (s *store) directTarget(ctx context.Context, user, host string, port uint16) (target, error) {
	var t target
	var networks string
	err := s.db.QueryRowContext(ctx, `
SELECT COALESCE(t.id,''),COALESCE(t.address,''),COALESCE(t.networks,'')
FROM users u LEFT JOIN targets t ON t.name=? AND t.port=?
WHERE u.username=? AND u.enabled=1 AND NOT EXISTS (
 SELECT 1 FROM login_failures f WHERE f.username=u.username AND f.locked_until>?
)`, host, port, user, time.Now().Unix()).Scan(&t.ID, &t.Address, &networks)
	if err != nil {
		return target{}, err
	}
	if t.ID == "" {
		address := net.JoinHostPort(host, strconv.Itoa(int(port)))
		return target{ID: address, Address: address}, nil
	}
	t.Networks = strings.Split(networks, ",")
	return t, nil
}

func (s *store) backup(ctx context.Context, path string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".rdgwlite-backup-*")
	if err != nil {
		return err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if err := f.Close(); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", temp); err != nil {
		return err
	}
	f, err = os.OpenFile(temp, os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	if err = errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Link(temp, path)
}

type scanner interface{ Scan(...any) error }

func scanTarget(row scanner) (target, error) {
	var t target
	var nets string
	err := row.Scan(&t.ID, &t.Name, &t.Port, &t.Address, &nets)
	if err != nil {
		return t, err
	}
	t.Networks = strings.Split(nets, ",")
	return t, nil
}
