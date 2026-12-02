package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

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
	if version > 1 {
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
		if _, err := tx.ExecContext(ctx, "PRAGMA user_version=1"); err != nil {
			return err
		}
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

func (s *store) hash(ctx context.Context, user string) ([]byte, error) {
	var value []byte
	if err := s.db.QueryRowContext(ctx, "SELECT secret FROM users WHERE username=? AND enabled=1", user).Scan(&value); err != nil {
		return nil, err
	}
	return s.unseal(user, value, 2)
}

func (s *store) authorizedTarget(ctx context.Context, user, alias string, port uint16) (target, error) {
	return scanTarget(s.db.QueryRowContext(ctx, `
SELECT t.id,t.name,t.port,t.address,t.networks
FROM targets AS t JOIN users AS u ON u.username=? AND u.enabled=1
WHERE t.name=? AND t.port=? AND (
 EXISTS (SELECT 1 FROM user_access a WHERE a.target=t.id AND a.username=u.username)
 OR EXISTS (SELECT 1 FROM group_access g JOIN members m USING(group_id)
  WHERE g.target=t.id AND m.username=u.username))`, user, alias, port))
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
