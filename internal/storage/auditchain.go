package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// The governor_events table doubles as the audit log of every intervention. Each row
// stores hash = SHA-256(prev_hash | fields), so editing, deleting or reordering a row
// in the middle of the log breaks the chain and VerifyEventChain reports where.
// Pruning old rows is legitimate: verification anchors on the oldest remaining row.
// The chain detects tampering after the fact; it does not stop a writer who rebuilds
// the whole tail, so export the head hash (EventChainHead) to an external system for that.

func (s *Store) migrateChain() error {
	for _, col := range []string{"prev_hash", "hash"} {
		_, err := s.db.Exec(`ALTER TABLE governor_events ADD COLUMN ` + col + ` TEXT NOT NULL DEFAULT ''`)
		if err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return err
		}
	}
	return nil
}

func eventHash(prev string, tsMs int64, dry int, category string, pid int64, name, action, details string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%d\x00%d\x00%s\x00%d\x00%s\x00%s\x00%s", prev, tsMs, dry, category, pid, name, action, details)
	return hex.EncodeToString(h.Sum(nil))
}

// EventChainHead returns the hash of the newest chained event ("" when none).
func (s *Store) EventChainHead(ctx context.Context) (string, error) {
	var head string
	err := s.db.QueryRowContext(ctx, `SELECT hash FROM governor_events WHERE hash != '' ORDER BY id DESC LIMIT 1`).Scan(&head)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return head, err
}

// VerifyEventChain walks the log in insertion order. It returns the number of chained
// rows checked and, when the chain is broken, the id of the first bad row.
func (s *Store) VerifyEventChain(ctx context.Context) (checked int, badID int64, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, ts_ms, dry_run, category, pid, proc_name, action, details, prev_hash, hash
		FROM governor_events WHERE hash != '' ORDER BY id`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	var prevHash string
	for rows.Next() {
		var id, ts, pid int64
		var dry int
		var cat, name, action, details, prev, hash string
		if err := rows.Scan(&id, &ts, &dry, &cat, &pid, &name, &action, &details, &prev, &hash); err != nil {
			return checked, 0, err
		}
		if checked > 0 && prev != prevHash {
			return checked, id, nil
		}
		if eventHash(prev, ts, dry, cat, pid, name, action, details) != hash {
			return checked, id, nil
		}
		prevHash = hash
		checked++
	}
	return checked, 0, rows.Err()
}

// NoteBinary records that a binary with this SHA-256 was seen at path and reports when it
// was first seen on this machine (isNew is true on the first sighting). It is the local
// "first seen" reputation signal: a binary that appeared minutes ago deserves more scrutiny
// than one present for months.
func (s *Store) NoteBinary(ctx context.Context, sha256hex, path string, now time.Time) (first time.Time, isNew bool, err error) {
	if s == nil {
		return now, true, nil
	}
	if _, err = s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS seen_binaries (
		sha256 TEXT NOT NULL, path TEXT NOT NULL, first_ms INTEGER NOT NULL, last_ms INTEGER NOT NULL,
		PRIMARY KEY (sha256, path))`); err != nil {
		return
	}
	var firstMs int64
	err = s.db.QueryRowContext(ctx, `SELECT first_ms FROM seen_binaries WHERE sha256=? AND path=?`, sha256hex, path).Scan(&firstMs)
	switch err {
	case nil:
		_, err = s.db.ExecContext(ctx, `UPDATE seen_binaries SET last_ms=? WHERE sha256=? AND path=?`, now.UnixMilli(), sha256hex, path)
		return time.UnixMilli(firstMs), false, err
	case sql.ErrNoRows:
		_, err = s.db.ExecContext(ctx, `INSERT INTO seen_binaries (sha256, path, first_ms, last_ms) VALUES (?,?,?,?)`, sha256hex, path, now.UnixMilli(), now.UnixMilli())
		return now, true, err
	}
	return
}
