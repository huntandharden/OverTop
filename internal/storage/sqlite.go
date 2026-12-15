package storage

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"path/filepath"
	"time"

	"github.com/huntandharden/OverTop/internal/hal"
	_ "modernc.org/sqlite"
)

// Store manages the self-contained pure-Go SQLite database (history.db) used for
// performance timelines, historical spike attribution, and governor event logs.
type Store struct {
	db *sql.DB
}

// TimelinePoint is a lightweight historical point returned for charts and spike selection.
type TimelinePoint struct {
	ID            int64     `json:"id"`
	Timestamp     time.Time `json:"timestamp"`
	CPUPercent    float64   `json:"cpu_percent"`
	MemUsedBytes  uint64    `json:"mem_used_bytes"`
	MemPercent    float64   `json:"mem_percent"`
	DiskReadBPS   float64   `json:"disk_read_bps"`
	DiskWriteBPS  float64   `json:"disk_write_bps"`
	NetRxBPS      float64   `json:"net_rx_bps"`
	NetTxBPS      float64   `json:"net_tx_bps"`
	ForegroundPID uint32    `json:"foreground_pid"`
}

// SpikeCulprit identifies a process driving CPU, memory, or I/O load at a historical timestamp.
type SpikeCulprit struct {
	MemoryPeakTime  time.Time `json:"memory_peak_time"`
	IOPeakTime      time.Time `json:"io_peak_time"`
	Timestamp       time.Time `json:"timestamp"`
	PID             uint32    `json:"pid"`
	Name            string    `json:"name"`
	AppName         string    `json:"app_name"`
	CPUPercent      float64   `json:"cpu_percent"`
	WorkingSetBytes uint64    `json:"working_set_bytes"`
	IOBytesPerSec   float64   `json:"io_bytes_per_sec"`
}

// GovernorEvent records an automated or manual policy action (including dry-run decisions).
type GovernorEvent struct {
	ID          int64     `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	DryRun      bool      `json:"dry_run"`
	Category    string    `json:"category"` // cpu_ladder, rescue_core, memory_guard, app_budget, block, manual
	PID         uint32    `json:"pid"`
	ProcessName string    `json:"process_name"`
	Action      string    `json:"action"`
	Details     string    `json:"details"`
}

// Open opens or creates history.db in WAL mode with zero external C/DLL dependencies.
func Open(dbPath string) (*Store, error) {
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, err
	}
	path := filepath.ToSlash(abs)
	if path[0] != '/' {
		path = "/" + path
	}
	uri := url.URL{Scheme: "file", Path: path}
	dsn := fmt.Sprintf("%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)", uri.String())
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS incidents (
    marked INTEGER PRIMARY KEY,
    payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS system_samples (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts_ms INTEGER NOT NULL,
	cpu_pct REAL NOT NULL,
	mem_used INTEGER NOT NULL,
	mem_pct REAL NOT NULL,
	disk_r_bps REAL NOT NULL,
	disk_w_bps REAL NOT NULL,
	net_rx_bps REAL NOT NULL,
	net_tx_bps REAL NOT NULL,
	fg_pid INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_system_samples_ts ON system_samples(ts_ms);

CREATE TABLE IF NOT EXISTS process_spikes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	sample_id INTEGER NOT NULL,
	ts_ms INTEGER NOT NULL,
	pid INTEGER NOT NULL,
	name TEXT NOT NULL,
	app_name TEXT NOT NULL,
	cpu_pct REAL NOT NULL,
	ws_bytes INTEGER NOT NULL,
	io_bps REAL NOT NULL,
	FOREIGN KEY(sample_id) REFERENCES system_samples(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_process_spikes_ts ON process_spikes(ts_ms);

CREATE TABLE IF NOT EXISTS governor_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts_ms INTEGER NOT NULL,
	dry_run INTEGER NOT NULL,
	category TEXT NOT NULL,
	pid INTEGER NOT NULL,
	proc_name TEXT NOT NULL,
	action TEXT NOT NULL,
	details TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_governor_events_ts ON governor_events(ts_ms DESC);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	return s.migrateChain()
}

// RecordSample persists a system sample along with top resource-consuming processes
// so any spike on the timeline can be attributed to exact processes later.
func (s *Store) RecordSample(ctx context.Context, sys *hal.SystemSample, topProcs []hal.ProcessSnapshot) error {
	if s == nil || sys == nil {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	tsMs := sys.Timestamp.UnixMilli()
	res, err := tx.ExecContext(
		ctx,
		`INSERT INTO system_samples (ts_ms, cpu_pct, mem_used, mem_pct, disk_r_bps, disk_w_bps, net_rx_bps, net_tx_bps, fg_pid)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tsMs,
		sys.CPUTotalPercent,
		int64(sys.Memory.UsedBytes),
		sys.Memory.UsedPercent,
		sys.Disk.ReadBytesPerSec,
		sys.Disk.WriteBytesPerSec,
		sys.Network.RxBytesPerSec,
		sys.Network.TxBytesPerSec,
		int64(sys.ForegroundPID),
	)
	if err != nil {
		return err
	}
	sampleID, _ := res.LastInsertId()

	if len(topProcs) > 0 {
		stmt, err := tx.PrepareContext(
			ctx,
			`INSERT INTO process_spikes (sample_id, ts_ms, pid, name, app_name, cpu_pct, ws_bytes, io_bps)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		)
		if err != nil {
			return err
		}
		defer stmt.Close()

		for _, p := range topProcs {
			if p.CPUPercent < 0.2 && p.WorkingSetBytes < 32*1024*1024 {
				continue
			}
			_, err := stmt.ExecContext(
				ctx,
				sampleID,
				tsMs,
				int64(p.PID),
				p.Name,
				p.AppName,
				p.CPUPercent,
				int64(p.WorkingSetBytes),
				p.IOReadPerSec+p.IOWritePerSec,
			)
			if err != nil {
				return err
			}
		}
	}

	return tx.Commit()
}

// QueryTimeline fetches system telemetry points since the given timestamp.
func (s *Store) QueryTimeline(ctx context.Context, since time.Time, maxRows int) ([]TimelinePoint, error) {
	return s.timeline(ctx, since, maxRows, false)
}

// Peak selects from the whole time window before applying any display limit.
func (s *Store) Peak(ctx context.Context, since time.Time) (*TimelinePoint, error) {
	points, err := s.timeline(ctx, since, 1, true)
	if err != nil || len(points) == 0 {
		return nil, err
	}
	return &points[0], nil
}

func (s *Store) timeline(ctx context.Context, since time.Time, maxRows int, peak bool) ([]TimelinePoint, error) {
	order := "ts_ms ASC"
	if peak {
		order = "cpu_pct DESC, ts_ms DESC"
	}
	if maxRows <= 0 {
		maxRows = 600
	}
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, ts_ms, cpu_pct, mem_used, mem_pct, disk_r_bps, disk_w_bps, net_rx_bps, net_tx_bps, fg_pid
		 FROM system_samples WHERE ts_ms >= ? AND ts_ms <= ? ORDER BY `+order+` LIMIT ?`,
		since.UnixMilli(), time.Now().UnixMilli(),
		maxRows,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var pts []TimelinePoint
	for rows.Next() {
		var pt TimelinePoint
		var tsMs, memUsed, fgPID int64
		if err := rows.Scan(
			&pt.ID, &tsMs, &pt.CPUPercent, &memUsed, &pt.MemPercent,
			&pt.DiskReadBPS, &pt.DiskWriteBPS, &pt.NetRxBPS, &pt.NetTxBPS, &fgPID,
		); err != nil {
			return nil, err
		}
		pt.Timestamp = time.UnixMilli(tsMs)
		pt.MemUsedBytes = uint64(memUsed)
		pt.ForegroundPID = uint32(fgPID)
		pts = append(pts, pt)
	}
	return pts, rows.Err()
}

// AttributeSpike returns the top processes responsible for load around a selected timestamp.
func (s *Store) AttributeSpike(ctx context.Context, center time.Time, window time.Duration) ([]SpikeCulprit, error) {
	if window <= 0 {
		window = 3 * time.Second
	}
	minTs := center.Add(-window).UnixMilli()
	maxTs := center.Add(window).UnixMilli()

	rows, err := s.db.QueryContext(
		ctx,
		`WITH ranked AS (
         SELECT *, MAX(cpu_pct) OVER w AS c, MAX(ws_bytes) OVER w AS m, MAX(io_bps) OVER w AS i
         FROM process_spikes WHERE ts_ms BETWEEN ? AND ?
         WINDOW w AS (PARTITION BY pid,name,app_name)
         )
         SELECT MAX(ts_ms) FILTER (WHERE cpu_pct=c),pid,name,app_name,
         MAX(cpu_pct) AS peak_cpu,MAX(ws_bytes) AS peak_mem,MAX(io_bps),
         MAX(ts_ms) FILTER (WHERE ws_bytes=m), MAX(ts_ms) FILTER (WHERE io_bps=i)
         FROM ranked
		 GROUP BY pid, name, app_name
		 ORDER BY peak_cpu DESC, peak_mem DESC
		 LIMIT 15`,
		minTs,
		maxTs,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SpikeCulprit
	for rows.Next() {
		var c SpikeCulprit
		var tsMs, pid, ws, memMs, ioMs int64
		if err := rows.Scan(&tsMs, &pid, &c.Name, &c.AppName, &c.CPUPercent, &ws, &c.IOBytesPerSec, &memMs, &ioMs); err != nil {
			return nil, err
		}
		c.Timestamp = time.UnixMilli(tsMs)
		c.MemoryPeakTime = time.UnixMilli(memMs)
		c.IOPeakTime = time.UnixMilli(ioMs)
		c.PID = uint32(pid)
		c.WorkingSetBytes = uint64(ws)
		out = append(out, c)
	}
	return out, rows.Err()
}

// RecordEvent logs an automated or manual governor decision.
func (s *Store) RecordEvent(ctx context.Context, ev GovernorEvent) error {
	if s == nil {
		return nil
	}
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	dry := 0
	if ev.DryRun {
		dry = 1
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var prev string
	if err := tx.QueryRowContext(ctx, `SELECT hash FROM governor_events WHERE hash != '' ORDER BY id DESC LIMIT 1`).Scan(&prev); err != nil && err != sql.ErrNoRows {
		return err
	}
	ms := ts.UnixMilli()
	hash := eventHash(prev, ms, dry, ev.Category, int64(ev.PID), ev.ProcessName, ev.Action, ev.Details)
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO governor_events (ts_ms, dry_run, category, pid, proc_name, action, details, prev_hash, hash)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ms, dry, ev.Category, int64(ev.PID), ev.ProcessName, ev.Action, ev.Details, prev, hash,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// ListEvents retrieves the most recent governor events.
func (s *Store) ListEvents(ctx context.Context, limit int) ([]GovernorEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, ts_ms, dry_run, category, pid, proc_name, action, details
		 FROM governor_events ORDER BY ts_ms DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []GovernorEvent
	for rows.Next() {
		var ev GovernorEvent
		var tsMs, dry, pid int64
		if err := rows.Scan(&ev.ID, &tsMs, &dry, &ev.Category, &pid, &ev.ProcessName, &ev.Action, &ev.Details); err != nil {
			return nil, err
		}
		ev.Timestamp = time.UnixMilli(tsMs)
		ev.DryRun = dry != 0
		ev.PID = uint32(pid)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// PruneOlderThan deletes telemetry older than retentionHours to keep portable DB compact.
func (s *Store) PruneOlderThan(ctx context.Context, retentionHours int) error {
	if s == nil || retentionHours <= 0 {
		return nil
	}
	cutoff := time.Now().Add(-time.Duration(retentionHours) * time.Hour).UnixMilli()
	if _, err := s.db.ExecContext(ctx, "DELETE FROM incidents WHERE marked < ?", cutoff); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM process_spikes WHERE ts_ms < ?`, cutoff); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM system_samples WHERE ts_ms < ?`, cutoff); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM governor_events WHERE ts_ms < ?`, cutoff)
	return err
}

// Keep a bounded number of explicitly marked, compressed local captures.
func (s *Store) SaveIncident(ctx context.Context, marked int64, payload []byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO incidents(marked,payload) VALUES (?,?)", marked, payload); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM incidents WHERE marked NOT IN (SELECT marked FROM incidents ORDER BY marked DESC LIMIT 12)"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) IncidentTimes(ctx context.Context) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT marked FROM incidents ORDER BY marked DESC LIMIT 12")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var ms int64
		if err = rows.Scan(&ms); err != nil {
			return nil, err
		}
		out = append(out, ms)
	}
	return out, rows.Err()
}
func (s *Store) LoadIncident(ctx context.Context, ms int64) ([]byte, error) {
	var data []byte
	err := s.db.QueryRowContext(ctx, "SELECT payload FROM incidents WHERE marked=?", ms).Scan(&data)
	return data, err
}
