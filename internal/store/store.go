// Package store persists the DNS query log in SQLite and answers analytics
// queries for the dashboard. Writes are buffered through a channel so DNS
// request handling never blocks on disk I/O.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no cgo)
)

// Status is the resolution outcome recorded for a query.
const (
	StatusBlocked = "blocked"
	StatusAllowed = "allowed"
	StatusCached  = "cached"
	StatusError   = "error"
)

// QueryLog is one recorded DNS query.
type QueryLog struct {
	Time         time.Time
	ClientIP     string
	Domain       string
	QType        string
	Status       string
	Reason       string // whitelist/blacklist/regex/blocklist/ok
	List         string // matching blocklist name, if any
	UpstreamMS   int64  // upstream response time in ms (0 if cached/blocked)
}

// Store wraps the SQLite database.
type Store struct {
	db     *sql.DB
	ch     chan QueryLog
	done   chan struct{}
}

// Open opens (creating if needed) the SQLite database at path and starts the
// background writer.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	// modernc/sqlite is fine with one writer; cap pool to avoid lock contention.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	s := &Store{
		db:   db,
		ch:   make(chan QueryLog, 4096),
		done: make(chan struct{}),
	}
	go s.writer()
	return s, nil
}

const schema = `
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS queries (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER NOT NULL,
    client_ip   TEXT NOT NULL,
    domain      TEXT NOT NULL,
    qtype       TEXT NOT NULL,
    status      TEXT NOT NULL,
    reason      TEXT NOT NULL,
    list        TEXT NOT NULL,
    upstream_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_queries_ts ON queries(ts);
CREATE INDEX IF NOT EXISTS idx_queries_status ON queries(status);
CREATE INDEX IF NOT EXISTS idx_queries_domain ON queries(domain);
`

// Log enqueues a query for asynchronous persistence. Never blocks; drops the
// row if the buffer is full (logging must not stall DNS).
func (s *Store) Log(q QueryLog) {
	select {
	case s.ch <- q:
	default:
	}
}

func (s *Store) writer() {
	const flushInterval = 500 * time.Millisecond
	batch := make([]QueryLog, 0, 256)
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := s.insertBatch(batch); err != nil {
			log.Printf("store: insert batch failed: %v", err)
		}
		batch = batch[:0]
	}

	for {
		select {
		case q, ok := <-s.ch:
			if !ok {
				flush()
				close(s.done)
				return
			}
			batch = append(batch, q)
			if len(batch) >= 256 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (s *Store) insertBatch(batch []QueryLog) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT INTO queries
		(ts, client_ip, domain, qtype, status, reason, list, upstream_ms)
		VALUES (?,?,?,?,?,?,?,?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	for _, q := range batch {
		if _, err := stmt.Exec(q.Time.UnixMilli(), q.ClientIP, q.Domain,
			q.QType, q.Status, q.Reason, q.List, q.UpstreamMS); err != nil {
			stmt.Close()
			tx.Rollback()
			return err
		}
	}
	stmt.Close()
	return tx.Commit()
}

// Close flushes pending writes and closes the database.
func (s *Store) Close() error {
	close(s.ch)
	<-s.done
	return s.db.Close()
}

// Prune deletes rows older than retention (no-op if retention <= 0).
func (s *Store) Prune(retention time.Duration) error {
	if retention <= 0 {
		return nil
	}
	cutoff := time.Now().Add(-retention).UnixMilli()
	_, err := s.db.Exec(`DELETE FROM queries WHERE ts < ?`, cutoff)
	return err
}

// --- Analytics ---

// Summary is the headline statistics block.
type Summary struct {
	Total       int64   `json:"total"`
	Blocked     int64   `json:"blocked"`
	Allowed     int64   `json:"allowed"`
	Cached      int64   `json:"cached"`
	BlockedPct  float64 `json:"blocked_pct"`
	Clients     int64   `json:"clients"`
	AvgUpstream float64 `json:"avg_upstream_ms"`
}

// Summary computes headline stats over the last window (e.g. 24h).
func (s *Store) Summary(ctx context.Context, window time.Duration) (Summary, error) {
	since := time.Now().Add(-window).UnixMilli()
	var sum Summary
	row := s.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COALESCE(SUM(status='blocked'),0),
			COALESCE(SUM(status='allowed'),0),
			COALESCE(SUM(status='cached'),0),
			COUNT(DISTINCT client_ip),
			COALESCE(AVG(CASE WHEN upstream_ms>0 THEN upstream_ms END),0)
		FROM queries WHERE ts >= ?`, since)
	if err := row.Scan(&sum.Total, &sum.Blocked, &sum.Allowed, &sum.Cached,
		&sum.Clients, &sum.AvgUpstream); err != nil {
		return sum, err
	}
	if sum.Total > 0 {
		sum.BlockedPct = float64(sum.Blocked) / float64(sum.Total) * 100
	}
	return sum, nil
}

// DomainCount is a domain with its hit count.
type DomainCount struct {
	Domain string `json:"domain"`
	Count  int64  `json:"count"`
}

// TopDomains returns the most frequent domains, optionally only blocked ones.
func (s *Store) TopDomains(ctx context.Context, window time.Duration, blockedOnly bool, limit int) ([]DomainCount, error) {
	since := time.Now().Add(-window).UnixMilli()
	q := `SELECT domain, COUNT(*) c FROM queries WHERE ts >= ?`
	if blockedOnly {
		q += ` AND status='blocked'`
	}
	q += ` GROUP BY domain ORDER BY c DESC LIMIT ?`
	return s.domainQuery(ctx, q, since, limit)
}

// ClientCount is a client IP with its query count.
type ClientCount struct {
	Client  string `json:"client"`
	Count   int64  `json:"count"`
	Blocked int64  `json:"blocked"`
}

// TopClients returns the busiest clients with their blocked totals.
func (s *Store) TopClients(ctx context.Context, window time.Duration, limit int) ([]ClientCount, error) {
	since := time.Now().Add(-window).UnixMilli()
	rows, err := s.db.QueryContext(ctx, `
		SELECT client_ip, COUNT(*) c, COALESCE(SUM(status='blocked'),0)
		FROM queries WHERE ts >= ?
		GROUP BY client_ip ORDER BY c DESC LIMIT ?`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientCount
	for rows.Next() {
		var c ClientCount
		if err := rows.Scan(&c.Client, &c.Count, &c.Blocked); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) domainQuery(ctx context.Context, query string, args ...any) ([]DomainCount, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DomainCount
	for rows.Next() {
		var d DomainCount
		if err := rows.Scan(&d.Domain, &d.Count); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// TimeBucket is one point in the queries-over-time series.
type TimeBucket struct {
	Bucket  int64 `json:"bucket"` // unix ms at bucket start
	Total   int64 `json:"total"`
	Blocked int64 `json:"blocked"`
}

// Timeline buckets queries into intervals of bucketSize over the window.
func (s *Store) Timeline(ctx context.Context, window, bucketSize time.Duration) ([]TimeBucket, error) {
	since := time.Now().Add(-window).UnixMilli()
	bucketMS := bucketSize.Milliseconds()
	rows, err := s.db.QueryContext(ctx, `
		SELECT (ts/?)*? AS b,
		       COUNT(*),
		       COALESCE(SUM(status='blocked'),0)
		FROM queries WHERE ts >= ?
		GROUP BY b ORDER BY b`, bucketMS, bucketMS, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TimeBucket
	for rows.Next() {
		var b TimeBucket
		if err := rows.Scan(&b.Bucket, &b.Total, &b.Blocked); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// Recent returns the latest n query log rows, newest first.
func (s *Store) Recent(ctx context.Context, n int) ([]QueryLog, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT ts, client_ip, domain, qtype, status, reason, list, upstream_ms
		FROM queries ORDER BY id DESC LIMIT ?`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueryLog
	for rows.Next() {
		var q QueryLog
		var tsMS int64
		if err := rows.Scan(&tsMS, &q.ClientIP, &q.Domain, &q.QType,
			&q.Status, &q.Reason, &q.List, &q.UpstreamMS); err != nil {
			return nil, err
		}
		q.Time = time.UnixMilli(tsMS)
		out = append(out, q)
	}
	return out, rows.Err()
}
