// Package orchestra is Securenetes' orchestration and coordination plane: the durable run engine, the scheduler,
// the agents that run inside a company, and the channels between them.
//
// Shape
//   - A run is a workflow (Workflows) with validated parameters. Its steps are tasks (one Securenetes command on
//     an agent) or approvals (a person with the approver role). State lives in SQLite; every change is one
//     transaction, so a crash never leaves a half-moved run and the server picks up where it stopped.
//   - Agents enrol once with a one-time token, keep an Ed25519 key, and only ever call out: they long-poll for
//     a task, heartbeat while it runs, and post the result. Every agent request is signed; every task is signed
//     by the server and checked by the agent (verb allow-list, expiry, its own id) before anything runs.
//   - A task is leased, not handed over: a lost agent's lease runs out and the task is queued again with backoff,
//     up to its attempts. A command that fails on its own (exit code) is not retried: it would fail again.
//   - The mirror sits in the middle: a step may Require a field of its JSON result (mirror_passed, applied) and the
//     run stops if it is not true. Anything destructive waits for an approval; the twin context may never be prod.
//   - Every change is an event (outbox, streamed over SSE, pushed to signed webhooks) and every action by a
//     person or agent is in a hash-chained audit log that Verify can check end to end.
package orchestra

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure Go SQLite, already the control plane's store
)

// schemaVersion is the newest store schema this binary knows. A store newer than this refuses to open.
const schemaVersion = 1

// migrations[i] upgrades a store from version i to i+1. Each runs in one transaction.
var migrations = []string{migration1}

const migration1 = `
CREATE TABLE tenants (id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE keys (hash TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), role TEXT NOT NULL,
    label TEXT NOT NULL, created_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE enroll_tokens (hash TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), labels TEXT NOT NULL,
    expires_at INTEGER NOT NULL, used_at INTEGER);
CREATE TABLE agents (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), name TEXT NOT NULL,
    public_key BLOB NOT NULL UNIQUE, labels TEXT NOT NULL, enrolled_at INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE agent_nonces (agent_id TEXT NOT NULL, nonce TEXT NOT NULL, expires_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, nonce));
CREATE TABLE runs (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), workflow TEXT NOT NULL,
    params TEXT NOT NULL, state TEXT NOT NULL, step INTEGER NOT NULL, error TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL,
    idem_key TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, UNIQUE (tenant_id, idem_key));
CREATE INDEX runs_tenant ON runs (tenant_id, created_at);
CREATE TABLE tasks (id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), tenant_id TEXT NOT NULL,
    step INTEGER NOT NULL, name TEXT NOT NULL, argv TEXT NOT NULL, labels TEXT NOT NULL, state TEXT NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL, timeout_s INTEGER NOT NULL, agent_id TEXT,
    lease_until INTEGER, deadline INTEGER, not_before INTEGER NOT NULL, exit_code INTEGER, output TEXT, stderr_tail TEXT,
    error TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX tasks_queue ON tasks (tenant_id, state, not_before, created_at);
CREATE TABLE approvals (id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), tenant_id TEXT NOT NULL,
    step INTEGER NOT NULL, reason TEXT NOT NULL, state TEXT NOT NULL, requested_by TEXT NOT NULL, decided_by TEXT,
    decided_at INTEGER, note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE schedules (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), workflow TEXT NOT NULL,
    params TEXT NOT NULL, every_s INTEGER NOT NULL, next_at INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, type TEXT NOT NULL,
    data TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX events_tenant ON events (tenant_id, seq);
CREATE TABLE audit (seq INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, actor TEXT NOT NULL,
    action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL, prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL);
CREATE TABLE webhooks (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), url TEXT NOT NULL,
    secret TEXT NOT NULL, types TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE deliveries (id INTEGER PRIMARY KEY AUTOINCREMENT, webhook_id TEXT NOT NULL REFERENCES webhooks(id),
    event_seq INTEGER NOT NULL, state TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL,
    last_error TEXT NOT NULL DEFAULT '', UNIQUE (webhook_id, event_seq));
CREATE INDEX deliveries_due ON deliveries (state, next_at);`

// Engine is the durable state of the plane. All methods are safe for concurrent use: SQLite serialises writers
// (immediate transactions), and the waker tells long-polls and event streams that something changed.
type Engine struct {
	db *sql.DB
	// Now is the clock (replaced in tests).
	Now func() time.Time
	// Lease is how long an agent holds a task without a heartbeat.
	Lease time.Duration
	// ApprovalTTL is how long an approval waits before the run fails.
	ApprovalTTL time.Duration
	// StreamPing is how often an idle event stream is pinged; StreamMax is how long one stream may stay open.
	StreamPing time.Duration
	StreamMax  time.Duration
	wake       waker
	// streamHook runs right after a stream reads the store (tests commit a change there, before the wait).
	streamHook func()
}

// Open creates or opens the store at path, applying pending migrations in order. A store whose schema version
// is newer than this binary is refused (fail closed).
func Open(path string) (*Engine, error) {
	if path == "" {
		return nil, errors.New("store path is empty")
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(10000)"+
		"&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	db.SetMaxOpenConns(8)
	e := &Engine{db: db, Now: time.Now, Lease: 60 * time.Second, ApprovalTTL: 24 * time.Hour,
		StreamPing: 15 * time.Second, StreamMax: 10 * time.Minute}
	if err := e.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open store %s: %w", path, err)
	}
	return e, nil
}

func (e *Engine) migrate() error {
	if _, err := e.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		return err
	}
	var current int64
	if err := e.db.QueryRow("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&current); err != nil {
		return err
	}
	if current > schemaVersion {
		return fmt.Errorf("SOLUTION: this store is schema version %d, this binary knows %d; upgrade Securenetes (refusing to open a newer store)", current, schemaVersion)
	}
	for v := current + 1; v <= schemaVersion; v++ {
		err := e.tx(func(tx *sql.Tx) error {
			if _, err := tx.Exec(migrations[v-1]); err != nil {
				return err
			}
			_, err := tx.Exec("INSERT INTO schema_migrations (version, applied_at) VALUES (?,?)", v, e.now())
			return err
		})
		if err != nil {
			return fmt.Errorf("apply migration %d: %w", v, err)
		}
	}
	return nil
}

// Close the store.
func (e *Engine) Close() error { return e.db.Close() }

func (e *Engine) now() int64 { return e.Now().Unix() }

func (e *Engine) tx(fn func(*sql.Tx) error) error {
	t, err := e.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(t); err != nil {
		_ = t.Rollback()
		return err
	}
	if err := t.Commit(); err != nil {
		return err
	}
	e.wake.notify()
	return nil
}

// Error is a refusal with the HTTP status it maps to.
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

func refuse(status int, format string, a ...any) error {
	return &Error{status, fmt.Sprintf(format, a...)}
}

// ErrNotFound is returned when a row the caller may see does not exist.
var ErrNotFound = &Error{404, "not found"}

// newID makes a prefix plus 32 hex characters from crypto/rand. A rand failure is an error, never a panic and
// never a predictable fallback.
func newID(prefix string) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand: %w", err)
	}
	return prefix + hex.EncodeToString(b), nil
}

func hashSecret(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func joinLabels(ls []string) string { return strings.Join(ls, ",") }

func splitLabels(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

// waker wakes everyone waiting for a change. A waiter takes the channel BEFORE it reads the store, then waits
// on it: taking it first is what makes a change between the read and the wait impossible to miss.
type waker struct {
	mu sync.Mutex
	ch chan struct{}
}

func (w *waker) wait() <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ch == nil {
		w.ch = make(chan struct{})
	}
	return w.ch
}

func (w *waker) notify() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ch != nil {
		close(w.ch)
		w.ch = nil
	}
}

// Changed returns a channel that is closed at the next committed change. Take it before reading the store.
func (e *Engine) Changed() <-chan struct{} { return e.wake.wait() }
