package orchestra

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Event limits.
const (
	// StreamBatch is the most events one read of a stream or bridge takes.
	StreamBatch = 1000
	// EventRetention is how long events are kept by default. Audit lines are never pruned.
	EventRetention = 30 * 24 * time.Hour
)

// Event is one change, in the order it was committed.
type Event struct {
	Seq       int64           `json:"seq"`
	Type      string          `json:"type"`
	Data      json.RawMessage `json:"data"`
	CreatedAt int64           `json:"created_at"`
}

// EventTypes are every type the plane emits; webhooks may subscribe to these (or to "*").
var EventTypes = []string{
	"agent.enrolled", "agent.revoked",
	"run.created", "run.waiting_approval", "run.succeeded", "run.failed", "run.cancelled",
	"task.queued", "task.leased", "task.succeeded", "task.failed", "task.retry",
	"approval.requested", "approval.decided", "approval.expired",
	"schedule.fired",
}

func knownType(t string) bool {
	for _, k := range EventTypes {
		if k == t {
			return true
		}
	}
	return false
}

// event appends an event in the caller's transaction and queues it for every webhook that wants it.
func (e *Engine) event(tx *sql.Tx, tenant, typ string, data map[string]any) error {
	if !knownType(typ) {
		return fmt.Errorf("internal: unknown event type %q", typ)
	}
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	now := e.now()
	res, err := tx.Exec("INSERT INTO events (tenant_id, type, data, created_at) VALUES (?,?,?,?)", tenant, typ, string(b), now)
	if err != nil {
		return err
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return err
	}
	rows, err := tx.Query("SELECT id, types FROM webhooks WHERE tenant_id=?", tenant)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id, types string
		if err := rows.Scan(&id, &types); err != nil {
			rows.Close()
			return err
		}
		for _, t := range splitLabels(types) {
			if t == "*" || t == typ {
				ids = append(ids, id)
				break
			}
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := tx.Exec("INSERT INTO deliveries (webhook_id, event_seq, state, next_at) VALUES (?,?, 'pending', ?)",
			id, seq, now); err != nil {
			return err
		}
	}
	return nil
}

// Events returns a tenant's events after seq, oldest first.
func (e *Engine) Events(tenant string, after int64, limit int) ([]Event, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	rows, err := e.db.Query("SELECT seq, type, data, created_at FROM events WHERE tenant_id=? AND seq>? ORDER BY seq LIMIT ?",
		tenant, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var ev Event
		var data string
		if err := rows.Scan(&ev.Seq, &ev.Type, &data, &ev.CreatedAt); err != nil {
			return nil, err
		}
		ev.Data = json.RawMessage(data)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func auditHash(prev string, tenant, actor, action, target, detail string, at int64) string {
	h := sha256.New()
	for _, f := range []string{prev, tenant, actor, action, target, detail, fmt.Sprint(at)} {
		fmt.Fprintf(h, "%d:%s|", len(f), f) // length-prefixed: no two field lists hash the same
	}
	return hex.EncodeToString(h.Sum(nil))
}

// audit appends one action to the hash chain in the caller's transaction (immediate transactions serialise it).
func (e *Engine) audit(tx *sql.Tx, tenant, actor, action, target string, detail any) error {
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	var prev string
	err = tx.QueryRow("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").Scan(&prev)
	if err == sql.ErrNoRows {
		prev = strings.Repeat("0", 64)
	} else if err != nil {
		return err
	}
	at := e.now()
	_, err = tx.Exec("INSERT INTO audit (tenant_id, actor, action, target, detail, created_at, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)",
		tenant, actor, action, target, string(b), at, prev, auditHash(prev, tenant, actor, action, target, string(b), at))
	return err
}

// AuditEntry is one line of the audit log.
type AuditEntry struct {
	Seq       int64           `json:"seq"`
	Actor     string          `json:"actor"`
	Action    string          `json:"action"`
	Target    string          `json:"target"`
	Detail    json.RawMessage `json:"detail"`
	CreatedAt int64           `json:"created_at"`
	Hash      string          `json:"hash"`
}

// Audit returns a tenant's audit lines after seq.
func (e *Engine) Audit(tenant string, after int64, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	rows, err := e.db.Query("SELECT seq, actor, action, target, detail, created_at, hash FROM audit WHERE tenant_id=? AND seq>? "+
		"ORDER BY seq LIMIT ?", tenant, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var a AuditEntry
		var d string
		if err := rows.Scan(&a.Seq, &a.Actor, &a.Action, &a.Target, &d, &a.CreatedAt, &a.Hash); err != nil {
			return nil, err
		}
		a.Detail = json.RawMessage(d)
		out = append(out, a)
	}
	return out, rows.Err()
}

// VerifyAudit walks the whole chain: every line must hash to what it says and point at the line before it.
// It returns the number of lines checked, or an error naming the exact line where the chain breaks: the line that
// was changed, the line that does not follow the one before it (and the missing sequence numbers when lines were
// removed). The chain alone cannot catch someone who rewrites the store and recomputes every later hash; keep
// AuditHead somewhere outside the store to catch that too.
func (e *Engine) VerifyAudit() (int64, error) {
	rows, err := e.db.Query("SELECT seq, tenant_id, actor, action, target, detail, created_at, prev_hash, hash FROM audit ORDER BY seq")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	prev := strings.Repeat("0", 64)
	var n, last int64
	for rows.Next() {
		var seq, at int64
		var tenant, actor, action, target, detail, ph, h string
		if err := rows.Scan(&seq, &tenant, &actor, &action, &target, &detail, &at, &ph, &h); err != nil {
			return n, err
		}
		if ph != prev {
			if seq != last+1 {
				return n, fmt.Errorf("audit line %d does not follow line %d: %s removed", seq, last, missing(last+1, seq-1))
			}
			return n, fmt.Errorf("audit line %d does not follow line %d (a line was removed, inserted or moved)", seq, last)
		}
		if auditHash(ph, tenant, actor, action, target, detail, at) != h {
			return n, fmt.Errorf("audit line %d was changed after it was written", seq)
		}
		prev, last = h, seq
		n++
	}
	return n, rows.Err()
}

func missing(from, to int64) string {
	if from == to {
		return fmt.Sprintf("line %d was", from)
	}
	return fmt.Sprintf("lines %d to %d were", from, to)
}

// AuditHead returns the newest audit line's sequence number and hash ("", 0 for an empty log). Recording it outside
// the store (a signed report, a ticket, another machine) lets a later check prove nothing before it was rewritten.
func (e *Engine) AuditHead() (int64, string, error) {
	var seq int64
	var h string
	err := e.db.QueryRow("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").Scan(&seq, &h)
	if err == sql.ErrNoRows {
		return 0, "", nil
	}
	return seq, h, err
}

// CheckAuditHead verifies the whole chain and that line seq still has the recorded hash.
func (e *Engine) CheckAuditHead(seq int64, hash string) error {
	if _, err := e.VerifyAudit(); err != nil {
		return err
	}
	var h string
	err := e.db.QueryRow("SELECT hash FROM audit WHERE seq=?", seq).Scan(&h)
	if err == sql.ErrNoRows {
		return fmt.Errorf("audit line %d is gone (the log was cut or rewritten)", seq)
	}
	if err != nil {
		return err
	}
	if h != hash {
		return fmt.Errorf("audit line %d no longer has the recorded hash (the log was rewritten)", seq)
	}
	return nil
}

// PruneEvents deletes events older than olderThan. An event that still has a pending webhook delivery is kept, and
// the finished delivery rows of deleted events go with them. Audit lines are never pruned.
func (e *Engine) PruneEvents(olderThan time.Duration) (int64, error) {
	if olderThan < time.Hour {
		return 0, errors.New("prune: keep at least one hour of events")
	}
	cut := e.now() - int64(olderThan/time.Second)
	var n int64
	err := e.tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM events WHERE created_at < ? AND NOT EXISTS (
			SELECT 1 FROM deliveries d WHERE d.event_seq = events.seq AND d.state = 'pending')`, cut)
		if err != nil {
			return err
		}
		if n, err = res.RowsAffected(); err != nil {
			return err
		}
		_, err = tx.Exec("DELETE FROM deliveries WHERE state <> 'pending' AND event_seq NOT IN (SELECT seq FROM events)")
		return err
	})
	return n, err
}

// ErrStreamDone is returned when a stream reached StreamMax; the client reconnects with the last seq it saw.
var ErrStreamDone = errors.New("event stream reached its maximum duration")

// Stream sends a tenant's events after seq to send, oldest first: first the backlog, then each new event as it is
// committed. It pings every StreamPing while idle (ping may be nil) and returns ErrStreamDone after StreamMax, or
// ctx's error when ctx ends, or the first error from send or ping. It takes Changed() before every read, so an
// event committed between a read and the wait is never missed.
func (e *Engine) Stream(ctx context.Context, tenant string, after int64, send func(Event) error, ping func() error) error {
	if tenant == "" {
		return errors.New("stream: tenant is empty")
	}
	if send == nil {
		return errors.New("stream: send is nil")
	}
	if after < 0 {
		after = 0
	}
	limit := time.NewTimer(e.StreamMax)
	defer limit.Stop()
	tick := time.NewTicker(e.StreamPing)
	defer tick.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		changed := e.Changed()
		evs, err := e.Events(tenant, after, StreamBatch)
		if err != nil {
			return err
		}
		if e.streamHook != nil {
			e.streamHook()
		}
		for _, ev := range evs {
			if err := send(ev); err != nil {
				return err
			}
			after = ev.Seq
		}
		if len(evs) == StreamBatch {
			continue // more backlog waiting: read again before waiting
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-limit.C:
			return ErrStreamDone
		case <-changed:
		case <-tick.C:
			if ping != nil {
				if err := ping(); err != nil {
					return err
				}
			}
		}
	}
}

// LastEventSeq is the newest event's sequence number across all tenants (0 when there are none).
func (e *Engine) LastEventSeq() (int64, error) {
	var seq int64
	err := e.db.QueryRow("SELECT COALESCE(MAX(seq), 0) FROM events").Scan(&seq)
	return seq, err
}

// Publisher receives one committed event for a tenant (the live dashboard hub implements it).
type Publisher func(tenant, typ string, data map[string]any) error

// Bridge hands every event committed after seq `from` to publish, in seq order across tenants, until ctx ends. It
// reads only committed rows, so a rolled-back change is never published. It returns the last seq it published, and
// nil when ctx ends; an error from publish (an unknown type or oversize data is a programming error) stops it.
func (e *Engine) Bridge(ctx context.Context, from int64, publish Publisher) (int64, error) {
	if publish == nil {
		return from, errors.New("bridge: publish is nil")
	}
	last := from
	for {
		if ctx.Err() != nil {
			return last, nil
		}
		changed := e.Changed()
		rows, err := e.db.Query("SELECT seq, tenant_id, type, data FROM events WHERE seq>? ORDER BY seq LIMIT ?", last, StreamBatch)
		if err != nil {
			return last, err
		}
		type item struct {
			seq         int64
			tenant, typ string
			data        map[string]any
		}
		var batch []item
		for rows.Next() {
			var it item
			var raw string
			if err := rows.Scan(&it.seq, &it.tenant, &it.typ, &raw); err != nil {
				rows.Close()
				return last, err
			}
			if err := json.Unmarshal([]byte(raw), &it.data); err != nil {
				rows.Close()
				return last, fmt.Errorf("event %d: data is not a JSON object: %w", it.seq, err)
			}
			batch = append(batch, it)
		}
		if err := rows.Close(); err != nil {
			return last, err
		}
		for _, it := range batch {
			if err := publish(it.tenant, it.typ, it.data); err != nil {
				return last, fmt.Errorf("publish event %d (%s): %w", it.seq, it.typ, err)
			}
			last = it.seq
		}
		if len(batch) == StreamBatch {
			continue
		}
		select {
		case <-ctx.Done():
			return last, nil
		case <-changed:
		}
	}
}
