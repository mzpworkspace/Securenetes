package orchestra

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mzpworkspace/securenetes/internal/live"
)

// emit commits one event for tenant in its own transaction.
func emit(t testing.TB, e *Engine, tenant, typ string) {
	t.Helper()
	if err := e.tx(func(tx *sql.Tx) error { return e.event(tx, tenant, typ, map[string]any{"n": 1}) }); err != nil {
		t.Fatal(err)
	}
}

func countRows(t *testing.T, e *Engine, q string, args ...any) int {
	t.Helper()
	var n int
	if err := e.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func addWebhook(t *testing.T, e *Engine, tenant, types string) string {
	t.Helper()
	id, err := newID("wh_")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Exec("INSERT INTO webhooks (id, tenant_id, url, secret, types, created_at) VALUES (?,?,?,?,?,?)",
		id, tenant, "https://hooks.example.test/x", "s", types, e.now()); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestEventRollbackLeavesNoEventAndNoDelivery(t *testing.T) {
	e, _, _ := tempEngine(t)
	tenant, _, err := e.CreateTenant("acme")
	if err != nil {
		t.Fatal(err)
	}
	addWebhook(t, e, tenant, "*")
	before := countRows(t, e, "SELECT COUNT(*) FROM events")
	from, err := e.LastEventSeq()
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("later step failed")
	err = e.tx(func(tx *sql.Tx) error {
		if err := e.event(tx, tenant, "run.created", map[string]any{"run_id": "run_x"}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("tx err = %v, want the step's error", err)
	}
	if n := countRows(t, e, "SELECT COUNT(*) FROM events"); n != before {
		t.Fatalf("events after rollback = %d, want %d", n, before)
	}
	if n := countRows(t, e, "SELECT COUNT(*) FROM deliveries"); n != 0 {
		t.Fatalf("deliveries after rollback = %d, want 0", n)
	}
	// And the bridge publishes nothing for it.
	var got []string
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := e.Bridge(ctx, from, func(_, typ string, _ map[string]any) error { got = append(got, typ); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("bridge published %v for a rolled-back change", got)
	}
}

func TestEventUnknownTypeIsAnError(t *testing.T) {
	e, _, _ := tempEngine(t)
	err := e.tx(func(tx *sql.Tx) error { return e.event(tx, "tn_x", "run.exploded", nil) })
	if err == nil || !strings.Contains(err.Error(), "unknown event type") {
		t.Fatalf("err = %v, want unknown event type", err)
	}
}

func TestEventsOrderedWithoutGapsUnderConcurrency(t *testing.T) {
	e, _, _ := tempEngine(t)
	const n = 500
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- e.tx(func(tx *sql.Tx) error { return e.event(tx, "tn_a", "task.queued", map[string]any{"n": 1}) })
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var all []Event
	var after int64
	for {
		evs, err := e.Events("tn_a", after, 1000)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) == 0 {
			break
		}
		all = append(all, evs...)
		after = evs[len(evs)-1].Seq
	}
	if len(all) != n {
		t.Fatalf("got %d events, want %d", len(all), n)
	}
	for i := 1; i < len(all); i++ {
		if all[i].Seq != all[i-1].Seq+1 {
			t.Fatalf("seq %d then %d: not strictly increasing without gaps", all[i-1].Seq, all[i].Seq)
		}
	}
}

func TestStreamTenantIsolationAndBacklogThenLive(t *testing.T) {
	e, _, _ := tempEngine(t)
	emit(t, e, "tn_a", "run.created")
	emit(t, e, "tn_b", "run.created")
	emit(t, e, "tn_a", "task.queued")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := make(chan Event, 16)
	done := make(chan error, 1)
	go func() {
		done <- e.Stream(ctx, "tn_a", 0, func(ev Event) error { got <- ev; return nil }, nil)
	}()
	want := []string{"run.created", "task.queued"}
	for _, w := range want {
		select {
		case ev := <-got:
			if ev.Type != w {
				t.Fatalf("backlog event %q, want %q", ev.Type, w)
			}
		case <-ctx.Done():
			t.Fatal("backlog not delivered")
		}
	}
	emit(t, e, "tn_b", "run.failed") // another tenant: must never arrive
	emit(t, e, "tn_a", "run.succeeded")
	select {
	case ev := <-got:
		if ev.Type != "run.succeeded" {
			t.Fatalf("live event %q, want run.succeeded (tenant B leaked?)", ev.Type)
		}
	case <-ctx.Done():
		t.Fatal("live event not delivered")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("stream end = %v, want context.Canceled", err)
	}
	select {
	case ev := <-got:
		t.Fatalf("unexpected extra event %+v", ev)
	default:
	}
}

func TestStreamDoesNotMissAChangeBetweenReadAndWait(t *testing.T) {
	e, _, _ := tempEngine(t)
	e.StreamPing = time.Hour // no ping can rescue a missed wake-up
	e.StreamMax = time.Hour
	var once sync.Once
	e.streamHook = func() {
		once.Do(func() { emit(t, e, "tn_a", "run.created") }) // committed after the backlog read, before the wait
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got := make(chan Event, 1)
	go func() {
		_ = e.Stream(ctx, "tn_a", 0, func(ev Event) error { got <- ev; return nil }, nil)
	}()
	select {
	case ev := <-got:
		if ev.Type != "run.created" {
			t.Fatalf("event %q, want run.created", ev.Type)
		}
	case <-ctx.Done():
		t.Fatal("a change committed between the backlog read and the wait was missed")
	}
}

func TestStreamPingsAndEndsAtMaxDuration(t *testing.T) {
	e, _, _ := tempEngine(t)
	e.StreamPing = 10 * time.Millisecond
	e.StreamMax = 120 * time.Millisecond
	pings := 0
	start := time.Now()
	err := e.Stream(context.Background(), "tn_a", 0, func(Event) error { return nil }, func() error { pings++; return nil })
	if !errors.Is(err, ErrStreamDone) {
		t.Fatalf("err = %v, want ErrStreamDone", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("stream lasted %v, past its max", took)
	}
	if pings == 0 {
		t.Fatal("an idle stream was never pinged")
	}
	// A send or ping error ends the stream with that error.
	boom := errors.New("client gone")
	emit(t, e, "tn_a", "run.created")
	if err := e.Stream(context.Background(), "tn_a", 0, func(Event) error { return boom }, nil); !errors.Is(err, boom) {
		t.Fatalf("send error: got %v", err)
	}
}

func TestStreamRefusesBadInput(t *testing.T) {
	e, _, _ := tempEngine(t)
	if err := e.Stream(context.Background(), "", 0, func(Event) error { return nil }, nil); err == nil {
		t.Fatal("empty tenant accepted")
	}
	if err := e.Stream(context.Background(), "tn_a", 0, nil, nil); err == nil {
		t.Fatal("nil send accepted")
	}
}

func TestStreamDrainsABacklogLargerThanOneBatch(t *testing.T) {
	e, _, _ := tempEngine(t)
	err := e.tx(func(tx *sql.Tx) error {
		for i := 0; i < StreamBatch+5; i++ {
			if err := e.event(tx, "tn_a", "task.queued", map[string]any{"i": i}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	err = e.Stream(ctx, "tn_a", 0, func(Event) error {
		n++
		if n == StreamBatch+5 {
			cancel()
		}
		return nil
	}, nil)
	if !errors.Is(err, context.Canceled) || n != StreamBatch+5 {
		t.Fatalf("delivered %d of %d (err %v)", n, StreamBatch+5, err)
	}
}

func TestPruneKeepsEventsWithPendingDeliveries(t *testing.T) {
	e, _, c := tempEngine(t)
	tenant, _, err := e.CreateTenant("acme")
	if err != nil {
		t.Fatal(err)
	}
	wh := addWebhook(t, e, tenant, "run.created")
	emit(t, e, tenant, "run.created") // delivery pending
	emit(t, e, tenant, "task.queued") // no subscriber, no delivery
	emit(t, e, tenant, "run.created") // delivery that we mark sent
	if _, err := e.db.Exec("UPDATE deliveries SET state='sent' WHERE webhook_id=? AND event_seq=(SELECT MAX(event_seq) FROM deliveries)", wh); err != nil {
		t.Fatal(err)
	}
	pendingSeq := int64(0)
	if err := e.db.QueryRow("SELECT event_seq FROM deliveries WHERE state='pending'").Scan(&pendingSeq); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(EventRetention + time.Hour)
	emit(t, e, tenant, "run.succeeded") // fresh: kept
	n, err := e.PruneEvents(EventRetention)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("pruned %d, want 2 (the undelivered-free and the sent one)", n)
	}
	if countRows(t, e, "SELECT COUNT(*) FROM events WHERE seq=?", pendingSeq) != 1 {
		t.Fatal("an event with a pending delivery was pruned")
	}
	if countRows(t, e, "SELECT COUNT(*) FROM events WHERE type='run.succeeded'") != 1 {
		t.Fatal("a fresh event was pruned")
	}
	if countRows(t, e, "SELECT COUNT(*) FROM deliveries WHERE state='sent'") != 0 {
		t.Fatal("the finished delivery of a pruned event was kept")
	}
	if countRows(t, e, "SELECT COUNT(*) FROM deliveries WHERE state='pending'") != 1 {
		t.Fatal("the pending delivery was lost")
	}
	if _, err := e.PruneEvents(time.Minute); err == nil {
		t.Fatal("a prune window under one hour was accepted")
	}
	if n, err := e.VerifyAudit(); err != nil || n == 0 {
		t.Fatalf("audit must never be pruned: n=%d err=%v", n, err)
	}
}

// auditLines makes a tenant with several audit lines and returns the engine.
func auditLines(t *testing.T) *Engine {
	t.Helper()
	e, _, _ := tempEngine(t)
	_, key, err := e.CreateTenant("acme")
	if err != nil {
		t.Fatal(err)
	}
	p := mustAuth(t, e, key)
	for i := 0; i < 4; i++ {
		if _, err := e.CreateKey(p, RoleViewer, fmt.Sprintf("ci%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := e.VerifyAudit(); err != nil || n < 5 {
		t.Fatalf("setup: n=%d err=%v", n, err)
	}
	return e
}

func TestVerifyAuditNamesTheExactLine(t *testing.T) {
	type row struct {
		seq, at                                      int64
		tenant, actor, action, target, detail, ph, h string
	}
	read := func(t *testing.T, e *Engine, seq int64) row {
		var r row
		if err := e.db.QueryRow("SELECT seq, created_at, tenant_id, actor, action, target, detail, prev_hash, hash FROM audit WHERE seq=?", seq).
			Scan(&r.seq, &r.at, &r.tenant, &r.actor, &r.action, &r.target, &r.detail, &r.ph, &r.h); err != nil {
			t.Fatal(err)
		}
		return r
	}
	cases := []struct {
		name   string
		tamper func(t *testing.T, e *Engine)
		want   string
	}{
		{"changed detail", func(t *testing.T, e *Engine) {
			if _, err := e.db.Exec(`UPDATE audit SET detail='{"role":"admin"}' WHERE seq=3`); err != nil {
				t.Fatal(err)
			}
		}, "audit line 3 was changed"},
		{"removed middle line", func(t *testing.T, e *Engine) {
			if _, err := e.db.Exec("DELETE FROM audit WHERE seq=3"); err != nil {
				t.Fatal(err)
			}
		}, "audit line 4 does not follow line 2: line 3 was removed"},
		{"inserted line", func(t *testing.T, e *Engine) {
			last := read(t, e, 5)
			// A forged line after a gap, hashed correctly but pointing at nothing real.
			h := auditHash(strings.Repeat("f", 64), last.tenant, "attacker", "key.create", "x", "{}", last.at)
			if _, err := e.db.Exec("INSERT INTO audit (seq, tenant_id, actor, action, target, detail, created_at, prev_hash, hash) VALUES (9,?,?,?,?,?,?,?,?)",
				last.tenant, "attacker", "key.create", "x", "{}", last.at, strings.Repeat("f", 64), h); err != nil {
				t.Fatal(err)
			}
		}, "audit line 9 does not follow line 5: lines 6 to 8 were removed"},
		{"inserted line in place", func(t *testing.T, e *Engine) {
			// Replace line 3 with a forged line that is internally consistent (hash matches its own fields).
			r := read(t, e, 3)
			h := auditHash(r.ph, r.tenant, "attacker", r.action, r.target, r.detail, r.at)
			if _, err := e.db.Exec("UPDATE audit SET actor='attacker', hash=? WHERE seq=3", h); err != nil {
				t.Fatal(err)
			}
		}, "audit line 4 does not follow line 3"},
		{"reordered lines", func(t *testing.T, e *Engine) {
			a, b := read(t, e, 2), read(t, e, 4)
			for _, x := range []struct {
				seq int64
				r   row
			}{{2, b}, {4, a}} {
				if _, err := e.db.Exec("UPDATE audit SET tenant_id=?, actor=?, action=?, target=?, detail=?, created_at=?, prev_hash=?, hash=? WHERE seq=?",
					x.r.tenant, x.r.actor, x.r.action, x.r.target, x.r.detail, x.r.at, x.r.ph, x.r.h, x.seq); err != nil {
					t.Fatal(err)
				}
			}
		}, "audit line 2 does not follow line 1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := auditLines(t)
			tc.tamper(t, e)
			_, err := e.VerifyAudit()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("VerifyAudit err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestAuditHeadCatchesAFullRewrite(t *testing.T) {
	e := auditLines(t)
	seq, head, err := e.AuditHead()
	if err != nil || seq == 0 || len(head) != 64 {
		t.Fatalf("head = %d %q %v", seq, head, err)
	}
	if err := e.CheckAuditHead(seq, head); err != nil {
		t.Fatalf("clean log failed its own head: %v", err)
	}
	// Rewrite line 2 and recompute every later hash: the chain alone verifies again ...
	rows, err := e.db.Query("SELECT seq, tenant_id, actor, action, target, detail, created_at FROM audit ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	type line struct {
		seq, at                               int64
		tenant, actor, action, target, detail string
	}
	var ls []line
	for rows.Next() {
		var l line
		if err := rows.Scan(&l.seq, &l.tenant, &l.actor, &l.action, &l.target, &l.detail, &l.at); err != nil {
			t.Fatal(err)
		}
		ls = append(ls, l)
	}
	rows.Close()
	prev := strings.Repeat("0", 64)
	for _, l := range ls {
		if l.seq == 2 {
			l.actor = "attacker"
		}
		h := auditHash(prev, l.tenant, l.actor, l.action, l.target, l.detail, l.at)
		if _, err := e.db.Exec("UPDATE audit SET actor=?, prev_hash=?, hash=? WHERE seq=?", l.actor, prev, h, l.seq); err != nil {
			t.Fatal(err)
		}
		prev = h
	}
	if _, err := e.VerifyAudit(); err != nil {
		t.Fatalf("setup: recomputed chain should verify on its own, got %v", err)
	}
	// ... but not against the head recorded outside the store.
	if err := e.CheckAuditHead(seq, head); err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Fatalf("full rewrite not caught by the recorded head: %v", err)
	}
	if err := e.CheckAuditHead(seq+100, head); err == nil || !strings.Contains(err.Error(), "gone") {
		t.Fatalf("missing head line not caught: %v", err)
	}
}

func TestEventTypesMatchTheLiveHub(t *testing.T) {
	if !reflect.DeepEqual(EventTypes, live.PlaneTypes) {
		t.Fatalf("internal/live.PlaneTypes drifted from orchestra.EventTypes:\n live  %v\n plane %v", live.PlaneTypes, EventTypes)
	}
}

func TestBridgePublishesCommittedEventsInOrderToTheLiveHub(t *testing.T) {
	e, _, _ := tempEngine(t)
	emit(t, e, "tn_a", "agent.enrolled") // before `from`: never republished
	from, err := e.LastEventSeq()
	if err != nil {
		t.Fatal(err)
	}
	hub := live.New()
	sub, _, err := hub.Subscribe("tn_a", "s1", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Unsubscribe(sub)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := e.Bridge(ctx, from, func(tenant, typ string, data map[string]any) error {
			_, err := hub.Publish(tenant, typ, data)
			return err
		})
		done <- err
	}()
	// Every plane event type must be accepted by the hub.
	for _, typ := range EventTypes {
		emit(t, e, "tn_a", typ)
	}
	emit(t, e, "tn_b", "run.created") // another tenant's room
	for _, want := range EventTypes {
		select {
		case ev := <-sub.C:
			if ev.Type != want {
				t.Fatalf("hub got %q, want %q (order or tenant broken)", ev.Type, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("hub never got %q", want)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("bridge: %v", err)
	}
	select {
	case ev := <-sub.C:
		t.Fatalf("tenant A's room got an extra event %+v", ev)
	default:
	}
}

func TestBridgeStopsOnAPublishError(t *testing.T) {
	e, _, _ := tempEngine(t)
	emit(t, e, "tn_a", "run.created")
	boom := errors.New("hub refused")
	last, err := e.Bridge(context.Background(), 0, func(string, string, map[string]any) error { return boom })
	if !errors.Is(err, boom) || last != 0 {
		t.Fatalf("last=%d err=%v, want 0 and the publish error", last, err)
	}
	if _, err := e.Bridge(context.Background(), 0, nil); err == nil {
		t.Fatal("nil publisher accepted")
	}
}

func BenchmarkEvent(b *testing.B) {
	e, err := Open(b.TempDir() + "/bench.db")
	if err != nil {
		b.Fatal(err)
	}
	defer e.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		emit(b, e, "tn_a", "task.queued")
	}
}

func BenchmarkVerifyAudit(b *testing.B) {
	e, err := Open(b.TempDir() + "/bench.db")
	if err != nil {
		b.Fatal(err)
	}
	defer e.Close()
	const lines = 100_000
	err = e.tx(func(tx *sql.Tx) error {
		for i := 0; i < lines; i++ {
			if err := e.audit(tx, "tn_a", "key_x", "key.create", fmt.Sprintf("k%d", i), map[string]any{"role": "viewer"}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, err := e.VerifyAudit()
		if err != nil || n != lines {
			b.Fatalf("n=%d err=%v", n, err)
		}
	}
}
