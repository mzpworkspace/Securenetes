// Package live carries what just happened in a company to every open dashboard of that company, as it happens.
//
// A Hub keeps one room per tenant. Publish never waits: every subscriber has a bounded queue, and a subscriber that
// falls behind loses events and is told how many (a "gap"), so it reloads instead of showing stale numbers. The last
// Keep events of each room are kept in memory, so a dashboard that reconnects gets exactly what it missed.
//
// Events carry ids, counts and labels only, never a value from a customer's file, database or report body.
package live

import (
	"errors"
	"sync"
	"time"
)

// Limits.
const (
	Queue          = 256  // events waiting per subscriber
	Keep           = 1000 // recent events kept per tenant for resume
	MaxPerTenant   = 200  // open streams per tenant
	MaxPerSession  = 3    // open streams per signed-in session (tabs)
	MaxDataEntries = 16   // keys in one event's data
)

// Event types.
const (
	ReportReceived = "report.received"
	MemberChanged  = "member.changed"
	KeyRotated     = "key.rotated"
	Gap            = "gap" // the subscriber missed events: reload what it shows
)

// PlaneTypes are the orchestration plane's event types (runs, tasks, approvals, agents, schedules). They reach the
// dashboard through the plane's event bridge; internal/orchestra's tests keep this list equal to its EventTypes.
var PlaneTypes = []string{
	"agent.enrolled", "agent.revoked",
	"run.created", "run.waiting_approval", "run.succeeded", "run.failed", "run.cancelled",
	"task.queued", "task.leased", "task.succeeded", "task.failed", "task.retry",
	"approval.requested", "approval.decided", "approval.expired",
	"schedule.fired",
}

var known = func() map[string]bool {
	m := map[string]bool{ReportReceived: true, MemberChanged: true, KeyRotated: true, Gap: true}
	for _, t := range PlaneTypes {
		m[t] = true
	}
	return m
}()

// Event is one thing that happened. ID grows across the hub, so a reconnecting client resumes after its last one.
type Event struct {
	ID   uint64         `json:"id"`
	Type string         `json:"type"`
	At   int64          `json:"at"`
	Data map[string]any `json:"data,omitempty"`
}

// Errors.
var (
	ErrTooMany = errors.New("too many live streams open")
	ErrType    = errors.New("unknown event type")
)

// Sub is one open stream.
type Sub struct {
	C       chan Event
	tenant  string
	session string
	mu      sync.Mutex
	dropped int
}

// Dropped returns how many events this subscriber missed since the last call, and resets the count.
func (s *Sub) Dropped() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.dropped
	s.dropped = 0
	return n
}

type room struct {
	subs   map[*Sub]struct{}
	recent []Event // oldest first, at most Keep
}

// Hub is safe for use by many goroutines.
type Hub struct {
	mu    sync.Mutex
	seq   uint64
	rooms map[string]*room
	now   func() time.Time
}

// New makes an empty hub.
func New() *Hub { return &Hub{rooms: map[string]*room{}, now: time.Now} }

func (h *Hub) room(tenant string) *room {
	r := h.rooms[tenant]
	if r == nil {
		r = &room{subs: map[*Sub]struct{}{}}
		h.rooms[tenant] = r
	}
	return r
}

// Publish sends an event to every open stream of the tenant. It never blocks.
func (h *Hub) Publish(tenant, typ string, data map[string]any) (Event, error) {
	if !known[typ] || typ == Gap {
		return Event{}, ErrType
	}
	if len(data) > MaxDataEntries {
		return Event{}, errors.New("event data too large")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	ev := Event{ID: h.seq, Type: typ, At: h.now().Unix(), Data: data}
	r := h.room(tenant)
	r.recent = append(r.recent, ev)
	if len(r.recent) > Keep {
		r.recent = append([]Event(nil), r.recent[len(r.recent)-Keep:]...)
	}
	for s := range r.subs {
		select {
		case s.C <- ev:
		default:
			s.mu.Lock()
			s.dropped++
			s.mu.Unlock()
		}
	}
	return ev, nil
}

// Subscribe opens a stream for a tenant and returns the events after `after` that it missed (when after > 0). When
// the missed events are older than the hub keeps, the replay starts with a gap event so the client reloads.
func (h *Hub) Subscribe(tenant, session string, after uint64) (*Sub, []Event, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.room(tenant)
	if len(r.subs) >= MaxPerTenant {
		return nil, nil, ErrTooMany
	}
	n := 0
	for s := range r.subs {
		if s.session == session {
			n++
		}
	}
	if n >= MaxPerSession {
		return nil, nil, ErrTooMany
	}
	s := &Sub{C: make(chan Event, Queue), tenant: tenant, session: session}
	r.subs[s] = struct{}{}
	var replay []Event
	if after > 0 {
		if len(r.recent) > 0 && r.recent[0].ID > after+1 {
			replay = append(replay, Event{ID: after, Type: Gap, At: h.now().Unix(), Data: map[string]any{"reason": "older events are gone"}})
		}
		for _, ev := range r.recent {
			if ev.ID > after {
				replay = append(replay, ev)
			}
		}
	}
	return s, replay, nil
}

// Unsubscribe closes a stream. It is safe to call twice.
func (h *Hub) Unsubscribe(s *Sub) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r := h.rooms[s.tenant]; r != nil {
		delete(r.subs, s)
		if len(r.subs) == 0 && len(r.recent) == 0 {
			delete(h.rooms, s.tenant)
		}
	}
}

// Open counts the open streams of a tenant.
func (h *Hub) Open(tenant string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r := h.rooms[tenant]; r != nil {
		return len(r.subs)
	}
	return 0
}

// Last is the newest event id of the hub (0 when nothing happened yet).
func (h *Hub) Last() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.seq
}
