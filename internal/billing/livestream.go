package billing

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/live"
)

// parseLastEventID reads a reconnecting client's Last-Event-ID header: a decimal event id, nothing else.
func parseLastEventID(v string) (uint64, bool) {
	n, err := strconv.ParseUint(v, 10, 64)
	return n, err == nil
}

// Live stream timing.
var (
	LiveHeartbeat = 20 * time.Second // a comment line keeps proxies from closing a quiet stream
	LiveMaxAge    = 30 * time.Minute // a stream closes after this; the browser reconnects on its own and resumes
)

// liveStream serves /app/api/live: Server-Sent Events of what just happened in this company. The session cookie
// decides the company; a client resumes after a dropped connection with Last-Event-ID.
func liveStream(svc *Service, w http.ResponseWriter, r *http.Request, tenantID, sessionID string) (any, int, error) {
	rc := http.NewResponseController(w)
	var after uint64
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		n, ok := parseLastEventID(v)
		if !ok {
			return nil, 0, bad(400, "Last-Event-ID must be a number")
		}
		after = n
	}
	sub, replay, err := svc.live.Subscribe(tenantID, sessionID, after)
	if errors.Is(err, live.ErrTooMany) {
		return nil, 0, bad(429, "too many live tabs open; close one")
	}
	if err != nil {
		return nil, 0, err
	}
	defer svc.live.Unsubscribe(sub)

	for k, v := range securityHeaders {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no") // nginx: send each event at once
	w.WriteHeader(200)

	// The server's WriteTimeout would cut a long stream: each write moves the deadline on.
	send := func(chunk string) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(LiveHeartbeat + 10*time.Second))
		if _, err := fmt.Fprint(w, chunk); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	event := func(ev live.Event) bool {
		b, err := json.Marshal(ev)
		if err != nil {
			return false
		}
		return send(fmt.Sprintf("id: %d\nevent: %s\ndata: %s\n\n", ev.ID, ev.Type, b))
	}

	if err := rc.Flush(); errors.Is(err, http.ErrNotSupported) {
		return nil, 200, nil // a writer that cannot stream: the browser falls back to reloading
	}
	if !send(fmt.Sprintf("retry: 3000\nid: %d\nevent: hello\ndata: {}\n\n", svc.live.Last())) {
		return nil, 200, nil
	}
	for _, ev := range replay {
		if !event(ev) {
			return nil, 200, nil
		}
	}
	beat := time.NewTicker(LiveHeartbeat)
	defer beat.Stop()
	end := time.NewTimer(LiveMaxAge)
	defer end.Stop()
	for {
		select {
		case <-r.Context().Done():
			return nil, 200, nil
		case <-end.C:
			return nil, 200, nil
		case <-beat.C:
			if !send(": ping\n\n") {
				return nil, 200, nil
			}
		case ev := <-sub.C:
			if n := sub.Dropped(); n > 0 {
				if !event(live.Event{ID: ev.ID - 1, Type: live.Gap, At: ev.At, Data: map[string]any{"missed": n}}) {
					return nil, 200, nil
				}
			}
			if !event(ev) {
				return nil, 200, nil
			}
		}
	}
}
