package live

import (
	"runtime"
	"testing"
)

func TestPublishReachesOnlyItsTenant(t *testing.T) {
	h := New()
	a, _, err := h.Subscribe("tn_a", "s1", 0)
	if err != nil {
		t.Fatal(err)
	}
	b, _, _ := h.Subscribe("tn_b", "s2", 0)
	if _, err := h.Publish("tn_a", ReportReceived, map[string]any{"source": "acme/shop"}); err != nil {
		t.Fatal(err)
	}
	if ev := <-a.C; ev.Type != ReportReceived || ev.Data["source"] != "acme/shop" || ev.ID != 1 {
		t.Fatalf("a got %+v", ev)
	}
	select {
	case ev := <-b.C:
		t.Fatalf("another tenant got %+v", ev)
	default:
	}
	if _, err := h.Publish("tn_a", "made.up", nil); err != ErrType {
		t.Fatalf("unknown type: %v", err)
	}
	if _, err := h.Publish("tn_a", Gap, nil); err != ErrType {
		t.Fatal("gap is the hub's own, not published")
	}
}

// A stalled subscriber never blocks Publish and never grows: it loses events and is told how many.
func TestSlowSubscriberIsBounded(t *testing.T) {
	h := New()
	s, _, _ := h.Subscribe("tn_a", "s1", 0)
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := 0; i < 10000; i++ {
		if _, err := h.Publish("tn_a", ReportReceived, map[string]any{"n": i}); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.C) != Queue {
		t.Fatalf("queue %d, want %d", len(s.C), Queue)
	}
	if d := s.Dropped(); d != 10000-Queue {
		t.Fatalf("dropped %d", d)
	}
	if s.Dropped() != 0 {
		t.Fatal("Dropped must reset")
	}
	var after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&after)
	if grown := int64(after.HeapAlloc) - int64(before.HeapAlloc); grown > 4<<20 {
		t.Fatalf("heap grew %d bytes for one stalled subscriber", grown)
	}
	h.mu.Lock()
	kept := len(h.rooms["tn_a"].recent)
	h.mu.Unlock()
	if kept != Keep {
		t.Fatalf("kept %d, want %d", kept, Keep)
	}
}

func TestResumeGetsExactlyTheMissedEvents(t *testing.T) {
	h := New()
	for i := 0; i < 5; i++ {
		_, _ = h.Publish("tn_a", ReportReceived, nil)
	}
	_, replay, _ := h.Subscribe("tn_a", "s1", 3)
	if len(replay) != 2 || replay[0].ID != 4 || replay[1].ID != 5 {
		t.Fatalf("replay %+v", replay)
	}
	for i := 0; i < Keep+10; i++ {
		_, _ = h.Publish("tn_a", ReportReceived, nil)
	}
	_, replay, _ = h.Subscribe("tn_a", "s2", 3)
	if len(replay) != Keep+1 || replay[0].Type != Gap {
		t.Fatalf("too old must start with a gap: %d %+v", len(replay), replay[0])
	}
}

func TestStreamLimits(t *testing.T) {
	h := New()
	var subs []*Sub
	for i := 0; i < MaxPerSession; i++ {
		s, _, err := h.Subscribe("tn_a", "same", 0)
		if err != nil {
			t.Fatal(err)
		}
		subs = append(subs, s)
	}
	if _, _, err := h.Subscribe("tn_a", "same", 0); err != ErrTooMany {
		t.Fatalf("per session: %v", err)
	}
	h.Unsubscribe(subs[0])
	h.Unsubscribe(subs[0]) // twice is fine
	if _, _, err := h.Subscribe("tn_a", "same", 0); err != nil {
		t.Fatalf("after one closed: %v", err)
	}
	for i := 0; h.Open("tn_a") < MaxPerTenant; i++ {
		if _, _, err := h.Subscribe("tn_a", string(rune('a'+i%26))+string(rune(i)), 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := h.Subscribe("tn_a", "fresh", 0); err != ErrTooMany {
		t.Fatalf("per tenant: %v", err)
	}
}
