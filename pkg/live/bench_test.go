package live

import (
	"fmt"
	"testing"
)

var benchSinkEvent Event

// Publishing to a room with the maximum 200 subscribers. Publish never blocks: a subscriber 256 events behind
// drops and is told, so this measures fan-out, not waiting.
func BenchmarkLivePublish200Subscribers(b *testing.B) {
	h := New()
	for i := 0; i < MaxPerTenant; i++ {
		if _, _, err := h.Subscribe("bench", fmt.Sprintf("session-%d", i), 0); err != nil {
			b.Fatal(err)
		}
	}
	data := map[string]any{"source": "acme/shop", "n": 1}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ev, err := h.Publish("bench", ReportReceived, data)
		if err != nil {
			b.Fatal(err)
		}
		benchSinkEvent = ev
	}
}
