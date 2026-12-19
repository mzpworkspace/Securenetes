package billing

import (
	"encoding/json"
	"net/http"
	"os"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/agent"
	"github.com/mzpworkspace/securenetes/pkg/assist"
)

// Questions to the assistant per client address, and for the whole server, per 10 minutes.
const (
	AsksPerClient = 30
	AsksPerWindow = 5000
)

// newAssistant is the website and dashboard assistant. It writes answers with the model the AI gateway uses (an
// Anthropic or Bedrock key on this server) unless SN_ASSIST_MODEL=off; with no model it answers from the guide.
func newAssistant() *assist.Assistant {
	a := assist.New()
	if os.Getenv("SN_ASSIST_MODEL") == "off" {
		return a
	}
	if m, ok := agent.UpstreamFromEnv(); ok {
		m.MaxTokens = 900
		m.HTTP = &http.Client{Timeout: 45 * time.Second}
		a.Model = m
	}
	return a
}

// askRoute: POST /v1/assist {"question": "...", "history": [{"role": "user"|"assistant", "text": "..."}]}.
// Public (the website asks before anyone has a key), from this site only, rate limited, and nothing of the question
// is logged.
func askRoute(lim *limits, r *http.Request) (any, int, error) {
	if err := sameOrigin(r); err != nil {
		return nil, 0, err
	}
	if !lim.asks.allow(clientIP(r)) {
		return nil, 0, bad(429, "too many questions for now; try again in a few minutes, or write to %s", assist.Contact)
	}
	body, err := raw(r)
	if err != nil {
		return nil, 0, err
	}
	var in struct {
		Question string        `json:"question"`
		History  []assist.Turn `json:"history"`
	}
	if json.Unmarshal(body, &in) != nil {
		return nil, 0, bad(400, "body must be JSON: {\"question\": \"...\"}")
	}
	q, hist, err := assist.Clean(in.Question, in.History)
	if err != nil {
		return nil, 0, bad(400, "%s", err.Error())
	}
	return lim.helper.Answer(r.Context(), q, hist), 200, nil
}
