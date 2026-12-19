package billing

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// Securenetes AI: the AI hunters of every customer reach the model through this gateway. The model key stays on
// this server; each customer is held to its plan's monthly AI budget; when the budget is used up the hunters stop
// with an upgrade message (no weaker model is ever swapped in).

// AIUpstream sends a Messages request to the real model service (Anthropic or Amazon Bedrock).
type AIUpstream interface {
	Post(ctx context.Context, body []byte) (int, []byte, error)
}

// AI is the gateway's configuration.
type AI struct {
	Upstream AIUpstream
	Model    string  // model or inference profile the gateway always uses (customers cannot pick a costlier one)
	InPerM   float64 // US dollars per million input tokens
	OutPerM  float64 // US dollars per million output tokens
}

// Bounds of one gateway request.
const (
	aiMaxBody      = 4 << 20 // a hunt's conversation grows with every step
	aiMaxTokens    = 8192    // output cap per request
	aiDefaultOut   = 4096
	aiCallDeadline = 5 * time.Minute
)

const aiSchema = `CREATE TABLE IF NOT EXISTS ai_usage (
    tenant_id TEXT NOT NULL REFERENCES tenants(id), month TEXT NOT NULL, micro_usd INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0, requests INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, month))`

func (s *Service) month() string { return time.Unix(s.Now(), 0).UTC().Format("2006-01") }

// AIUsage is one tenant's AI use this month.
type AIUsage struct {
	Month        string  `json:"month"`
	SpentUSD     float64 `json:"spent_usd"`
	BudgetUSD    float64 `json:"budget_usd"`
	Requests     int64   `json:"requests"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	Model        string  `json:"model"`
}

// aiPlan returns the plan whose AI budget applies now, or an error that says what to do.
func (s *Service) aiPlan(t Tenant) (plans.Plan, error) {
	if s.ai == nil {
		return plans.Plan{}, bad(503, "SOLUTION: Securenetes AI is not switched on on this server yet; the mirror, heals "+
			"and locks work without it.")
	}
	p, err := plans.Get(t.Plan)
	if err != nil {
		return plans.Plan{}, err
	}
	if plans.OpenAccess && (!s.paid(t) || s.aiBudgetCents(t, p) <= 0) {
		return plans.Plan{}, bad(402, "SOLUTION: connect your own AI with `securenetes ai connect` (Claude, ChatGPT, "+
			"Gemini or DeepSeek); the AI hunters then run on it. Securenetes AI is not part of the free release.")
	}
	if !s.paid(t) || s.aiBudgetCents(t, p) <= 0 {
		return plans.Plan{}, bad(402, "SOLUTION: Securenetes AI comes with the Starter plan and up: %s",
			s.publicURL+"/pay")
	}
	return p, nil
}

// Usage reports a tenant's AI use this month.
func (s *Service) Usage(t Tenant) (AIUsage, error) {
	u := AIUsage{Month: s.month()}
	if s.ai != nil {
		u.Model = s.ai.Model
	}
	if p, err := plans.Get(t.Plan); err == nil {
		u.BudgetUSD = float64(s.aiBudgetCents(t, p)) / 100
	}
	var micro int64
	err := s.db.QueryRow(`SELECT micro_usd, input_tokens, output_tokens, requests FROM ai_usage WHERE tenant_id=? AND month=?`,
		t.ID, u.Month).Scan(&micro, &u.InputTokens, &u.OutputTokens, &u.Requests)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return u, err
	}
	u.SpentUSD = float64(micro) / 1e6
	return u, nil
}

// cost in micro-dollars, rounded up so the budget is never under-counted.
func (a *AI) cost(in, out int64) int64 {
	return int64(math.Ceil(float64(in)*a.InPerM + float64(out)*a.OutPerM))
}

// AIMessages relays one hunter request for a tenant. It returns the upstream status and body.
// The request may run over the budget by at most the requests already in flight; the next one is refused.
func (s *Service) AIMessages(ctx context.Context, t Tenant, body []byte) (int, []byte, error) {
	p, err := s.aiPlan(t)
	if err != nil {
		return 0, nil, err
	}
	u, err := s.Usage(t)
	if err != nil {
		return 0, nil, err
	}
	budget := int64(s.aiBudgetCents(t, p)) * 10_000 // cents -> micro-dollars
	if int64(math.Round(u.SpentUSD*1e6)) >= budget {
		return 0, nil, bad(402, "SOLUTION: this month's Securenetes AI budget for the %s plan ($%.2f) is used up; the "+
			"mirror, heals and locks keep working. Upgrade for more: %s (the budget renews on the 1st)", p.Name,
			float64(s.aiBudgetCents(t, p))/100, s.publicURL+"/pay")
	}
	var req map[string]json.RawMessage
	if err := json.Unmarshal(body, &req); err != nil {
		return 0, nil, bad(400, "body must be a JSON Messages request")
	}
	// only what a hunter needs passes; the model and the output cap are the gateway's
	out := map[string]any{}
	for _, k := range []string{"system", "messages", "tools"} {
		if v, ok := req[k]; ok {
			out[k] = v
		}
	}
	if _, ok := out["messages"]; !ok {
		return 0, nil, bad(400, "messages are required")
	}
	maxTok := aiDefaultOut
	if v, ok := req["max_tokens"]; ok {
		var n int
		if json.Unmarshal(v, &n) == nil && n > 0 {
			maxTok = min(n, aiMaxTokens)
		}
	}
	out["model"], out["max_tokens"] = s.ai.Model, maxTok
	fwd, err := json.Marshal(out)
	if err != nil {
		return 0, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, aiCallDeadline)
	defer cancel()
	status, resp, err := s.ai.Upstream.Post(ctx, fwd)
	if err != nil {
		return 0, nil, bad(502, "SOLUTION: the model service did not answer; try again in a few minutes (%s)", err)
	}
	var r struct {
		Usage struct {
			InputTokens  int64 `json:"input_tokens"`
			OutputTokens int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	_ = json.Unmarshal(resp, &r)
	if r.Usage.InputTokens > 0 || r.Usage.OutputTokens > 0 {
		c := s.ai.cost(r.Usage.InputTokens, r.Usage.OutputTokens)
		if _, err := s.db.Exec(`INSERT INTO ai_usage (tenant_id, month, micro_usd, input_tokens, output_tokens, requests)
			VALUES (?, ?, ?, ?, ?, 1) ON CONFLICT(tenant_id, month) DO UPDATE SET micro_usd=micro_usd+excluded.micro_usd,
			input_tokens=input_tokens+excluded.input_tokens, output_tokens=output_tokens+excluded.output_tokens,
			requests=requests+1`, t.ID, s.month(), c, r.Usage.InputTokens, r.Usage.OutputTokens); err != nil {
			return 0, nil, err
		}
	}
	if status != 200 {
		// never pass the upstream's details (account, key hints) to a customer
		return 0, nil, bad(502, "SOLUTION: the model service refused this request (status %d); try again later", status)
	}
	return status, resp, nil
}

// aiRoute serves POST /v1/agent/v1/messages and GET /v1/agent/usage.
func aiRoute(svc *Service, w http.ResponseWriter, r *http.Request, t Tenant) (any, int, error) {
	if r.Method == http.MethodGet {
		u, err := svc.Usage(t)
		return u, 200, err
	}
	if r.ContentLength > aiMaxBody {
		return nil, 0, bad(413, "request body too large")
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, aiMaxBody))
	if err != nil {
		return nil, 0, bad(413, "request body too large or unreadable")
	}
	// a model answer can take minutes: this route gets its own write deadline
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(aiCallDeadline + 30*time.Second))
	_, resp, err := svc.AIMessages(r.Context(), t, body)
	if err != nil {
		return nil, 0, err
	}
	for k, v := range securityHeaders {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write(resp)
	return nil, 200, nil
}

func (a *AI) String() string {
	return fmt.Sprintf("%s at $%.2f / $%.2f per million input / output tokens", a.Model, a.InPerM, a.OutPerM)
}
