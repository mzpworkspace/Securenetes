// Package agent runs an LLM attacker inside the mirror. It works on its own: no person sits with it.
//
// The agent only reaches the mirror's internal network (it runs commands in an attacker container that has
// no other network), every step and token is bounded, everything the mirror returns is untrusted data, and
// nothing it claims counts until Securenetes re-runs the attack itself and sees a planted canary.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Block is one piece of a message (Anthropic Messages API).
type Block struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   string          `json:"content,omitempty"`
	IsError   bool            `json:"is_error,omitempty"`
}

// Message is one turn.
type Message struct {
	Role    string  `json:"role"`
	Content []Block `json:"content"`
}

// Tool is a tool the model may call.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
}

// Reply is the model's answer to one request.
type Reply struct {
	Content    []Block `json:"content"`
	StopReason string  `json:"stop_reason"`
	Usage      struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

// Model answers one step of the conversation.
type Model interface {
	Next(ctx context.Context, system string, msgs []Message, tools []Tool) (*Reply, error)
}

// Anthropic is the Claude Messages API, from Anthropic directly or through Amazon Bedrock.
type Anthropic struct {
	Key, Model, BaseURL string
	Bedrock             bool // the key is an Amazon Bedrock API key (bearer token)
	Gateway             bool // the key is a Securenetes API key: the model runs behind Securenetes AI
	MaxTokens           int
	HTTP                *http.Client
}

// Default models: Anthropic's API, and Bedrock's global inference profile (works from regions such as
// ap-south-1 Mumbai that have no geo profile for it).
const (
	DefaultModel         = "claude-opus-5-5"
	DefaultBedrockModel  = "global.anthropic.claude-opus-5-5"
	DefaultBedrockRegion = "ap-south-1"
)

// FromEnv builds the model. ANTHROPIC_API_KEY uses Anthropic's API; otherwise AWS_BEARER_TOKEN_BEDROCK (an Amazon
// Bedrock API key) uses Bedrock's Messages endpoint in AWS_REGION (default ap-south-1); otherwise a Securenetes
// customer's own SECURENETES_API_KEY and SECURENETES_BILLING_URL use Securenetes AI (the model runs behind the
// Securenetes gateway, inside the plan's monthly AI budget). SN_AGENT_MODEL picks the model or inference profile;
// ANTHROPIC_BASE_URL overrides the endpoint. ok is false with no key: the agent then simply does not run.
func FromEnv() (*Anthropic, bool) {
	a := &Anthropic{Model: os.Getenv("SN_AGENT_MODEL"), BaseURL: os.Getenv("ANTHROPIC_BASE_URL"), MaxTokens: 4096,
		HTTP: &http.Client{Timeout: 3 * time.Minute}}
	if key := strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY")); key != "" {
		a.Key = key
		if a.Model == "" {
			a.Model = DefaultModel
		}
		if a.BaseURL == "" {
			a.BaseURL = "https://api.anthropic.com"
		}
		return a, true
	}
	key := strings.TrimSpace(os.Getenv("AWS_BEARER_TOKEN_BEDROCK"))
	if key == "" {
		sk := strings.TrimSpace(os.Getenv("SECURENETES_API_KEY"))
		base := strings.TrimRight(strings.TrimSpace(os.Getenv("SECURENETES_BILLING_URL")), "/")
		if sk == "" || base == "" {
			return nil, false
		}
		// the gateway picks the model; what is sent here is only a label
		return &Anthropic{Key: sk, Model: "securenetes-ai", BaseURL: base + "/v1/agent", Gateway: true, MaxTokens: 4096,
			HTTP: a.HTTP}, true
	}
	a.Key, a.Bedrock = key, true
	if a.Model == "" {
		a.Model = DefaultBedrockModel
	}
	if a.BaseURL == "" {
		region := strings.TrimSpace(os.Getenv("AWS_REGION"))
		if region == "" {
			region = strings.TrimSpace(os.Getenv("AWS_DEFAULT_REGION"))
		}
		if region == "" {
			region = DefaultBedrockRegion
		}
		a.BaseURL = "https://bedrock-runtime." + region + ".amazonaws.com/anthropic"
	}
	return a, true
}

// UpstreamFromEnv is the model the Securenetes AI gateway itself calls: Anthropic or Bedrock only, never another
// gateway.
func UpstreamFromEnv() (*Anthropic, bool) {
	a, ok := FromEnv()
	if !ok || a.Gateway {
		return nil, false
	}
	return a, true
}

// Name says which service and model answer, for reports (never the key).
func (a *Anthropic) Name() string {
	if a.Gateway {
		return "Securenetes AI"
	}
	if a.Bedrock {
		return "Amazon Bedrock " + a.Model
	}
	return "Anthropic " + a.Model
}

// Next sends one step of the conversation.
func (a *Anthropic) Next(ctx context.Context, system string, msgs []Message, tools []Tool) (*Reply, error) {
	body, err := json.Marshal(map[string]any{"model": a.Model, "max_tokens": a.MaxTokens, "system": system,
		"messages": msgs, "tools": tools})
	if err != nil {
		return nil, err
	}
	status, raw, err := a.Post(ctx, body)
	if err != nil {
		return nil, err
	}
	if status != 200 {
		// the key never appears in errors; the service's message does
		var e struct {
			Error struct{ Message string } `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error.Message == "" {
			var b struct{ Message, Error string }
			_ = json.Unmarshal(raw, &b)
			e.Error.Message = b.Message
			if e.Error.Message == "" {
				e.Error.Message = b.Error
			}
		}
		if a.Gateway && strings.HasPrefix(e.Error.Message, "SOLUTION:") {
			return nil, errors.New(e.Error.Message) // the gateway already says what to do (budget, plan)
		}
		hint := "check ANTHROPIC_API_KEY and SN_AGENT_MODEL"
		switch {
		case a.Bedrock:
			hint = "check AWS_BEARER_TOKEN_BEDROCK (not expired), AWS_REGION, SN_AGENT_MODEL (a Bedrock inference profile) " +
				"and that the key's IAM user may call bedrock:InvokeModel"
		case a.Gateway:
			hint = "check SECURENETES_API_KEY and SECURENETES_BILLING_URL (Securenetes AI)"
		}
		return nil, fmt.Errorf("SOLUTION: %s (model API answered %d: %s)", hint, status, e.Error.Message)
	}
	var r Reply
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("model API: %w", err)
	}
	return &r, nil
}

// Post sends a Messages request body as is and returns the final status and body. 429 and 5xx are retried a few
// times with backoff; any other answer is returned to the caller (the Securenetes AI gateway relays it).
func (a *Anthropic) Post(ctx context.Context, body []byte) (int, []byte, error) {
	var last error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return 0, nil, ctx.Err()
			case <-time.After(time.Duration(attempt*attempt) * 2 * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(a.BaseURL, "/")+"/v1/messages", bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("content-type", "application/json")
		req.Header.Set("anthropic-version", "2023-06-01")
		if a.Bedrock || a.Gateway {
			req.Header.Set("Authorization", "Bearer "+a.Key)
		} else {
			req.Header.Set("x-api-key", a.Key)
		}
		resp, err := a.HTTP.Do(req)
		if err != nil {
			last = err
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if err != nil {
			last = err
			continue
		}
		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			last = fmt.Errorf("model API %d", resp.StatusCode)
			continue
		}
		return resp.StatusCode, raw, nil
	}
	return 0, nil, errors.Join(errors.New("model API not reachable after retries"), last)
}
