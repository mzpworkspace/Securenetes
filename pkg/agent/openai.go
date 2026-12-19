package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Provider is a company whose models answer in OpenAI's Chat Completions shape.
type Provider struct {
	Name, Env, BaseURL, Model string // Env: the variable that holds its key; Model: the default model
}

// Providers that speak Chat Completions (each from its own documentation): ChatGPT, Gemini (its OpenAI-compatible
// endpoint) and DeepSeek. SN_AGENT_MODEL names another of the provider's models (a cyber model, a newer one).
var (
	ChatGPT  = Provider{Name: "OpenAI", Env: "OPENAI_API_KEY", BaseURL: "https://api.openai.com/v1", Model: "gpt-5.5"}
	Gemini   = Provider{Name: "Google Gemini", Env: "GEMINI_API_KEY", BaseURL: "https://generativelanguage.googleapis.com/v1beta/openai", Model: "gemini-3.8-flash"}
	DeepSeek = Provider{Name: "DeepSeek", Env: "DEEPSEEK_API_KEY", BaseURL: "https://api.deepseek.com", Model: "deepseek-flash"}
)

// DefaultOpenAIModel is the model ChatGPT's API answers with when SN_AGENT_MODEL names none.
const DefaultOpenAIModel = "gpt-5.5"

// OpenAI is the Chat Completions API with tools (ChatGPT, Gemini, DeepSeek). The hunters speak one conversation
// shape; this turns it into Chat Completions and back, so the same playbook, tools and budget run on any of them.
type OpenAI struct {
	Key, Model, BaseURL string
	Provider            string // who answers, for reports
	MaxTokens           int
	HTTP                *http.Client
}

// Name says which service and model answer, for reports (never the key).
func (o *OpenAI) Name() string {
	if o.Provider == "" {
		return "OpenAI " + o.Model
	}
	return o.Provider + " " + o.Model
}

type oaFunction struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters,omitempty"`
	Arguments   string         `json:"arguments,omitempty"`
}

type oaToolCall struct {
	ID       string     `json:"id"`
	Type     string     `json:"type"`
	Function oaFunction `json:"function"`
}

type oaMessage struct {
	Role       string       `json:"role"`
	Content    *string      `json:"content"`
	ToolCalls  []oaToolCall `json:"tool_calls,omitempty"`
	ToolCallID string       `json:"tool_call_id,omitempty"`
}

// toOpenAI turns the conversation into OpenAI's messages: a tool use becomes a tool call, a tool result its own
// "tool" message, text stays text.
func toOpenAI(system string, msgs []Message) []oaMessage {
	str := func(s string) *string { return &s }
	out := []oaMessage{{Role: "system", Content: str(system)}}
	for _, m := range msgs {
		var text []string
		var calls []oaToolCall
		var results []oaMessage
		for _, b := range m.Content {
			switch b.Type {
			case "text":
				text = append(text, b.Text)
			case "tool_use":
				args := string(b.Input)
				if args == "" {
					args = "{}"
				}
				calls = append(calls, oaToolCall{ID: b.ID, Type: "function", Function: oaFunction{Name: b.Name, Arguments: args}})
			case "tool_result":
				c := b.Content
				if b.IsError {
					c = "error: " + c
				}
				results = append(results, oaMessage{Role: "tool", ToolCallID: b.ToolUseID, Content: str(c)})
			}
		}
		out = append(out, results...) // a tool result answers the call just before it
		if len(text) > 0 || len(calls) > 0 {
			msg := oaMessage{Role: m.Role, ToolCalls: calls}
			if len(text) > 0 || m.Role != "assistant" {
				msg.Content = str(strings.Join(text, "\n"))
			}
			out = append(out, msg)
		}
	}
	return out
}

// fromOpenAI turns OpenAI's answer back: text and tool calls become blocks, the finish reason a stop reason.
func fromOpenAI(raw []byte) (*Reply, error) {
	var r struct {
		Choices []struct {
			Message struct {
				Content   *string      `json:"content"`
				ToolCalls []oaToolCall `json:"tool_calls"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			Prompt     int `json:"prompt_tokens"`
			Completion int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("model API: %w", err)
	}
	if len(r.Choices) == 0 {
		return nil, errors.New("model API: no answer")
	}
	c := r.Choices[0]
	rep := &Reply{}
	if c.Message.Content != nil && strings.TrimSpace(*c.Message.Content) != "" {
		rep.Content = append(rep.Content, Block{Type: "text", Text: *c.Message.Content})
	}
	for _, t := range c.Message.ToolCalls {
		in := json.RawMessage(t.Function.Arguments)
		if !json.Valid(in) {
			in = json.RawMessage("{}") // a call with broken arguments runs with none and gets the tool's own error
		}
		rep.Content = append(rep.Content, Block{Type: "tool_use", ID: t.ID, Name: t.Function.Name, Input: in})
	}
	switch c.FinishReason {
	case "tool_calls":
		rep.StopReason = "tool_use"
	case "length":
		rep.StopReason = "max_tokens"
	default:
		rep.StopReason = "end_turn"
	}
	if len(c.Message.ToolCalls) > 0 {
		rep.StopReason = "tool_use"
	}
	rep.Usage.InputTokens, rep.Usage.OutputTokens = r.Usage.Prompt, r.Usage.Completion
	return rep, nil
}

// Next sends one step of the conversation.
func (o *OpenAI) Next(ctx context.Context, system string, msgs []Message, tools []Tool) (*Reply, error) {
	var ts []map[string]any
	for _, t := range tools {
		ts = append(ts, map[string]any{"type": "function",
			"function": oaFunction{Name: t.Name, Description: t.Description, Parameters: t.InputSchema}})
	}
	req := map[string]any{"model": o.Model, "messages": toOpenAI(system, msgs), "max_completion_tokens": o.MaxTokens}
	if len(ts) > 0 {
		req["tools"] = ts
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	status, raw, err := o.post(ctx, body)
	if err != nil {
		return nil, err
	}
	if status != 200 {
		var e struct {
			Error struct{ Message string } `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return nil, fmt.Errorf("SOLUTION: check the %s key (securenetes ai status) and SN_AGENT_MODEL (model API answered %d: %s)",
			o.Name(), status, e.Error.Message)
	}
	return fromOpenAI(raw)
}

// post sends a request and returns the final status and body; 429 and 5xx are retried with backoff.
func (o *OpenAI) post(ctx context.Context, body []byte) (int, []byte, error) {
	var last error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return 0, nil, ctx.Err()
			case <-time.After(time.Duration(attempt*attempt) * 2 * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(o.BaseURL, "/")+"/chat/completions", bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("content-type", "application/json")
		req.Header.Set("Authorization", "Bearer "+o.Key)
		resp, err := o.HTTP.Do(req)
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
