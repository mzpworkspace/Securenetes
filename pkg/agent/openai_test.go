package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The hunters' conversation goes to Chat Completions and back unchanged in meaning: tools, tool calls and results.
func TestOpenAIToolLoopRoundTrip(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer sk-test" {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"error":{"message":"bad key"}}`)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"looking","tool_calls":[{"id":"call_1","type":"function",
			"function":{"name":"run","arguments":"{\"cmd\":\"id\"}"}}]},"finish_reason":"tool_calls"}],
			"usage":{"prompt_tokens":11,"completion_tokens":7}}`)
	}))
	defer srv.Close()
	o := &OpenAI{Key: "sk-test", Model: "gpt-5.5", BaseURL: srv.URL + "/v1", Provider: "OpenAI", MaxTokens: 100, HTTP: srv.Client()}
	msgs := []Message{
		{Role: "user", Content: []Block{{Type: "text", Text: "attack the mirror"}}},
		{Role: "assistant", Content: []Block{{Type: "tool_use", ID: "call_0", Name: "run", Input: json.RawMessage(`{"cmd":"ls"}`)}}},
		{Role: "user", Content: []Block{{Type: "tool_result", ToolUseID: "call_0", Content: "etc", IsError: true}}},
	}
	tools := []Tool{{Name: "run", Description: "run a command", InputSchema: map[string]any{"type": "object"}}}
	r, err := o.Next(context.Background(), "the playbook", msgs, tools)
	if err != nil {
		t.Fatal(err)
	}
	if r.StopReason != "tool_use" || len(r.Content) != 2 || r.Content[1].Name != "run" || string(r.Content[1].Input) != `{"cmd":"id"}` ||
		r.Usage.InputTokens != 11 || r.Usage.OutputTokens != 7 {
		t.Fatalf("reply: %+v", r)
	}
	var req struct {
		Messages []struct {
			Role       string `json:"role"`
			Content    *string
			ToolCallID string `json:"tool_call_id"`
			ToolCalls  []struct {
				ID       string
				Function struct{ Name, Arguments string }
			} `json:"tool_calls"`
		}
		Tools []struct {
			Type     string
			Function struct{ Name string }
		}
		MaxCompletionTokens int `json:"max_completion_tokens"`
	}
	raw, _ := json.Marshal(got)
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatal(err)
	}
	m := req.Messages
	if len(m) != 4 || m[0].Role != "system" || *m[0].Content != "the playbook" || m[1].Role != "user" ||
		m[2].Role != "assistant" || len(m[2].ToolCalls) != 1 || m[2].ToolCalls[0].ID != "call_0" ||
		m[2].ToolCalls[0].Function.Arguments != `{"cmd":"ls"}` || m[3].Role != "tool" || m[3].ToolCallID != "call_0" ||
		*m[3].Content != "error: etc" {
		t.Fatalf("messages: %s", raw)
	}
	if len(req.Tools) != 1 || req.Tools[0].Type != "function" || req.Tools[0].Function.Name != "run" || req.MaxCompletionTokens != 100 {
		t.Fatalf("tools: %s", raw)
	}
	o.Key = "wrong"
	if _, err := o.Next(context.Background(), "p", msgs, tools); err == nil || !strings.Contains(err.Error(), "SOLUTION") || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("a bad key: %v", err)
	}
}

func TestChooseOrder(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, k := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "DEEPSEEK_API_KEY", "AWS_BEARER_TOKEN_BEDROCK",
		"SECURENETES_API_KEY", "SN_AGENT_MODEL", "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL"} {
		t.Setenv(k, "")
	}
	if _, ok := Choose(); ok {
		t.Fatal("a model with nothing connected")
	}
	t.Setenv("DEEPSEEK_API_KEY", "sk-x")
	if m, _ := Choose(); m.Name() != "DeepSeek deepseek-flash" {
		t.Fatalf("deepseek: %s", m.Name())
	}
	t.Setenv("GEMINI_API_KEY", "g")
	if m, _ := Choose(); m.Name() != "Google Gemini gemini-3.8-flash" || m.(*OpenAI).BaseURL != "https://generativelanguage.googleapis.com/v1beta/openai" {
		t.Fatalf("gemini: %s", m.Name())
	}
	t.Setenv("OPENAI_API_KEY", "sk-o")
	t.Setenv("SN_AGENT_MODEL", "gpt-5.5-cyber")
	if m, _ := Choose(); m.Name() != "OpenAI gpt-5.5-cyber" {
		t.Fatalf("chatgpt with its model named: %s", m.Name())
	}
	t.Setenv("SN_AGENT_MODEL", "")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-x")
	if m, _ := Choose(); m.Name() != "Anthropic claude-opus-5-5" {
		t.Fatalf("claude first: %s", m.Name())
	}
	for _, k := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "DEEPSEEK_API_KEY"} {
		t.Setenv(k, "")
	}
	t.Setenv("SECURENETES_API_KEY", "snk_"+strings.Repeat("a", 43))
	t.Setenv("SECURENETES_BILLING_URL", "https://securenetes.example")
	if m, _ := Choose(); m.Name() != "Securenetes AI" || m.(*Anthropic).BaseURL != "https://securenetes.example/v1/agent" {
		t.Fatalf("plan: %s", m.Name())
	}
}
