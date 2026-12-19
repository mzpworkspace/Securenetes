package agent

import (
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/license"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// Named is a model that can say which service and model answer.
type Named interface {
	Model
	Name() string
}

// Choose picks the model the hunters think with, the first that is connected (`securenetes ai connect NAME`
// saves a key; a variable already set wins):
//  1. Claude: ANTHROPIC_API_KEY, Opus by default;
//  2. ChatGPT: OPENAI_API_KEY, GPT-5.5 by default;
//  3. Gemini: GEMINI_API_KEY;  4. DeepSeek: DEEPSEEK_API_KEY;
//  5. Amazon Bedrock: AWS_BEARER_TOKEN_BEDROCK;
//  6. Securenetes AI, part of every paid plan: the company key (`securenetes license login`, or
//     SECURENETES_API_KEY) is all it needs, the model runs behind Securenetes.
//
// SN_AGENT_MODEL names another model of the chosen service. Whichever answers, the hunters bring the same playbook,
// tools, mirror and budget: the model is told how Securenetes works every time, nobody has to explain it.
func Choose() (Named, bool) {
	if strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY")) != "" {
		return FromEnv()
	}
	for _, p := range []Provider{ChatGPT, Gemini, DeepSeek} {
		key := strings.TrimSpace(os.Getenv(p.Env))
		if key == "" {
			continue
		}
		o := &OpenAI{Key: key, Model: os.Getenv("SN_AGENT_MODEL"), BaseURL: p.BaseURL, Provider: p.Name, MaxTokens: 4096,
			HTTP: &http.Client{Timeout: 3 * time.Minute}}
		if p == ChatGPT && os.Getenv("OPENAI_BASE_URL") != "" {
			o.BaseURL = os.Getenv("OPENAI_BASE_URL")
		}
		if o.Model == "" {
			o.Model = p.Model
		}
		return o, true
	}
	if a, ok := FromEnv(); ok {
		return a, true
	}
	// Securenetes AI with the company key saved by `license login`, at the billing server this binary knows
	if sk := license.Key(); sk != "" {
		base := strings.TrimRight(strings.TrimSpace(os.Getenv("SECURENETES_BILLING_URL")), "/")
		if base == "" {
			base = strings.TrimRight(plans.BillingURL(), "/")
		}
		if strings.HasPrefix(base, "https://") || strings.HasPrefix(base, "http://127.0.0.1") {
			return &Anthropic{Key: sk, Model: "securenetes-ai", BaseURL: base + "/v1/agent", Gateway: true, MaxTokens: 4096,
				HTTP: &http.Client{Timeout: 3 * time.Minute}}, true
		}
	}
	return nil, false
}
