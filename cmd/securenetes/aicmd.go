package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/aikey"
	"github.com/mzpworkspace/securenetes/pkg/agent"
	"github.com/mzpworkspace/securenetes/pkg/license"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

const aiUsage = "securenetes ai status | connect [claude|chatgpt|gemini|deepseek] [--with subscription|key|plan] " +
	"[--key-file F] | disconnect NAME|all|claude-code|codex"

// cmdAI connects a company's own model once: after `ai connect`, every check finds it with nothing to set, and the
// model is told how Securenetes works on every run (its playbook, tools, mirror and budget come with each request).
func cmdAI(c *ctx, args []string) (int, error) {
	o, err := parse(spec{strs: map[string]string{"key-file": "", "with": ""},
		choice: map[string][]string{"with": {"", "subscription", "key", "plan"}}, usage: aiUsage}, args, nil)
	if err != nil {
		return 0, err
	}
	if len(o.pos) == 0 {
		return 0, usageErr("ai needs an action: " + aiUsage)
	}
	switch o.pos[0] {
	case "status":
		return aiStatus(c)
	case "connect":
		if len(o.pos) > 2 {
			return 0, usageErr("ai connect takes one name: claude, chatgpt, gemini or deepseek")
		}
		name := ""
		if len(o.pos) == 2 {
			name = o.pos[1]
		}
		if f := o.str("key-file"); f != "" {
			s, ok := aikey.Find(name)
			if !ok {
				return 0, usageErr("ai connect NAME --key-file F: claude, chatgpt, gemini or deepseek")
			}
			b, err := os.ReadFile(f)
			if err != nil {
				return 0, err
			}
			return aiKey(c, bufio.NewReader(strings.NewReader(string(b)+"\n")), s)
		}
		return aiConnect(c, name, o.str("with"))
	case "disconnect":
		if len(o.pos) != 2 {
			return 0, usageErr("ai disconnect needs a name or all")
		}
		name := strings.ToLower(o.pos[1])
		switch name {
		case "claude-code":
			return aiDisconnectApp(c, "claude")
		case "codex":
			return aiDisconnectApp(c, "chatgpt")
		}
		if _, ok := aikey.Find(name); !ok && name != "all" {
			return 0, usageErr("ai disconnect: claude, chatgpt, gemini, deepseek, all (saved keys), claude-code or codex")
		}
		if err := aikey.Disconnect(name); err != nil {
			return 0, err
		}
		fmt.Fprintf(c.stdout, "%s disconnected (a key set in this shell's environment still counts until you unset it)\n", name)
		return exitOK, nil
	}
	return 0, usageErr("ai action must be status, connect or disconnect")
}

func aiStatus(c *ctx) (int, error) {
	conn, err := aikey.Connected()
	if err != nil {
		return 0, err
	}
	fmt.Fprintln(c.stdout, "AI models (the first connected one thinks; SN_AGENT_MODEL names another model of it):")
	for _, s := range aikey.Services {
		how := conn[s.Name]
		if how == "" {
			how = "not connected (`securenetes ai connect " + s.Name + "`)"
		}
		fmt.Fprintf(c.stdout, "  %-20s %s\n", s.Label, how)
	}
	plan := "not on this machine (`securenetes license login`)"
	switch {
	case plans.OpenAccess:
		plan = securenetesAI
	case license.Key() != "":
		plan = "company key saved: part of every paid plan, nothing else to connect"
	}
	fmt.Fprintf(c.stdout, "  %-20s %s\n", "Securenetes AI", plan)
	fmt.Fprintln(c.stdout, "With your subscription, inside its own app (Securenetes as its tools, Free and limited):")
	appStatus(c)
	if m, ok := agent.Choose(); ok {
		fmt.Fprintf(c.stdout, "SOLUTION: the hunters think with %s.\n", m.Name())
	} else {
		fmt.Fprintln(c.stdout, "SOLUTION: run `securenetes ai connect` and pick a number: Claude (recommended), "+
			"ChatGPT, Gemini, DeepSeek, or Securenetes AI in your plan.")
	}
	return exitOK, nil
}

// securenetesAI says where Securenetes' own AI stands. In the free release it is not given away (it is paid from
// Securenetes' own model budget), so the AI hunters run on the AI the user connects.
var securenetesAI = "not part of the free release: connect your own AI (claude, chatgpt, gemini or deepseek)"
