package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/aikey"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// A chat subscription (Claude Pro/Max/Team/Enterprise, a ChatGPT plan) is signed in only inside its maker's own
// app: Anthropic and OpenAI allow that sign-in nowhere else, and Securenetes never asks for it, sees it or keeps
// it. So "connect with my subscription" adds Securenetes to that app (Claude Code, Codex) as its tools; the app
// signs in with the person's plan and drives Securenetes. Through an app Securenetes is Free and limited, like
// every MCP door; the AI hunters inside `deep` and `ultra` think with an API key or Securenetes AI.
type agentApp struct {
	Bin, Label, Plan, Install string
	add                       func(self string) []string // arguments that add Securenetes to the app
	has                       func(out string, err error) bool
	hasArgs, remove           []string
}

var agentApps = map[string]agentApp{
	"claude": {
		Bin: "claude", Label: "Claude Code", Plan: "Claude subscription (Pro, Max, Ultra, Team or Enterprise)",
		Install: "https://code.claude.com/docs/en/setup",
		add: func(self string) []string {
			return []string{"mcp", "add", "--scope", "user", "--transport", "stdio", "securenetes", "--", self, "mcp"}
		},
		hasArgs: []string{"mcp", "get", "securenetes"},
		has:     func(_ string, err error) bool { return err == nil },
		remove:  []string{"mcp", "remove", "securenetes", "--scope", "user"},
	},
	"chatgpt": {
		Bin: "codex", Label: "Codex", Plan: "ChatGPT plan (Sign in with ChatGPT)",
		Install: "https://learn.chatgpt.com/docs/codex/cli",
		add:     func(self string) []string { return []string{"mcp", "add", "securenetes", "--", self, "mcp"} },
		hasArgs: []string{"mcp", "list"},
		has: func(out string, err error) bool {
			if err != nil {
				return false
			}
			for _, l := range strings.Split(out, "\n") {
				if f := strings.Fields(l); len(f) > 0 && f[0] == "securenetes" {
					return true
				}
			}
			return false
		},
		remove: []string{"mcp", "remove", "securenetes"},
	},
}

// isTerminal says whether a person is typing: the numbered choices are shown only then (a script pipes a key in).
var isTerminal = func() bool {
	f, ok := stdin.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull) // a character device too, but nobody types there
	return err != nil || !os.SameFile(st, null)
}

// readSecret reads one line with the terminal's echo off, so a pasted key is not left on the screen (where stty
// is missing, as on Windows, the line is read as typed).
func readSecret(in *bufio.Reader) (string, error) {
	if isTerminal() {
		if f, ok := stdin.(*os.File); ok && stty(f, "-echo") == nil {
			defer func() {
				if err := stty(f, "echo"); err != nil {
					fmt.Fprintf(os.Stderr, "run `stty echo` to see your typing again (%v)\n", err)
				}
			}()
		}
	}
	return in.ReadString('\n')
}

func stty(f *os.File, arg string) error {
	cmd := exec.Command("stty", arg)
	cmd.Stdin = f
	return cmd.Run()
}

// openApp starts the app in this terminal so its own sign-in shows; a test replaces it.
var openApp = func(bin string) error {
	cmd := exec.Command(bin)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// appRun runs the app's own CLI with a time limit and returns its output, at most 4 KiB of it.
func appRun(bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	if len(out) > 4096 {
		out = out[:4096]
	}
	return strings.TrimSpace(string(out)), err
}

// choose prints numbered options and reads one; Enter takes the first. Three wrong answers stop.
func choose(c *ctx, in *bufio.Reader, title string, options []string) (int, error) {
	fmt.Fprintln(c.stderr, title)
	for i, o := range options {
		fmt.Fprintf(c.stderr, "  %d. %s\n", i+1, o)
	}
	for try := 0; try < 3; try++ {
		fmt.Fprintf(c.stderr, "Choose 1-%d [1]: ", len(options))
		line, err := in.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" && err == nil {
			return 0, nil
		}
		if n, e := strconv.Atoi(line); e == nil && n >= 1 && n <= len(options) {
			return n - 1, nil
		}
		if err != nil {
			return 0, refuse("run `securenetes ai connect` in a terminal and type a number.", "no choice was made")
		}
		fmt.Fprintf(c.stderr, "Type a number from 1 to %d.\n", len(options))
	}
	return 0, refuse("run `securenetes ai connect` again and type a number.", "no valid choice")
}

// aiConnect asks which AI and how, the way a terminal tool does: the person picks a number, nothing to remember.
func aiConnect(c *ctx, name, with string) (int, error) {
	in := bufio.NewReader(io.LimitReader(stdin, 1<<16))
	ask := isTerminal()
	if name == "" {
		if !ask {
			return 0, usageErr("ai connect needs one of claude, chatgpt, gemini, deepseek")
		}
		names := []string{"claude", "chatgpt", "gemini", "deepseek", "securenetes"}
		i, err := choose(c, in, "Which AI should Securenetes think with?", []string{
			"Claude (Opus 5.5)  recommended", "ChatGPT (GPT-5.5)", "Gemini", "DeepSeek",
			aiMenuSecurenetes()})
		if err != nil {
			return 0, err
		}
		name = names[i]
	}
	name = strings.ToLower(name)
	if name == "securenetes" {
		return aiPlan(c, in)
	}
	s, ok := aikey.Find(name)
	if !ok {
		return 0, usageErr("ai connect: claude, chatgpt, gemini or deepseek (a Securenetes plan's own AI needs only `securenetes license login`)")
	}
	app, hasApp := agentApps[s.Name]
	if with == "" {
		with = "key"
		if ask && hasApp {
			i, err := choose(c, in, "How do you want to connect "+s.Label+"?", []string{
				app.Plan + ": sign in inside " + app.Label + "; Securenetes joins it as tools",
				s.Label + " API key (" + s.Get + "): the AI hunters in deep and ultra use it directly",
				"Securenetes AI: " + aiPlanNote()})
			if err != nil {
				return 0, err
			}
			with = []string{"subscription", "key", "plan"}[i]
		}
	}
	switch with {
	case "plan":
		return aiPlan(c, in)
	case "subscription":
		if !hasApp {
			return 0, refuse(s.Label+" connects with an API key: `securenetes ai connect "+s.Name+"`.",
				"no subscription sign-in for "+s.Label)
		}
		return aiJoinApp(c, in, app, ask)
	}
	return aiKey(c, in, s)
}

func aiKey(c *ctx, in *bufio.Reader, s aikey.Service) (int, error) {
	fmt.Fprintf(c.stderr, "Paste your %s API key (from %s) and press Enter (it is not shown): ", s.Label, s.Get)
	line, err := readSecret(in)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	fmt.Fprintln(c.stderr)
	if err := aikey.Connect(s, line); err != nil {
		fmt.Fprintf(c.stderr, "SOLUTION: copy the whole key from %s and run `securenetes ai connect %s` again.\n    problem:  %v\n",
			s.Get, s.Name, err)
		return exitFailOn, nil
	}
	fmt.Fprintf(c.stdout, "%s connected: saved to %s (only you can read it). The AI hunters and the AI agents in "+
		"`deep` and `ultra` now use it; nothing else to set.\n", s.Label, aikey.Path())
	aikey.Apply()
	return aiStatus(c)
}

func aiPlan(c *ctx, in *bufio.Reader) (int, error) {
	o, err := parse(spec{strs: map[string]string{"server": "", "api-key-file": ""}}, nil, nil)
	if err != nil {
		return 0, err
	}
	return licenseLoginFrom(c, o, in)
}

// aiJoinApp adds Securenetes to Claude Code or Codex for this user (all projects), then hands over to the app's
// own sign-in. Nothing of the sign-in passes through Securenetes.
func aiJoinApp(c *ctx, in *bufio.Reader, app agentApp, ask bool) (int, error) {
	bin, err := exec.LookPath(app.Bin)
	if err != nil {
		fmt.Fprintf(c.stderr, "SOLUTION: install %s (%s), then run `securenetes ai connect` again.\n    problem:  "+
			"`%s` is not on this machine's PATH\n", app.Label, app.Install, app.Bin)
		return exitFailOn, nil
	}
	self, err := os.Executable()
	if err != nil {
		return 0, err
	}
	if r, e := filepath.EvalSymlinks(self); e == nil {
		self = r
	}
	if out, e := appRun(bin, app.hasArgs...); app.has(out, e) {
		fmt.Fprintf(c.stdout, "Securenetes is already in %s.\n", app.Label)
	} else if out, e := appRun(bin, app.add(self)...); e != nil {
		fmt.Fprintf(c.stderr, "SOLUTION: add it by hand: `%s %s`\n    problem:  %s said: %v %s\n", app.Bin,
			strings.Join(app.add(self), " "), app.Label, e, out)
		return exitFailOn, nil
	} else {
		fmt.Fprintf(c.stdout, "Securenetes added to %s for all your projects (`%s`).\n", app.Label, app.Bin+" "+strings.Join(app.add(self), " "))
	}
	fmt.Fprintf(c.stdout, "SOLUTION: start `%s` and sign in with your %s: that sign-in is %s's own, Securenetes "+
		"never sees or keeps it. Then ask: \"run securenetes on this folder\". Through %s Securenetes is Free and "+
		"limited; the AI hunters in `deep` and `ultra` think with an API key or Securenetes AI "+
		"(`securenetes ai connect`, option 2 or 3).\n", app.Bin, app.Plan, app.Label, app.Label)
	if ask {
		fmt.Fprintf(c.stderr, "Open %s now? [Y/n]: ", app.Label)
		line, _ := in.ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a == "" || a == "y" || a == "yes" {
			if err := openApp(bin); err != nil {
				fmt.Fprintf(c.stderr, "%s stopped: %v\n", app.Label, err)
			}
		}
	}
	return exitOK, nil
}

// appStatus says, for each app on this machine, whether Securenetes is in it.
func appStatus(c *ctx) {
	for _, n := range []string{"claude", "chatgpt"} {
		app := agentApps[n]
		how := "not installed (" + app.Install + ")"
		if bin, err := exec.LookPath(app.Bin); err == nil {
			how = "installed, Securenetes not added (`securenetes ai connect " + n + "`, option 1)"
			if out, e := appRun(bin, app.hasArgs...); app.has(out, e) {
				how = "Securenetes added: sign in there with your " + app.Plan
			}
		}
		fmt.Fprintf(c.stdout, "  %-20s %s\n", app.Label, how)
	}
}

// aiDisconnectApp takes Securenetes out of Claude Code or Codex.
func aiDisconnectApp(c *ctx, n string) (int, error) {
	app := agentApps[n]
	bin, err := exec.LookPath(app.Bin)
	if err != nil {
		fmt.Fprintf(c.stdout, "%s is not on this machine: nothing to take out\n", app.Label)
		return exitOK, nil
	}
	if out, e := appRun(bin, app.remove...); e != nil {
		fmt.Fprintf(c.stderr, "SOLUTION: run `%s %s` by hand.\n    problem:  %v %s\n", app.Bin, strings.Join(app.remove, " "), e, out)
		return exitFailOn, nil
	}
	fmt.Fprintf(c.stdout, "Securenetes taken out of %s (your sign-in there is untouched)\n", app.Label)
	return exitOK, nil
}

// aiMenuSecurenetes is the menu line for Securenetes' own AI.
func aiMenuSecurenetes() string { return "Securenetes AI (" + aiPlanNote() + ")" }

// aiPlanNote: Securenetes' own AI is part of every paid plan, and not part of the free release.
func aiPlanNote() string {
	if plans.OpenAccess {
		return securenetesAI
	}
	return "part of every paid plan, nothing else to connect"
}
