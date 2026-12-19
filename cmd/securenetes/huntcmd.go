package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/mzpworkspace/securenetes/internal/host"
	"github.com/mzpworkspace/securenetes/internal/prove"
	"github.com/mzpworkspace/securenetes/pkg/agent"
)

// cmdHunt lets parallel LLM hunters attack the mirror of each host on their own; Securenetes confirms every
// claim itself (canary), heals in the mirror, attacks again and keeps what it learned for replay.
func cmdHunt(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json"}, strs: map[string]string{"docker": "", "out": "securenetes-healed",
		"workers": "4", "steps": "40"}, minPos: 1,
		usage: "securenetes hunt HOST.snhost.json... [--workers 4] [--steps 40] [--out DIR] [--docker 'sudo docker'] [--json]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("gate"); err != nil { // the AI hunters keep watch every day: a plan's
		return 0, err
	}
	model, ok := agent.Choose()
	if !ok {
		return 0, refuse("run `securenetes license login` (Securenetes AI, in your plan), or connect your own model once: `securenetes ai connect claude` (or chatgpt, gemini, deepseek); the hunters then run on their own.",
			"no model API key")
	}
	workers, err1 := strconv.Atoi(o.str("workers"))
	steps, err2 := strconv.Atoi(o.str("steps"))
	if err1 != nil || err2 != nil || workers < 1 || workers > 16 || steps < 1 || steps > 200 {
		return 0, refuse("use --workers 1-16 and --steps 1-200.", "bad --workers or --steps")
	}
	files := host.Find(o.pos)
	if len(files) == 0 {
		return 0, refuse("collect a host first: `securenetes collect host` (on the host), then hunt its .snhost.json.", "no host snapshot")
	}
	m, err := prove.New(o.str("docker"))
	if err != nil {
		return 0, refuse("install Docker (or pass --docker 'sudo docker') to run the mirror.", err.Error())
	}
	if !m.Available() {
		return 0, refuse("start the Docker daemon, then run hunt again.", "docker is installed but not reachable.")
	}
	b := agent.DefaultBudget()
	b.Steps = steps
	type hostOut struct {
		Host    string            `json:"host"`
		Report  *prove.HuntReport `json:"report"`
		Learned string            `json:"learned_file,omitempty"`
		Heal    string            `json:"heal_script"`
	}
	var all []hostOut
	code := exitOK
	for _, f := range files {
		s, err := host.Load(f)
		if err != nil {
			return 0, err
		}
		if err := m.Open(); err != nil {
			return 0, err
		}
		rep, h, err := prove.HuntHost(context.Background(), m, s, model, b, workers)
		m.CloseHost(h)
		m.Close()
		if err != nil {
			return 0, err
		}
		dir := filepath.Join(o.str("out"), "hosts")
		lf, err := prove.SaveLearned(dir, s.Hostname, rep.Learned)
		if err != nil {
			return 0, err
		}
		heal, err := writeHostHeal(dir, s)
		if err != nil {
			return 0, err
		}
		for _, p := range rep.Proofs {
			if !p.Proven {
				code = exitFail
			}
		}
		all = append(all, hostOut{s.Hostname, rep, lf, heal})
	}
	if o.b["json"] {
		jsonOut(c.stdout, all)
		return code, nil
	}
	fmt.Fprintln(c.stdout, "SOLUTION: ship the proven heals below; anything marked HOLD needs a person. The hunters ran only on "+
		"the mirror (internal network, canary on root), and every finding was re-run by Securenetes before it counted.")
	for _, a := range all {
		for _, l := range prove.Summary(a.Report) {
			fmt.Fprintf(c.stdout, "  %s: %s\n", a.Host, l)
		}
		for _, p := range a.Report.Proofs {
			mark := "HOLD  "
			if p.Proven {
				mark = "PROVEN"
			}
			fmt.Fprintf(c.stdout, "  %s %s %s: attack %s -> %s, health %s | heal: %s\n", mark, p.Target, p.Hole, p.AttackBefore,
				p.AttackAfter, p.HealthAfter, p.Heal)
		}
		if a.Learned != "" {
			fmt.Fprintf(c.stdout, "  learned attacks (replayed by every later `prove` and `on`, no model needed): %s\n", a.Learned)
		}
		fmt.Fprintf(c.stdout, "  host heal (changes the live host only with your approval): sudo sh %s --apply\n", a.Heal)
	}
	return code, nil
}

func writeHostHeal(dir string, s *host.Snapshot) (string, error) {
	return writeFile0700(filepath.Join(dir, "heal-"+s.Hostname+".sh"), host.Script(s))
}

func writeFile0700(p, body string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return "", err
	}
	return p, os.WriteFile(p, []byte(body), 0o700)
}
