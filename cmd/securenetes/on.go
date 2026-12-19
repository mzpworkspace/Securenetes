package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/aws"
	"github.com/mzpworkspace/securenetes/internal/heal"
	"github.com/mzpworkspace/securenetes/internal/host"
	"github.com/mzpworkspace/securenetes/internal/intel"
	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/mirror"
	"github.com/mzpworkspace/securenetes/internal/pack"
	"github.com/mzpworkspace/securenetes/internal/prove"
	"github.com/mzpworkspace/securenetes/internal/respond"
	"github.com/mzpworkspace/securenetes/internal/rules"
	"github.com/mzpworkspace/securenetes/pkg/agent"
	"github.com/mzpworkspace/securenetes/pkg/license"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

type stage struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"` // done | skipped | failed | locked (needs a higher plan)
	Summary string   `json:"summary"`
	Detail  []string `json:"detail"`
}

type onResult struct {
	Profile      string                    `json:"profile"`
	Plan         string                    `json:"plan"`
	Packs        map[string]map[string]any `json:"packs"`
	MirrorPassed *bool                     `json:"mirror_passed"` // nil = no mirror ran
	Applied      bool                      `json:"applied"`
	Stages       []stage                   `json:"stages"`
	Headline     string                    `json:"headline,omitempty"` // the guard's own SOLUTION line, when set
}

func (r *onResult) add(name, status, summary string, detail ...string) {
	r.Stages = append(r.Stages, stage{name, status, summary, nonNil(detail)})
}

// twinContext: the mirror context asked for, else `sn-mirror` when this machine has it.
func twinContext(wanted string) string {
	if wanted != "" {
		return wanted
	}
	if _, err := exec.LookPath("kubectl"); err != nil {
		return ""
	}
	cmd := exec.Command("kubectl", "config", "get-contexts", "-o", "name")
	done := make(chan []byte, 1)
	go func() { out, _ := cmd.Output(); done <- out }()
	select {
	case out := <-done:
		for _, n := range strings.Fields(string(out)) {
			if n == "sn-mirror" {
				return n
			}
		}
	case <-time.After(20 * time.Second):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
	return ""
}

// planAndUp names the cheapest plan with a feature and where to buy it, for every locked stage.
func planAndUp(feature string) string {
	return license.CheapestPlanWith(feature) + " plan and up, at " + plans.PayURL()
}

func byAutonomy(objs []map[string]any) (map[string][]map[string]any, []string) {
	g := map[string][]map[string]any{}
	for _, o := range objs {
		a := respond.Autonomy(o)
		g[a] = append(g[a], o)
	}
	var modes []string
	for m := range g {
		modes = append(modes, m)
	}
	sort.Strings(modes)
	return g, modes
}

func writeDefences(dir string, objs []map[string]any) (map[string][]map[string]any, []string, error) {
	g, modes := byAutonomy(objs)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return g, modes, err
	}
	for _, m := range modes {
		b, err := k8s.Marshal(respond.AsDocs(g[m]))
		if err != nil {
			return g, modes, err
		}
		if err := os.WriteFile(filepath.Join(dir, m+".yaml"), b, 0o644); err != nil {
			return g, modes, err
		}
	}
	return g, modes, nil
}

// cmdOn switches Securenetes on: one plugin, many packs. analyze -> select -> scan -> heal (a copy) -> defend ->
// mirror (real API-server twin + Docker attack/heal) -> lock -> apply (only after the mirror passed).
func cmdOn(c *ctx, args []string, lockGiven bool) (int, error) {
	o, err := parse(spec{bools: []string{"online", "apply", "json"}, strs: map[string]string{"out": "securenetes-healed",
		"twin-context": "", "docker": "", "mode": "", "parallel": "auto"}, choice: map[string][]string{"mode": {"normal", "deep", "ultra"}},
		minPos: 1, usage: "securenetes on PATH... [--out DIR] [--apply] [--online] [--json] [--mode normal|deep|ultra] [--parallel auto|N]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if _, err := parallelFlag(o.str("parallel")); err != nil {
		return 0, err
	}
	if err := c.ent.Require("scan"); err != nil {
		return 0, err
	}
	return finishOn(c, onLoop(c, o, lockGiven), o), nil
}

// cmdMode is `on` with a check of one length: `securenetes normal|deep|ultra PATH...` (15 min, 1 h, 6 h).
func cmdMode(c *ctx, mode string, args []string, lockGiven bool) (int, error) {
	for _, a := range args {
		if a == "--mode" || strings.HasPrefix(a, "--mode=") {
			return 0, refuse("run `securenetes "+mode+" PATH...` alone, or `securenetes on PATH --mode M`.",
				"`"+mode+"` already sets the check's length.")
		}
	}
	return cmdOn(c, append(append([]string(nil), args...), "--mode", mode), lockGiven)
}

// onLoop runs the loop and returns what each stage did; `on` prints it, `guard on` builds on it.
func onLoop(c *ctx, o opts, lockGiven bool) onResult {
	roots, out := o.pos, o.str("out")
	po := pack.Opts{Online: o.b["online"], Warn: c.stderr}
	if po.Online {
		freshKEV(c) // dependency CVEs are looked up online: so is which of them attackers use
	}
	r := onResult{Plan: c.ent.Plan, Packs: map[string]map[string]any{}}

	// 1 ANALYZE + 2 SELECT: every pack says from the files whether it fits
	prof := pack.Analyze(roots)
	r.Profile = prof.Size
	sel := prof.Selected()
	var ready, waiting, names []string
	readyPack := map[string]pack.Pack{}
	for _, p := range sel {
		names = append(names, p.Name())
		ev := prof.Evidence[p.Name()]
		if len(ev) > 3 {
			ev = ev[:3]
		}
		info := map[string]any{"status": "on", "evidence": ev}
		if pack.StatusOf(p, prof.Evidence[p.Name()]) == pack.Ready {
			ready = append(ready, p.Name())
			readyPack[p.Name()] = p
		} else {
			info["status"] = "collector needed"
			info["collector"] = pack.Needs(p)
			waiting = append(waiting, p.Name())
		}
		r.Packs[p.Name()] = info
	}
	if len(sel) == 0 {
		r.add("analyze", "failed", "nothing Securenetes can read here (Kubernetes YAML, pipelines, lockfiles, "+
			"Terraform, AD exports)")
		return r
	}
	sort.Strings(names)
	r.add("analyze", "done", fmt.Sprintf("infra profile %s: %s", prof.Size, strings.Join(names, ", ")))
	sum := "packs on: " + strings.Join(ready, ", ")
	if len(ready) == 0 {
		sum = "packs on: none"
	}
	if len(waiting) > 0 {
		sum += "; waiting for a collector: " + strings.Join(waiting, ", ")
	}
	r.add("select", "done", sum)

	// 3 SCAN
	before := map[string][]rules.Finding{}
	for _, n := range ready {
		f, err := readyPack[n].Scan(roots, po)
		if err != nil {
			r.add("scan", "failed", n+": "+err.Error())
			return r
		}
		before[n] = f
	}
	note := ""
	if readyPack["deps"] != nil && !o.b["online"] {
		note = " (advisories not checked: add --online)"
	}
	hostNote := ""
	if readyPack["hosts"] != nil {
		hostNote = fmt.Sprintf(", %d Linux host holes", len(before["hosts"]))
	}
	if readyPack["cloud"] != nil {
		hostNote += fmt.Sprintf(", %d AWS holes", len(before["cloud"]))
	}
	r.add("scan", "done", fmt.Sprintf("%d Kubernetes, %d CI/CD, %d dependency holes%s%s", len(before["kubernetes"]),
		len(before["cicd"]), len(before["deps"]), hostNote, note))

	// 3b SWEEP: the open-source scanners of the chosen mode, one after another, web ones on the mirror only
	if ms := o.str("mode"); ms != "" {
		par, _ := parallelFlag(o.str("parallel")) // checked when the command was read
		sweepStage(c, &r, roots, ms, o.str("docker"), out, par)
	}

	// 4 HEAL (to a copy; the originals are untouched)
	if !c.ent.Allows("fix") {
		n := 0
		for _, f := range before["kubernetes"] {
			if f.Fixable {
				n++
			}
		}
		r.add("heal", "locked", fmt.Sprintf("%d Kubernetes holes can be healed automatically: %s", n,
			planAndUp("fix")))
		return r
	}
	heals := map[string]*pack.Heal{}
	for _, n := range ready {
		h, err := readyPack[n].Heal(roots, out, po)
		if err != nil {
			r.add("heal", "failed", n+": "+err.Error())
			return r
		}
		heals[n] = h
	}
	var manual []string
	k8sHeal := heals["kubernetes"]
	nManual := 0
	if k8sHeal != nil {
		nManual = len(k8sHeal.Manual)
		for i, f := range k8sHeal.Manual {
			if i == 10 {
				break
			}
			manual = append(manual, f.RuleID+" "+f.Resource)
		}
	}
	count := func(n string) int {
		if heals[n] == nil {
			return 0
		}
		return len(heals[n].Healed)
	}
	hostSum := ""
	if hh := heals["hosts"]; hh != nil {
		for _, w := range hh.Written {
			manual = append(manual, "host heal script: "+w)
		}
		hostSum = fmt.Sprintf("; %d Linux host holes healed by a script a person runs on the host", len(hh.Manual))
	}
	if hc := heals["cloud"]; hc != nil {
		auto := 0
		for _, f := range hc.Manual {
			if f.Fixable {
				auto++
			}
		}
		for _, w := range hc.Written {
			manual = append(manual, "AWS heal script: "+w)
		}
		hostSum += fmt.Sprintf("; %d AWS holes: %d healed by a script a person runs with the account's credentials, %d "+
			"need a person", len(hc.Manual), auto, len(hc.Manual)-auto)
	}
	r.add("heal", "done", fmt.Sprintf("healed %d Kubernetes and %d CI/CD holes in %s; %d need a person%s",
		count("kubernetes"), count("cicd"), out, nManual, hostSum), manual...)

	// 4b DEFEND: runtime defences fight the attack while the fix is reviewed
	var docs, fixedDocs []k8s.Doc
	var runtime []map[string]any
	if k8sHeal != nil {
		docs = k8s.Load(roots, c.stderr)
		fixedDocs, _ = heal.Fix(docs)
	}
	if k8sHeal != nil && !c.ent.Allows("gate") {
		r.add("defend", "locked", "live defence that fights an attack while it happens, for as long as you are "+
			"subscribed: "+planAndUp("gate"))
	} else if k8sHeal != nil {
		plan, err := respond.Build(docs, nil)
		if err != nil {
			r.add("defend", "failed", err.Error())
			return r
		}
		runtime = plan.Objects
		dir := filepath.Join(out, "runtime")
		g, modes, err := writeDefences(dir, runtime)
		if err != nil {
			r.add("defend", "failed", err.Error())
			return r
		}
		var d []string
		for _, m := range modes {
			d = append(d, fmt.Sprintf("%s: %d", m, len(g[m])))
		}
		r.add("defend", "done", fmt.Sprintf("%d runtime defences in %s (auto.yaml only blocks or watches; "+
			"audit/approval need review)", len(runtime), dir), d...)
	}

	// 5 MIRROR: the real API-server twin and the Docker duplicate judge the heal
	if !c.ent.Allows("mirror") {
		r.add("mirror", "locked", "testing the heal on a duplicate (API-server twin + Docker attack/heal): "+planAndUp("mirror"))
	} else {
		var results []bool
		var detail []string
		if ctxName := twinContext(o.str("twin-context")); len(docs) > 0 && ctxName != "" {
			twin, err := mirror.NewTwin(ctxName)
			if err != nil {
				results = append(results, false)
				detail = append(detail, "API-server twin: "+err.Error())
			} else {
				ok, msg := twin.Prepare(docs, "restricted")
				if ok {
					ok, msg = twin.DryRun(fixedDocs)
				}
				manualOnly := false
				if !ok { // refusals caused only by holes a person must fix are not a failed heal
					var bad []string
					for _, ln := range strings.Split(msg, "\n") {
						if strings.Contains(ln, "Error") || strings.Contains(ln, "would violate") {
							bad = append(bad, ln)
						}
					}
					manualOnly = len(bad) > 0
					for _, ln := range bad {
						manualOnly = manualOnly && strings.Contains(ln, "hostPath")
					}
				}
				results = append(results, ok || manualOnly)
				switch {
				case ok:
					detail = append(detail, "API-server twin ("+ctxName+"): healed manifests accepted")
				case manualOnly:
					detail = append(detail, "API-server twin ("+ctxName+"): healed manifests accepted; still refused for a "+
						"hole a person must fix (hostPath)")
				default:
					detail = append(detail, "API-server twin ("+ctxName+"): REFUSED: "+tailStr(msg, 300))
				}
				if len(runtime) > 0 {
					twin.InstallEmbeddedCRDs()
					rok, rmsg := twin.DryRun(respond.AsDocs(runtime))
					results = append(results, rok)
					if rok {
						detail = append(detail, fmt.Sprintf("API-server twin: %d runtime defences accepted by the real schemas", len(runtime)))
					} else {
						detail = append(detail, fmt.Sprintf("API-server twin: %d runtime defences REFUSED: %s", len(runtime), tailStr(rmsg, 300)))
					}
				}
			}
		}
		if len(docs) > 0 {
			if m, err := prove.New(o.str("docker")); err != nil {
				detail = append(detail, "Docker mirror: docker not installed")
			} else if !m.Available() {
				detail = append(detail, "Docker mirror: docker daemon not reachable")
			} else if err := m.Open(); err != nil {
				results = append(results, false)
				detail = append(detail, "Docker mirror: "+err.Error())
			} else {
				proofs, err := prove.Run(docs, m, true)
				m.Close()
				all := err == nil
				if err != nil {
					detail = append(detail, "Docker mirror: "+err.Error())
				}
				for _, p := range proofs {
					all = all && p.Proven
					word := "HOLD"
					if p.Proven {
						word = "PROVEN"
					}
					detail = append(detail, fmt.Sprintf("%s %s %s: attack %s -> %s, health %s", word, p.Target, p.Hole,
						p.AttackBefore, p.AttackAfter, p.HealthAfter))
				}
				results = append(results, all)
			}
		}
		if heals["hosts"] != nil && len(heals["hosts"].Written) > 0 {
			ok, d := proveHosts(append([]string{out}, roots...), roots, o.str("docker"), filepath.Join(out, "hosts"), c.ent.Allows("gate"))
			detail = append(detail, d...)
			if ok != nil {
				results = append(results, *ok)
			}
		}
		if heals["cloud"] != nil && len(heals["cloud"].Written) > 0 {
			ok, d := proveClouds(roots, o.str("docker"))
			detail = append(detail, d...)
			if ok != nil {
				results = append(results, *ok)
			}
		}
		if len(results) == 0 {
			r.add("mirror", "skipped", "no mirror on this machine: run tools/mirror-plane.sh start and/or install "+
				"Docker, then run again", detail...)
		} else {
			passed := true
			for _, ok := range results {
				passed = passed && ok
			}
			r.MirrorPassed = &passed
			if passed {
				r.add("mirror", "done", "heal proven on the duplicate", detail...)
			} else {
				r.add("mirror", "failed", "the duplicate refused part of the heal", detail...)
			}
		}
	}

	// 6 LOCK: every rule the heal closed completely; a change that brings one back fails
	if !c.ent.Allows("lock") {
		r.add("lock", "locked", "locking closed holes so they never come back: "+planAndUp("lock"))
	} else {
		var b4, after []rules.Finding
		for _, n := range []string{"kubernetes", "cicd"} {
			if heals[n] != nil {
				b4 = append(b4, before[n]...)
				after = append(after, heals[n].After...)
			}
		}
		closed := heal.Lockable(b4, after)
		lp := filepath.Join(out, heal.LockFile)
		if lockGiven {
			lp = c.lock
		}
		all := heal.LoadLock(lp)
		for k := range closed {
			all[k] = true
		}
		if err := heal.SaveLock(all, lp); err != nil {
			r.add("lock", "failed", err.Error())
		} else {
			var ids []string
			for k := range closed {
				ids = append(ids, k)
			}
			sort.Strings(ids)
			msg := fmt.Sprintf("locked %d rules in %s: a new change that brings one back fails", len(ids), lp)
			if heals["hosts"] != nil {
				msg += "; host holes are not locked yet: after the script runs, `collect host` again and they must be gone"
			}
			r.add("lock", "done", msg, ids...)
		}
	}

	// 7 APPLY: the same heal to the real files, only after the mirror passed
	switch {
	case !o.b["apply"]:
		r.add("apply", "skipped", fmt.Sprintf("review %s, then run again with --apply to heal the real files", out))
	case r.MirrorPassed == nil || !*r.MirrorPassed:
		r.add("apply", "failed", "not applied: the heal must pass the mirror first (start the mirror and run again)")
	default:
		var written []string
		for _, n := range ready {
			if h := heals[n]; h != nil && h.Apply != nil {
				w, err := h.Apply()
				written = append(written, w...)
				if err != nil {
					r.add("apply", "failed", n+": "+err.Error(), written...)
					return r
				}
			}
		}
		r.Applied = true
		nFiles := len(written)
		if hh := heals["hosts"]; hh != nil {
			for _, w := range hh.Written {
				written = append(written, "run on its host, with your approval: sudo sh "+filepath.Base(w)+" --apply ("+w+")")
			}
		}
		if hc := heals["cloud"]; hc != nil {
			for _, w := range hc.Written {
				written = append(written, "run with the account's credentials, with your approval: sh "+filepath.Base(w)+
					" --apply ("+w+")")
			}
		}
		r.add("apply", "done", fmt.Sprintf("healed %d real files (proven in the mirror first)", nFiles), written...)
	}
	return r
}

// proveHosts rebuilds every snapshotted host in Docker and proves its heal script there, replaying the
// attacks the hunters learned before. With ANTHROPIC_API_KEY or AWS_BEARER_TOKEN_BEDROCK set, parallel LLM hunters then attack a fresh
// copy on their own; nobody has to sit with them. ok is nil when there is no Docker to run the mirror on.
func proveHosts(learnedRoots, roots []string, docker, outDir string, guard bool) (*bool, []string) {
	var detail []string
	files := host.Find(roots)
	learned, problems := prove.LoadLearned(learnedRoots)
	for _, p := range problems {
		detail = append(detail, "learned attacks skipped: "+p)
	}
	m, err := prove.New(docker)
	if err != nil {
		return nil, []string{"host mirror: docker not installed"}
	}
	if !m.Available() {
		return nil, []string{"host mirror: docker daemon not reachable"}
	}
	model, hunters := agent.Choose()
	if hunters && !guard {
		hunters = false
		detail = append(detail, "AI hunters: off (they keep watch every day for as long as you are subscribed: "+planAndUp("gate")+")")
	} else if !hunters {
		how := "run `securenetes license login` for Securenetes AI, part of every paid plan, or connect your own model once"
		if plans.OpenAccess {
			how = "connect your own model once"
		}
		detail = append(detail, "AI hunters: off ("+how+" with `securenetes ai connect claude` (or chatgpt, gemini, deepseek), "+
			"and they hunt the mirror on their own every run)")
	}
	if err := m.Open(); err != nil {
		f := false
		return &f, append(detail, "host mirror: "+err.Error())
	}
	defer m.Close()
	all := true
	line := func(p *prove.Proof) string {
		word := "HOLD"
		if p.Proven {
			word = "PROVEN"
		}
		return fmt.Sprintf("%s %s %s: attack %s -> %s, health %s", word, p.Target, p.Hole, p.AttackBefore, p.AttackAfter, p.HealthAfter)
	}
	for _, f := range files {
		s, err := host.Load(f)
		if err != nil {
			all = false
			detail = append(detail, "host mirror: "+err.Error())
			continue
		}
		if len(host.Scan(s, f)) == 0 && len(learned[s.Hostname]) == 0 && !hunters {
			continue
		}
		proofs, h, err := prove.ProveHostWith(m, s, host.Script(s), learned[s.Hostname])
		m.CloseHost(h)
		if err != nil {
			all = false
			detail = append(detail, "host mirror "+s.Hostname+": "+err.Error())
			continue
		}
		for _, p := range proofs {
			all = all && p.Proven
			detail = append(detail, line(p))
		}
		if h != nil {
			for _, d := range h.Differences {
				detail = append(detail, "host mirror "+s.Hostname+" differs: "+d)
			}
		}
		if !hunters {
			continue
		}
		rep, hh, err := prove.HuntHost(context.Background(), m, s, model, agent.DefaultBudget(), 4)
		m.CloseHost(hh)
		if err != nil {
			all = false
			detail = append(detail, "AI hunters "+s.Hostname+": "+err.Error())
			continue
		}
		for _, l := range prove.Summary(rep) {
			detail = append(detail, "AI hunters "+s.Hostname+": "+l)
		}
		for _, p := range rep.Proofs {
			all = all && p.Proven
			detail = append(detail, line(p))
		}
		if lf, err := prove.SaveLearned(outDir, s.Hostname, rep.Learned); err != nil {
			detail = append(detail, "learned attacks not saved: "+err.Error())
		} else if lf != "" {
			detail = append(detail, "learned attacks saved (replayed every run, no model): "+lf)
		}
	}
	np, nd, _, err := proveNetwork(m, files, "")
	if err != nil {
		all = false
		detail = append(detail, "network mirror: "+err.Error())
	}
	for _, p := range np {
		all = all && p.Proven
		word := "HOLD"
		if p.Proven {
			word = "PROVEN"
		}
		detail = append(detail, fmt.Sprintf("%s %s %s: attack %s -> %s, health %s", word, p.Target, p.Hole,
			p.AttackBefore, p.AttackAfter, p.HealthAfter))
	}
	for _, d := range nd {
		detail = append(detail, "network mirror differs: "+d)
	}
	return &all, detail
}

// proveClouds rebuilds every snapshotted AWS account in an AWS API twin (LocalStack, no network), runs its heal
// script there with the AWS CLI and reads the twin again. ok is nil when there is no Docker to run the twin on.
func proveClouds(roots []string, docker string) (*bool, []string) {
	files := aws.Find(roots)
	if len(files) == 0 {
		return nil, nil
	}
	m, err := prove.New(docker)
	if err != nil {
		return nil, []string{"AWS twin: docker not installed"}
	}
	if !m.Available() {
		return nil, []string{"AWS twin: docker daemon not reachable"}
	}
	if err := m.Open(); err != nil {
		f := false
		return &f, []string{"AWS twin: " + err.Error()}
	}
	defer m.Close()
	all := true
	var detail []string
	for _, f := range files {
		s, err := aws.Load(f)
		if err != nil {
			all = false
			detail = append(detail, "AWS twin: "+err.Error())
			continue
		}
		if len(aws.Steps(s)) == 0 {
			continue
		}
		proofs, twin, err := prove.ProveAWS(m, s, f)
		if err != nil {
			all = false
			detail = append(detail, "AWS twin "+s.Account+": "+err.Error())
			continue
		}
		for _, p := range proofs {
			all = all && p.Proven
			word := "HOLD"
			if p.Proven {
				word = "PROVEN"
			}
			detail = append(detail, fmt.Sprintf("%s %s %s: attack %s -> %s, health %s", word, p.Target, p.Hole,
				p.AttackBefore, p.AttackAfter, p.HealthAfter))
		}
		for _, d := range twin.Differences {
			detail = append(detail, "AWS twin "+s.Account+" differs: "+d)
		}
	}
	return &all, detail
}

func finishOn(c *ctx, r onResult, o opts) int {
	failed := false
	for _, s := range r.Stages {
		failed = failed || s.Status == "failed"
	}
	if o.b["json"] {
		jsonOut(c.stdout, r)
	} else {
		var first *stage
		for i := range r.Stages {
			if s := r.Stages[i].Status; s == "failed" || s == "locked" {
				first = &r.Stages[i]
				break
			}
		}
		switch {
		case r.Headline != "" && !failed:
			fmt.Fprintf(c.stdout, "SOLUTION: %s.\n", r.Headline)
		case r.Applied:
			fmt.Fprintln(c.stdout, "SOLUTION: done. The heal passed the mirror and is now in your real files; holes are locked.")
		case first != nil && first.Status == "locked":
			fmt.Fprintf(c.stdout, "SOLUTION: %s; then run `securenetes license pull` and `securenetes guard on %s`.\n",
				first.Summary, strings.Join(o.pos, " "))
		case first != nil:
			fmt.Fprintf(c.stdout, "SOLUTION: %s.\n", first.Summary)
		default:
			fmt.Fprintf(c.stdout, "SOLUTION: review the heal in %s, then run `securenetes on %s --apply`.\n", o.str("out"),
				strings.Join(o.pos, " "))
		}
		marks := map[string]string{"done": "OK  ", "skipped": "--  ", "failed": "FAIL", "locked": "PLAN", "partial": "PART"}
		for _, s := range r.Stages {
			fmt.Fprintf(c.stdout, "  %s %-8s %s\n", marks[s.Status], s.Name, s.Summary)
			for i, d := range s.Detail {
				if i == 8 {
					break
				}
				fmt.Fprintf(c.stdout, "             %s\n", d)
			}
		}
	}
	if failed {
		return exitFail
	}
	return exitOK
}

// cmdAuto detects the kind of infra and runs every pack that fits; collector packs show their heal plan.
func cmdAuto(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json", "online"}, minPos: 1, usage: "securenetes auto PATH... [--json] [--online]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("scan"); err != nil {
		return 0, err
	}
	po := pack.Opts{Online: o.b["online"], Warn: c.stderr}
	prof := pack.Analyze(o.pos)
	packs := map[string]map[string]any{}
	var order []string
	for _, p := range prof.Selected() {
		order = append(order, p.Name())
		switch p.Name() {
		case "kubernetes":
			docs, err := c.loadDocs(o.pos)
			if err != nil {
				return 0, err
			}
			g := graphOf(docs)
			packs["kubernetes"] = map[string]any{"holes": len(rules.Scan(docs, nil)), "attack_paths": len(g)}
		case "cicd", "deps":
			f, _ := p.Scan(o.pos, po)
			packs[p.Name()] = map[string]any{"holes": len(f)}
			if p.Name() == "deps" {
				packs["deps"]["packages"] = pack.Packages(o.pos, po)
				packs["deps"]["checked_online"] = o.b["online"]
			}
		case "databases":
			// shown from the evidence; their rules run in the Kubernetes pack
		case "hosts", "cloud":
			if pack.StatusOf(p, prof.Evidence[p.Name()]) == pack.Ready {
				f, err := p.Scan(o.pos, po)
				if err != nil {
					return 0, err
				}
				packs[p.Name()] = map[string]any{"holes": len(f)}
				break
			}
			fallthrough
		default:
			n, steps := 0, 0
			for _, t := range intel.Techniques {
				if t.Domain == p.Name() {
					n++
					steps += len(intel.LayersFor(t.ID))
				}
			}
			packs[p.Name()] = map[string]any{"status": "collector needed", "collector": pack.Needs(p),
				"techniques": n, "heal_steps": steps}
		}
	}
	if o.b["json"] {
		if err := c.ent.Require("json"); err != nil {
			return 0, err
		}
		jsonOut(c.stdout, map[string]any{"profile": prof.Size, "packs": packs, "evidence": prof.Evidence})
		return exitOK, nil
	}
	if len(order) == 0 {
		fmt.Fprintln(c.stdout, "SOLUTION: point auto at the repo root (Kubernetes YAML, pipelines, lockfiles, Terraform, AD exports).")
		return exitOK, nil
	}
	fmt.Fprintf(c.stdout, "SOLUTION: run the packs below; infra profile looks like: %s\n", prof.Size)
	for _, n := range order {
		info := packs[n]
		switch {
		case n == "databases":
			fmt.Fprintf(c.stdout, "  %-11s found in the cluster: %s\n", n, strings.Join(prof.Evidence[n], ", "))
		case info["status"] == "collector needed":
			fmt.Fprintf(c.stdout, "  %-11s detected -> heal plan ready (%v techniques, %v heal steps); detection needs: %v\n",
				n, info["techniques"], info["heal_steps"], info["collector"])
		default:
			var keys []string
			for k := range info {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var kv []string
			for _, k := range keys {
				kv = append(kv, fmt.Sprintf("%s=%v", k, info[k]))
			}
			fmt.Fprintf(c.stdout, "  %-11s %s\n", n, strings.Join(kv, ", "))
		}
	}
	return exitOK, nil
}

// cmdRespond: fight back live. Runtime defences for every open technique, quarantine and respawn for
// compromised workloads; validated on the mirror's real API server first when --twin-context is given.
func cmdRespond(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json"}, lists: []string{"compromised"}, strs: map[string]string{"twin-context": "",
		"out": "securenetes-respond"}, minPos: 1, usage: "securenetes respond PATH... [--compromised Kind/ns/name...] [--twin-context CTX]"},
		args, func(_ string, v string) bool { return exists(v) && strings.Count(v, "/") != 2 })
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("gate"); err != nil {
		return 0, err
	}
	docs, err := c.loadDocs(o.pos)
	if err != nil {
		return 0, err
	}
	p, err := respond.Build(docs, o.l["compromised"])
	if err != nil {
		return 0, refuse("name a workload as Kind/namespace/name, e.g. Deployment/shop/web.",
			fmt.Sprintf("'%s' is not a workload in these manifests.", err))
	}
	checked := "not checked (pass --twin-context to validate on the mirror first)"
	if ctxName := o.str("twin-context"); ctxName != "" {
		twin, err := mirror.NewTwin(ctxName)
		if err != nil {
			return 0, refuse("install kubectl and pass the mirror's context (tools/mirror-plane.sh start gives sn-mirror).", err.Error())
		}
		twin.InstallEmbeddedCRDs()
		twin.Prepare(docs, "restricted")
		if ok, msg := twin.DryRun(respond.AsDocs(p.Objects)); !ok {
			return 0, refuse("do not apply; the mirror refused these defences.", tailStr(msg, 600))
		}
		checked = "accepted by the mirror's real API server (" + ctxName + ")"
	}
	out := o.str("out")
	g, _, err := writeDefences(out, p.Objects)
	if err != nil {
		return 0, err
	}
	if len(p.Respond) > 0 {
		f, err := os.Create(filepath.Join(out, "respawn-plan.json"))
		if err != nil {
			return 0, err
		}
		jsonOut(f, p.Respond)
		f.Close()
	}
	if o.b["json"] {
		jsonOut(c.stdout, map[string]any{"objects": p.Objects, "respond": p.Respond, "techniques": p.Techniques, "validated": checked})
		return exitOK, nil
	}
	fmt.Fprintf(c.stdout, "SOLUTION: apply %s now (it only blocks or watches); review audit.yaml and approval.yaml.\n",
		filepath.Join(out, "auto.yaml"))
	for _, a := range []string{"auto", "audit", "approval"} {
		objs := g[a]
		if len(objs) == 0 {
			continue
		}
		counts := map[string]int{}
		for _, ob := range objs {
			counts[fmt.Sprint(ob["kind"])]++
		}
		var kinds []string
		for k := range counts {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		var parts []string
		for _, k := range kinds {
			parts = append(parts, fmt.Sprintf("%s %d", k, counts[k]))
		}
		fmt.Fprintf(c.stdout, "  %-8s %3d objects  (%s)\n", a, len(objs), strings.Join(parts, ", "))
	}
	for _, rs := range p.Respond {
		fmt.Fprintf(c.stdout, "  respawn  %s [approval]: %s\n", rs.Workload, strings.Join(rs.Steps, " -> "))
	}
	fmt.Fprintf(c.stdout, "  validation: %s\n", checked)
	return exitOK, nil
}

// cmdProve duplicates databases, internet-facing apps and Linux hosts (from snapshots) in Docker:
// attack, heal, attack again, check health.
func cmdProve(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json", "no-waf"}, strs: map[string]string{"docker": "", "out": "securenetes-healed"},
		minPos: 1, usage: "securenetes prove PATH|HOST.snhost.json|ACCOUNT.snaws.json... [--docker 'sudo docker'] [--out DIR] [--no-waf] [--json]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("mirror"); err != nil {
		return 0, err
	}
	docs, err := c.loadDocs(o.pos)
	if err != nil {
		return 0, err
	}
	snapFiles := host.Find(o.pos)
	m, err := prove.New(o.str("docker"))
	if err != nil {
		return 0, refuse("install Docker (or pass --docker 'sudo docker') to run the mirror.", err.Error())
	}
	if !m.Available() {
		return 0, refuse("start the Docker daemon, then run prove again.", "docker is installed but not reachable.")
	}
	if err := m.Open(); err != nil {
		return 0, err
	}
	proofs, err := prove.Run(docs, m, !o.b["no-waf"])
	if err != nil {
		m.Close()
		return 0, err
	}
	var scripts, diffs []string
	for _, f := range snapFiles {
		s, err := host.Load(f)
		if err != nil {
			m.Close()
			return 0, err
		}
		if len(host.Scan(s, f)) == 0 {
			continue // nothing to prove on this host itself; it may still take part in the network mirror
		}
		script := host.Script(s)
		ps, h, err := prove.ProveHost(m, s, script)
		m.CloseHost(h)
		if err != nil {
			m.Close()
			return 0, err
		}
		proofs = append(proofs, ps...)
		for _, d := range h.Differences {
			diffs = append(diffs, s.Hostname+": "+d)
		}
		dest := filepath.Join(o.str("out"), "hosts", "heal-"+strings.ReplaceAll(s.Hostname, "/", "_")+".sh")
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			m.Close()
			return 0, err
		}
		if err := os.WriteFile(dest, []byte(script), 0o700); err != nil {
			m.Close()
			return 0, err
		}
		scripts = append(scripts, dest)
	}
	np, nd, ns, err := proveNetwork(m, snapFiles, o.str("out"))
	if err != nil {
		m.Close()
		return 0, err
	}
	proofs, diffs, scripts = append(proofs, np...), append(diffs, nd...), append(scripts, ns...)
	var cloudScripts []string
	for _, f := range aws.Find(o.pos) {
		s, err := aws.Load(f)
		if err != nil {
			m.Close()
			return 0, err
		}
		if len(aws.Steps(s)) == 0 {
			continue
		}
		ps, twin, err := prove.ProveAWS(m, s, f)
		if err != nil {
			m.Close()
			return 0, err
		}
		proofs = append(proofs, ps...)
		for _, d := range twin.Differences {
			diffs = append(diffs, "aws "+s.Account+": "+d)
		}
		dest, err := writeFile0700(filepath.Join(o.str("out"), "cloud", "heal-aws-"+s.Account+".sh"), aws.Script(s))
		if err != nil {
			m.Close()
			return 0, err
		}
		cloudScripts = append(cloudScripts, dest)
	}
	m.Close()
	good := 0
	for _, p := range proofs {
		if p.Proven {
			good++
		}
	}
	code := exitOK
	if good != len(proofs) {
		code = exitFail
	}
	if o.b["json"] {
		jsonOut(c.stdout, nonNil(proofs))
		return code, nil
	}
	if len(proofs) == 0 {
		fmt.Fprintln(c.stdout, "SOLUTION: nothing to prove here: no database without auth, no internet-facing web workload "+
			"and no host or AWS hole (collect them with `securenetes collect host` / `securenetes collect aws`).")
		return exitOK, nil
	}
	fmt.Fprintf(c.stdout, "SOLUTION: ship the %d proven heal(s); hold the rest. Mirror: real containers, canary passwords, "+
		"isolated network, removed after the run.\n", good)
	for _, p := range proofs {
		mark := "HOLD  "
		if p.Proven {
			mark = "PROVEN"
		}
		fmt.Fprintf(c.stdout, "  %s %-28s %-38s attack %s -> %s, health %s  | heal: %s\n", mark, p.Target, p.Hole,
			p.AttackBefore, p.AttackAfter, p.HealthAfter, p.Heal)
	}
	for _, d := range diffs {
		fmt.Fprintf(c.stdout, "  mirror differs from the host: %s\n", d)
	}
	for _, sc := range scripts {
		fmt.Fprintf(c.stdout, "  host heal (proven above; changes the live host only with your approval): sudo sh %s --apply\n", sc)
	}
	for _, sc := range cloudScripts {
		fmt.Fprintf(c.stdout, "  AWS heal (proven on the twin above; changes the live account only with your approval): sh %s --apply\n", sc)
	}
	return code, nil
}
