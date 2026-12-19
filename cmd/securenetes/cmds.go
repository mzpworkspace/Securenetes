package main

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/cicd"
	"github.com/mzpworkspace/securenetes/internal/deps"
	"github.com/mzpworkspace/securenetes/internal/gate"
	"github.com/mzpworkspace/securenetes/internal/graph"
	"github.com/mzpworkspace/securenetes/internal/heal"
	"github.com/mzpworkspace/securenetes/internal/images"
	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/knowledge"
	"github.com/mzpworkspace/securenetes/internal/mirror"
	"github.com/mzpworkspace/securenetes/internal/report"
	"github.com/mzpworkspace/securenetes/internal/rules"
	"github.com/mzpworkspace/securenetes/internal/visualize"
	"github.com/mzpworkspace/securenetes/pkg/dash"
	"github.com/mzpworkspace/securenetes/pkg/license"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

var levelChoice = map[string][]string{"fail-on": levels}

func seed() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // no randomness: never fall back to a predictable canary
	}
	return b
}

func cmdScan(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json", "cve"}, strs: map[string]string{"fail-on": ""}, choice: levelChoice,
		minPos: 1, usage: "securenetes scan PATH... [--json] [--fail-on LEVEL] [--cve]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("scan"); err != nil {
		return 0, err
	}
	if o.b["json"] {
		if err := c.ent.Require("json"); err != nil {
			return 0, err
		}
	}
	if o.b["cve"] {
		if !images.TrivyAvailable() {
			return 0, refuse("install Trivy (https://trivy.dev) or drop --cve.", "--cve needs the trivy binary on PATH.")
		}
		images.Use(images.Trivy)
		freshKEV(c) // image CVEs: which of them attackers use
	}
	docs, err := c.loadDocs(o.pos)
	if err != nil {
		return 0, err
	}
	found := rules.Scan(docs, nil)
	rules.MarkExploited(found)
	rules.ExploitedFirst(found)
	paths := graph.AttackPaths(graph.Build(docs), 50)
	if o.b["json"] {
		jsonOut(c.stdout, map[string]any{"findings": nonNil(found), "attack_paths": nonNil(paths), "objects": len(docs)})
	} else {
		c.printFindings(found, nil)
		fmt.Fprintf(c.stdout, "\n%d findings in %d resources.\n", len(found), len(docs))
		if len(paths) > 0 {
			fmt.Fprintf(c.stdout, "\n%d attack paths from the internet:\n", len(paths))
			for _, p := range paths {
				fmt.Fprintf(c.stdout, "  %s\n", strings.Join(p, " -> "))
			}
		}
	}
	locked := c.locked()
	n := 0
	for _, f := range found {
		if locked[f.RuleID] {
			n++
		}
	}
	if n > 0 {
		fmt.Fprintf(c.stderr, "\nREGRESSION: %d findings of locked rules came back.\n", n)
		return exitRegression, nil
	}
	return failOn(found, o.str("fail-on")), nil
}

func sources(fs []rules.Finding) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f.Source] = true
	}
	return m
}

func cmdFix(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"in-place"}, strs: map[string]string{"out": "securenetes-fixed"},
		short: map[string]string{"-o": "--out"}, minPos: 1, usage: "securenetes fix PATH... [-o OUT] [--in-place]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("fix"); err != nil {
		return 0, err
	}
	docs, err := c.loadDocs(o.pos)
	if err != nil {
		return 0, err
	}
	fixed, rep := heal.Fix(docs)
	out := o.str("out")
	var written []string
	if o.b["in-place"] {
		written, err = heal.WriteInPlace(fixed, sources(rep.Fixed))
		for _, p := range written {
			fmt.Fprintf(c.stdout, "fixed in place %s\n", p)
		}
	} else {
		written, err = k8s.WriteBySource(fixed, out)
		for _, p := range written {
			fmt.Fprintf(c.stdout, "wrote %s\n", p)
		}
	}
	if err != nil {
		return 0, err
	}
	// regression guard: rules this fix closed completely are locked; `scan --lock` exits 3 if one comes back
	lockPath := filepath.Join(out, heal.LockFile)
	if err := os.MkdirAll(out, 0o755); err != nil {
		return 0, err
	}
	closed := heal.Lockable(rules.Scan(docs, nil), rules.Scan(fixed, nil))
	if err := heal.SaveLock(closed, lockPath); err != nil {
		return 0, err
	}
	fmt.Fprintf(c.stdout, "wrote %s (regression lock: `securenetes --lock %s scan ...` exits 3 if a fixed hole comes back)\n",
		lockPath, lockPath)
	fmt.Fprintf(c.stdout, "\nfixed and verified: %d   fix failed: %d   needs manual work: %d\n", len(rep.Fixed),
		len(rep.Failed), len(rep.Manual))
	if len(rep.Manual) > 0 {
		fmt.Fprintln(c.stdout, "\nManual fixes (solution first):")
		c.printFindings(rep.Manual, nil)
	}
	if len(rep.Failed) > 0 {
		return exitFail, nil
	}
	return exitOK, nil
}

func cmdSwitch(c *ctx, args []string) (int, error) {
	o, err := parse(spec{strs: map[string]string{"fail-on": ""}, choice: levelChoice, minPos: 2,
		usage: "securenetes switch OLD NEW [--fail-on LEVEL]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("switch"); err != nil {
		return 0, err
	}
	od, err := c.loadDocs(o.pos[:1])
	if err != nil {
		return 0, err
	}
	nd, err := c.loadDocs(o.pos[1:2])
	if err != nil {
		return 0, err
	}
	rep := heal.Compare(rules.Scan(od, nil), rules.Scan(nd, nil), c.locked())
	fmt.Fprintf(c.stdout, "switch: %d new holes, %d closed, %d unchanged\n", len(rep.New), len(rep.Resolved), len(rep.Unchanged))
	if len(rep.New) > 0 {
		fmt.Fprintln(c.stdout, "\nNew holes (solution first):")
		c.printFindings(rep.New, nil)
	}
	if len(rep.Regressions) > 0 {
		fmt.Fprintln(c.stdout, "\nREGRESSION: locked rules fired again:")
		c.printFindings(rep.Regressions, nil)
		return exitRegression, nil
	}
	return failOn(rep.New, o.str("fail-on")), nil
}

func cmdLock(c *ctx, args []string) (int, error) {
	o, err := parse(spec{minPos: 2, usage: "securenetes lock BEFORE AFTER"}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("lock"); err != nil {
		return 0, err
	}
	bd, err := c.loadDocs(o.pos[:1])
	if err != nil {
		return 0, err
	}
	ad, err := c.loadDocs(o.pos[1:2])
	if err != nil {
		return 0, err
	}
	set := heal.Lockable(rules.Scan(bd, nil), rules.Scan(ad, nil))
	for r := range c.locked() {
		set[r] = true
	}
	if err := heal.SaveLock(set, c.lock); err != nil {
		return 0, err
	}
	var ids []string
	for r := range set {
		ids = append(ids, r)
	}
	sort.Strings(ids)
	list := strings.Join(ids, ", ")
	if list == "" {
		list = "none"
	}
	fmt.Fprintf(c.stdout, "locked %d rules in %s: %s\n", len(ids), c.lock, list)
	return exitOK, nil
}

func cmdViz(c *ctx, args []string) (int, error) {
	o, err := parse(spec{strs: map[string]string{"out": "securenetes-report.html"}, short: map[string]string{"-o": "--out"},
		minPos: 1, usage: "securenetes viz PATH... [-o FILE]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("viz"); err != nil {
		return 0, err
	}
	docs, err := c.loadDocs(o.pos)
	if err != nil {
		return 0, err
	}
	g := graph.Build(docs)
	if err := os.WriteFile(o.str("out"), []byte(visualize.Render(g, rules.Scan(docs, nil), graph.AttackPaths(g, 50))), 0o644); err != nil {
		return 0, err
	}
	fmt.Fprintf(c.stdout, "wrote %s\n", o.str("out"))
	return exitOK, nil
}

func cmdGate(c *ctx, args []string) (int, error) {
	o, err := parse(spec{strs: map[string]string{"port": "8443", "cert": "", "key": "", "block-level": "high"},
		choice: map[string][]string{"block-level": levels}}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("gate"); err != nil {
		return 0, err
	}
	var port int
	if _, err := fmt.Sscanf(o.str("port"), "%d", &port); err != nil || port < 1 || port > 65535 {
		return 0, usageErr("--port must be 1..65535")
	}
	if (o.str("cert") == "") != (o.str("key") == "") {
		return 0, usageErr("give both --cert and --key (HTTPS), or neither (plain HTTP, local testing only)")
	}
	scheme := "https"
	if o.str("cert") == "" {
		scheme = "http"
		fmt.Fprintln(c.stderr, "warning: plain HTTP; Kubernetes only calls webhooks over HTTPS (pass --cert and --key).")
	}
	fmt.Fprintf(c.stderr, "Securenetes gate on %s://0.0.0.0:%d (block at %s and above, %d locked rules)\n", scheme, port,
		o.str("block-level"), len(c.locked()))
	ent := c.ent
	h := gate.Handler(o.str("block-level"), c.locked(), ent.StillValid)
	if err := gate.Serve(fmt.Sprintf(":%d", port), o.str("cert"), o.str("key"), h); err != nil {
		return 0, err
	}
	return exitOK, nil
}

func writePipeline(p cicd.Pipeline, dest string) error {
	b, err := cicd.Dump(p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dest, b, 0o644)
}

func cmdCICD(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json", "fix", "in-place"}, strs: map[string]string{"fail-on": "", "out": "securenetes-fixed-ci"},
		choice: levelChoice, short: map[string]string{"-o": "--out"}, minPos: 1,
		usage: "securenetes cicd PATH... [--json] [--fail-on LEVEL] [--fix [-o OUT | --in-place]]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("scan"); err != nil {
		return 0, err
	}
	pipes := cicd.Load(o.pos, c.stderr)
	if o.b["fix"] {
		if err := c.ent.Require("fix"); err != nil {
			return 0, err
		}
		fixed, closed, after := cicd.Fix(pipes)
		changed := sources(closed)
		for _, p := range fixed {
			if o.b["in-place"] {
				if changed[p.Path] {
					if err := writePipeline(p, p.Path); err != nil {
						return 0, err
					}
					fmt.Fprintf(c.stdout, "fixed in place %s\n", p.Path)
				}
				continue
			}
			dest := filepath.Join(o.str("out"), filepath.Base(p.Path))
			if strings.Contains(filepath.ToSlash(p.Path), ".github/workflows") {
				dest = filepath.Join(o.str("out"), ".github", "workflows", filepath.Base(p.Path))
			}
			if err := writePipeline(p, dest); err != nil {
				return 0, err
			}
			fmt.Fprintf(c.stdout, "wrote %s\n", dest)
		}
		fmt.Fprintf(c.stdout, "\nfixed and verified: %d   still open (manual): %d\n", len(closed), len(after))
		if len(after) > 0 {
			fmt.Fprintln(c.stdout, "\nManual fixes (solution first):")
			c.printFindings(after, nil)
		}
		return exitOK, nil
	}
	found := cicd.Scan(pipes)
	if o.b["json"] {
		names := []string{}
		for _, p := range pipes {
			names = append(names, p.Path)
		}
		jsonOut(c.stdout, map[string]any{"pipelines": names, "findings": nonNil(found)})
	} else {
		c.printFindings(found, nil)
		fmt.Fprintf(c.stdout, "\n%d findings in %d pipeline files.\n", len(found), len(pipes))
	}
	return failOn(found, o.str("fail-on")), nil
}

func cmdDeps(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json", "fix", "offline"}, strs: map[string]string{"fail-on": ""}, choice: levelChoice,
		minPos: 1, usage: "securenetes deps PATH... [--json] [--fail-on LEVEL] [--fix] [--offline]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("scan"); err != nil {
		return 0, err
	}
	lookup := deps.Lookup(deps.OSV)
	if o.b["offline"] {
		lookup = deps.Offline
	} else {
		freshKEV(c)
	}
	found, pkgs, hits := deps.Scan(o.pos, lookup, c.stderr)
	if o.b["offline"] {
		fmt.Fprintf(c.stderr, "offline: found %d pinned packages; advisories were not checked.\n", len(pkgs))
	}
	if o.b["fix"] {
		if err := c.ent.Require("fix"); err != nil {
			return 0, err
		}
		files, err := deps.FixRequirements(pkgs, hits)
		if err != nil {
			return 0, err
		}
		for _, f := range files {
			fmt.Fprintf(c.stdout, "bumped pins in %s\n", f)
		}
		after, _, _ := deps.Scan(o.pos, func([]deps.Package) (deps.Hits, error) { return hits, nil }, c.stderr)
		fmt.Fprintf(c.stdout, "fixed and verified: %d   still open (manual): %d\n", len(found)-len(after), len(after))
		found = after
	}
	if o.b["json"] {
		jsonOut(c.stdout, map[string]any{"packages": len(pkgs), "findings": nonNil(found)})
	} else {
		c.printFindings(found, nil)
		fmt.Fprintf(c.stdout, "\n%d vulnerable dependencies in %d pinned packages.\n", len(found), len(pkgs))
	}
	return failOn(found, o.str("fail-on")), nil
}

func cmdReport(c *ctx, args []string) (int, error) {
	o, err := parse(spec{lists: []string{"k8s", "cicd", "deps", "hosts", "aws"}, bools: []string{"push", "push-dry-run"},
		strs:   map[string]string{"out": "", "fail-on": "", "source": ""},
		choice: levelChoice, short: map[string]string{"-o": "--out"}}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("scan"); err != nil {
		return 0, err
	}
	if len(o.l["k8s"])+len(o.l["cicd"])+len(o.l["deps"])+len(o.l["hosts"])+len(o.l["aws"]) == 0 {
		return 0, refuse("pass --k8s, --cicd, --deps, --hosts and/or --aws PATH.", "nothing to report on.")
	}
	if len(o.l["deps"]) > 0 { // the advisories are looked up online: so are what attackers use
		freshKEV(c)
	}
	md, found, err := report.Build(report.Options{K8s: o.l["k8s"], CICD: o.l["cicd"], Deps: o.l["deps"],
		Hosts: o.l["hosts"], AWS: o.l["aws"],
		WithPaths: c.ent.Allows("chokepoints"), Warn: c.stderr,
		OnDocs: func(d []k8s.Doc) error { return c.ent.CheckLimit("max_resources", len(d)) }})
	if err != nil {
		return 0, err
	}
	if o.str("out") != "" {
		if err := os.WriteFile(o.str("out"), []byte(md), 0o644); err != nil {
			return 0, err
		}
		fmt.Fprintf(c.stdout, "wrote %s\n", o.str("out"))
	} else {
		fmt.Fprintln(c.stdout, md)
	}
	if o.b["push"] || o.b["push-dry-run"] {
		var all []string
		for _, k := range []string{"k8s", "cicd", "deps", "hosts", "aws"} {
			all = append(all, o.l[k]...)
		}
		rep := buildReport(found, o.l["k8s"], c.locked(), sourceName(o.str("source"), all))
		if len(found) > len(rep.Findings) { // the most severe go first (the report is sorted), and the cut is said
			fmt.Fprintf(c.stderr, "warning: the dashboard takes %d bugs per check; the %d least severe were left out "+
				"(all are in the report above)\n", dash.MaxFindings, len(found)-len(rep.Findings))
		}
		if o.b["push-dry-run"] {
			jsonOut(c.stderr, rep) // exactly what would be sent
		} else {
			pushReport(c, rep)
		}
	}
	locked := c.locked()
	for _, f := range found {
		if locked[f.RuleID] {
			fmt.Fprintln(c.stderr, "REGRESSION: a locked rule came back.")
			return exitRegression, nil
		}
	}
	return failOn(found, o.str("fail-on")), nil
}

func cicdCoverage(asJSON bool, w io.Writer) int {
	rows := cicd.Coverage()
	if asJSON {
		jsonOut(w, rows)
		return 0
	}
	covered := 0
	for _, r := range rows {
		if len(r.Rules) > 0 {
			covered++
		}
	}
	fmt.Fprintf(w, "OWASP Top 10 CI/CD Security Risks: %d/%d risks covered by pipeline rules\n\n", covered, len(rows))
	for _, r := range rows {
		mark, rl := "-- ", strings.Join(r.Rules, ", ")
		if len(r.Rules) > 0 {
			mark = "OK "
		}
		if rl == "" {
			rl = "none"
		}
		gap := ""
		if r.Gap != "" {
			gap = "\n     gap: " + r.Gap
		}
		fmt.Fprintf(w, "%s%s %s\n     rules: %s%s\n", mark, r.Risk, r.Title, rl, gap)
	}
	return 0
}

func cmdKnowledge(c *ctx, args []string) (int, error) {
	o, err := parse(spec{strs: map[string]string{"db": knowledge.DefaultDB}, lists: []string{"scan", "import"}, minPos: 1,
		usage: "securenetes knowledge build [--db FILE] [--scan PATH...] [--import FILE.jsonl...]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if o.pos[0] != "build" {
		return 0, usageErr("the only action is `knowledge build`")
	}
	if err := c.ent.Require("intel"); err != nil {
		return 0, err
	}
	kb, err := knowledge.Open(o.str("db"))
	if err != nil {
		return 0, err
	}
	defer kb.Close()
	n, err := kb.BuildCore()
	if err != nil {
		return 0, err
	}
	if len(o.l["scan"]) > 0 {
		docs, err := c.loadDocs(o.l["scan"])
		if err != nil {
			return 0, err
		}
		m, err := kb.AddFindings(rules.Scan(docs, nil))
		if err != nil {
			return 0, err
		}
		n += m
	}
	for _, f := range o.l["import"] {
		m, err := kb.ImportJSONL(f)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", f, err)
		}
		n += m
	}
	st := kb.Stats()
	var keys []string
	for k := range st {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("'%s': %d", k, st[k]))
	}
	fmt.Fprintf(c.stdout, "knowledge index %s: %d items written; now holds {%s}\n", o.str("db"), n, strings.Join(parts, ", "))
	return exitOK, nil
}

func cmdAsk(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json"}, strs: map[string]string{"db": knowledge.DefaultDB}, minPos: 1,
		usage: `securenetes ask "QUESTION" [--json] [--db FILE]`}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("intel"); err != nil {
		return 0, err
	}
	if !exists(o.str("db")) {
		return 0, refuse("run `securenetes knowledge build --scan k8s/` first.", "no knowledge index yet.")
	}
	if err := c.ent.AskQuota(); err != nil {
		return 0, err
	}
	kb, err := knowledge.Open(o.str("db"))
	if err != nil {
		return 0, err
	}
	defer kb.Close()
	ans, err := kb.Answer(strings.Join(o.pos, " "))
	if err != nil {
		return 0, err
	}
	if o.b["json"] {
		jsonOut(c.stdout, ans)
		return exitOK, nil
	}
	if len(ans.Fixes) == 0 {
		fmt.Fprintln(c.stdout, "No match in the index. Try other words (rule id, tool name, attack name).")
		return exitOK, nil
	}
	fmt.Fprintln(c.stdout, "SOLUTION:")
	for i, f := range ans.Fixes {
		if i == 6 {
			break
		}
		flags := "manual"
		if f.AutoFix {
			flags = "auto-fix"
		}
		if f.OpenInYourInfra {
			flags = "OPEN IN YOUR INFRA, " + flags
		}
		fmt.Fprintf(c.stdout, "  %s (%s): %s\n", f.Rule, flags, f.Solution)
	}
	if len(ans.Techniques) > 0 {
		fmt.Fprintf(c.stdout, "\nattack techniques: %s\n", strings.Join(ans.Techniques, ", "))
	}
	if len(ans.Tools) > 0 {
		t := ans.Tools
		if len(t) > 8 {
			t = t[:8]
		}
		fmt.Fprintf(c.stdout, "tools that do this: %s\n", strings.Join(t, ", "))
	}
	if len(ans.Findings) > 0 {
		f := ans.Findings
		if len(f) > 5 {
			f = f[:5]
		}
		fmt.Fprintf(c.stdout, "seen in your infra: %s\n", strings.Join(f, "; "))
	}
	fmt.Fprintf(c.stdout, "sources: %s\n", strings.Join(ans.Sources, ", "))
	return exitOK, nil
}

func cmdMirror(c *ctx, args []string) (int, error) {
	o, err := parse(spec{strs: map[string]string{"out": "securenetes-mirror"}, short: map[string]string{"-o": "--out"},
		minPos: 1, usage: "securenetes mirror PATH... [-o OUT]"}, args, nil)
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
	safe, where := mirror.Canary(docs, seed())
	written, err := k8s.WriteBySource(safe, o.str("out"))
	if err != nil {
		return 0, err
	}
	for _, p := range written {
		fmt.Fprintf(c.stdout, "wrote %s\n", p)
	}
	raw, _ := json.MarshalIndent(where, "", "  ")
	mp := filepath.Join(o.str("out"), "canaries.json")
	if err := os.WriteFile(mp, raw, 0o600); err != nil {
		return 0, err
	}
	fmt.Fprintf(c.stdout, "\n%d credential values replaced by canaries (map in %s).\n", len(where), mp)
	fmt.Fprintln(c.stdout, "Deploy this folder to the twin only. No real credential value is in it.")
	return exitOK, nil
}

func cmdVerify(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json"}, strs: map[string]string{"twin-context": ""}, minPos: 1,
		usage: "securenetes verify PATH... [--twin-context CTX] [--json]"}, args, nil)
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
	fixed, rep := heal.Fix(docs)
	paths := graph.AttackPaths(graph.Build(docs), 50)
	var twin mirror.Twin
	if ctxName := o.str("twin-context"); ctxName != "" {
		t, err := mirror.NewTwin(ctxName)
		if err != nil {
			return 0, refuse("install kubectl and pass the twin cluster's context (tools/mirror-plane.sh start gives one: sn-mirror).",
				err.Error())
		}
		if ok, msg := t.Prepare(docs, "restricted"); !ok {
			return 0, refuse(fmt.Sprintf("check that the twin is up (kubectl --context %s get ns).", ctxName),
				"could not prepare namespaces in the twin: "+tailStr(msg, 300))
		}
		twin = t
	}
	var first []string
	if len(paths) > 0 {
		first = paths[0]
	}
	v := mirror.VerifyHeal(docs, fixed, first, seed(), twin, nil, len(rep.Failed) == 0)
	if o.b["json"] {
		jsonOut(c.stdout, v)
	} else {
		word := "HOLD"
		if v.Ship {
			word = "SHIP"
		}
		fmt.Fprintf(c.stdout, "%s: proof=%s  T0=%s  T1=%s  exploit_retest=%s  health=%s\n", word, v.Proof, v.T0Static,
			v.T1DryRun, v.ExploitRetest, v.Health)
		for _, n := range v.Notes {
			fmt.Fprintf(c.stdout, "  note: %s\n", n)
		}
	}
	if v.Ship {
		return exitOK, nil
	}
	return exitFail, nil
}

func tailStr(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

func cmdLicense(c *ctx, args []string, licFlag string) (int, error) {
	o, err := parse(spec{strs: map[string]string{"server": "", "api-key-file": "", "out": ""}, minPos: 1,
		usage: "securenetes license status | login | pull [--server URL] [--api-key-file F] [--out F] | activate TOKEN"}, args, nil)
	if err != nil {
		return 0, err
	}
	switch o.pos[0] {
	case "activate":
		if len(o.pos) < 2 {
			return 0, usageErr("give the licence token or a file holding it")
		}
		token := o.pos[1]
		if !strings.HasPrefix(token, "SN1.") {
			b, err := os.ReadFile(token)
			if err != nil {
				return 0, err
			}
			token = string(b)
		}
		p, err := license.SaveToken(token, "")
		if err != nil {
			fmt.Fprintf(c.stderr, "SOLUTION: copy the full licence again from your Securenetes account.\n    problem:  %v\n", err)
			return exitNotEntitled, nil
		}
		fmt.Fprintf(c.stdout, "licence saved to %s\n", p)
		c.ent = license.Load(p) // read back what was saved
		return licenseStatus(c), nil
	case "pull":
		return licensePull(c, o)
	case "login":
		return licenseLogin(c, o)
	case "status":
		c.ent = license.Load(licFlag)
		return licenseStatus(c), nil
	}
	return 0, usageErr("license action must be status, login, pull or activate")
}

func licenseStatus(c *ctx) int {
	e := c.ent
	head := "plan:     " + e.Plan
	if e.Paid() {
		who := e.TenantName
		if who == "" {
			who = e.Tenant
		}
		head += "   (tenant " + who + ")"
	}
	fmt.Fprintln(c.stdout, head)
	if e.Paid() {
		fmt.Fprintf(c.stdout, "expires:  %s\n", time.Unix(e.ExpiresAt, 0).UTC().Format("2006-01-02 15:04 UTC"))
	}
	fmt.Fprintf(c.stdout, "features: %s\n", strings.Join(e.FeatureList(), ", "))
	var keys []string
	for k := range e.Limits {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var lim []string
	for _, k := range keys {
		v := fmt.Sprint(e.Limits[k])
		if e.Limits[k] == 0 {
			v = "unlimited"
		}
		lim = append(lim, k+"="+v)
	}
	fmt.Fprintf(c.stdout, "limits:   %s\n", strings.Join(lim, ", "))
	if e.Problem != "" {
		fmt.Fprintf(c.stdout, "note:     using Free because %s\n", e.Problem)
	}
	if license.Key() != "" {
		fmt.Fprintln(c.stdout, "key:      company key on this machine (`securenetes license pull` renews the licence)")
	} else {
		fmt.Fprintln(c.stdout, "key:      none (`securenetes license login` keeps one here; free at "+plans.PayURL()+")")
	}
	if e.Paid() && time.Until(time.Unix(e.ExpiresAt, 0)) <= time.Duration(plans.RenewReminderDays)*24*time.Hour {
		fmt.Fprintf(c.stdout, "SOLUTION: run `securenetes license pull` now; if the plan's days are ending, renew at %s "+
			"(the same key gets the new days).\n", plans.PayURL())
	}
	return exitOK
}

// keyStatus is the billing server's view of a company key (KeyStatus in the Enterprise server).
type keyStatus struct {
	Plan          string `json:"plan"`
	State         string `json:"state"`
	ExpiresAt     int64  `json:"expires_at"`
	DaysRemaining int    `json:"days_remaining"`
	RenewSoon     bool   `json:"renew_soon"`
	Message       string `json:"message"`
}

// stdin is where `license login` reads the key (a variable so tests can feed it).
var stdin io.Reader = os.Stdin

// licenseLogin keeps the company key on this machine (read from stdin, never from the command line, where the
// shell history and the process list would show it) and pulls the licence with it. From then on `license pull`
// renews by itself, and paying more days on the same key needs nothing on this machine.
func licenseLogin(c *ctx, o opts) (int, error) {
	return licenseLoginFrom(c, o, bufio.NewReader(io.LimitReader(stdin, 4096)))
}

// licenseLoginFrom reads the company key from in (`ai connect` shares its reader with the choices before it).
func licenseLoginFrom(c *ctx, o opts, in *bufio.Reader) (int, error) {
	fmt.Fprint(c.stderr, "Paste your company key (snk_...) and press Enter (it is not shown): ")
	line, err := readSecret(in)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	fmt.Fprintln(c.stderr)
	p, err := license.SaveKey(line)
	if err != nil {
		fmt.Fprintf(c.stderr, "SOLUTION: copy the whole key from where you saved it (it starts with snk_); lost it? "+
			"get a new one at %s.\n    problem:  %v\n", plans.PayURL(), err)
		return exitNotEntitled, nil
	}
	fmt.Fprintf(c.stdout, "company key saved to %s (only you can read it)\n", p)
	return licensePull(c, o)
}

func licensePull(c *ctx, o opts) (int, error) {
	server := strings.TrimRight(o.str("server"), "/")
	if server == "" {
		server = strings.TrimRight(os.Getenv("SECURENETES_BILLING_URL"), "/")
	}
	if server == "" {
		server = plans.BillingURL()
	}
	key := license.Key()
	if f := o.str("api-key-file"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return 0, err
		}
		key = strings.TrimSpace(string(b))
	}
	fail := func(sol, prob string) (int, error) {
		fmt.Fprintf(c.stderr, "SOLUTION: %s\n    problem:  %s\n", sol, prob)
		return exitNotEntitled, nil
	}
	if key == "" {
		return fail("run `securenetes license login` and paste your company key (in CI: set SECURENETES_API_KEY). "+
			"No key yet? get one, free, at "+plans.PayURL()+".", "no company key on this machine.")
	}
	if !strings.HasPrefix(server, "https://") && !strings.HasPrefix(server, "http://127.0.0.1") {
		return fail("use the https:// billing URL.", "refusing to send the API key over plain HTTP.")
	}
	req, err := http.NewRequest(http.MethodGet, server+"/v1/license", nil)
	if err != nil {
		return fail("check the billing URL.", err.Error())
	}
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return fail("check your connection and the billing URL, then run it again.", err.Error())
	}
	defer resp.Body.Close()
	var body struct {
		License string    `json:"license"`
		Status  keyStatus `json:"status"`
		Error   string    `json:"error"`
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
	_ = json.Unmarshal(raw, &body)
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return fail("check the key (copy it again) or run `securenetes license login`; a rotated key stops at once.",
			"the billing server does not know this key.")
	case resp.StatusCode == http.StatusPaymentRequired && plans.OpenAccess:
		fmt.Fprintln(c.stdout, "SOLUTION: nothing to pull: Securenetes is free for everyone right now, and every feature "+
			"already works on this machine without a licence.")
		return exitOK, nil
	case resp.StatusCode == http.StatusPaymentRequired:
		return fail("this key works on Free; buy or renew at "+plans.PayURL()+" and the same key gets the days.",
			body.Error)
	case resp.StatusCode != http.StatusOK || body.License == "":
		return fail("try again in a minute; if it stays, check the billing URL.",
			fmt.Sprintf("billing server answered HTTP %d without a licence", resp.StatusCode))
	}
	if _, err := license.Verify(body.License, time.Now(), nil); err != nil {
		return fail("update Securenetes; the server's signing key is newer than this build.", err.Error())
	}
	p, err := license.SaveToken(body.License, o.str("out"))
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(c.stdout, "licence saved to %s\n", p)
	if st := body.Status; st.ExpiresAt > 0 {
		fmt.Fprintf(c.stdout, "plan:     %s, %d days left, until %s (renewing adds days to this same key)\n", st.Plan,
			st.DaysRemaining, time.Unix(st.ExpiresAt, 0).In(time.FixedZone("IST", 19800)).Format("2 Jan 2006 15:04 IST"))
		if st.RenewSoon {
			fmt.Fprintf(c.stdout, "SOLUTION: renew at %s to keep the guard on; %s\n", plans.PayURL(), st.Message)
		}
	}
	return exitOK, nil
}
