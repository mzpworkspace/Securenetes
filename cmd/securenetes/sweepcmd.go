package main

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/prove"
	"github.com/mzpworkspace/securenetes/internal/rules"
	"github.com/mzpworkspace/securenetes/internal/scanners"
	"github.com/mzpworkspace/securenetes/pkg/dash"
)

// webApp is a company app to rebuild in the mirror for the web scanners.
type webApp struct {
	Name, Image string
	Port        int
}

// appsFrom finds the company's web workloads in its Kubernetes files: a pod spec with an image and a container
// port, not a database.
func appsFrom(paths []string) []webApp {
	var out []webApp
	seen := map[string]bool{}
	for _, d := range k8s.Load(paths, io.Discard) {
		spec := d.PodSpec()
		if spec == nil || rules.DBEngine(d) != "" {
			continue
		}
		for _, c := range k8s.Containers(spec) {
			img := k8s.Str(c["image"])
			ports, _ := c["ports"].([]any)
			if img == "" || len(ports) == 0 {
				continue
			}
			p, _ := ports[0].(map[string]any)
			n, err := strconv.Atoi(fmt.Sprint(p["containerPort"]))
			if err != nil || n < 1 || n > 65535 || seen[img] {
				continue
			}
			seen[img] = true
			out = append(out, webApp{Name: d.Ref(), Image: img, Port: n})
		}
	}
	return out
}

// parseApp reads IMAGE[=PORT]; the port defaults to 80 ("=" because ":" already separates an image's tag).
func parseApp(s string) (webApp, error) {
	img, port := s, 80
	if i := strings.LastIndexByte(s, '='); i >= 0 {
		n, err := strconv.Atoi(s[i+1:])
		if err != nil || n < 1 || n > 65535 {
			return webApp{}, fmt.Errorf("%q is not a port", s[i+1:])
		}
		img, port = s[:i], n
	}
	if img == "" || strings.ContainsAny(img, " \t\n=") || strings.HasPrefix(img, "-") {
		return webApp{}, fmt.Errorf("%q is not an image", img)
	}
	return webApp{Name: img, Image: img, Port: port}, nil
}

func cacheDir() string {
	if d := os.Getenv("XDG_CACHE_HOME"); d != "" {
		return filepath.Join(d, "securenetes", "scanner-assets")
	}
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, ".cache", "securenetes", "scanner-assets")
	}
	return filepath.Join(os.TempDir(), "securenetes-scanner-assets")
}

func mins(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	return fmt.Sprintf("%d min", int(d.Round(time.Minute).Minutes()))
}

// cmdSweep runs the open-source scanners of a mode one after another: normal up to 15 minutes, deep up to an
// hour, ultra up to six. Web scanners attack the company's apps rebuilt in the mirror, never the real ones.
func cmdSweep(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"plan", "push", "push-dry-run", "json", "no-apps", "no-heal"}, lists: []string{"app", "only"},
		strs:   map[string]string{"mode": "normal", "source": "", "out": "", "docker": "", "parallel": "auto", "heal-out": "securenetes-web-heal"},
		choice: map[string][]string{"mode": {"normal", "deep", "ultra"}}, short: map[string]string{"-o": "--out"},
		minPos: 1, usage: "securenetes sweep PATH... [--mode normal|deep|ultra] [--app IMAGE[=PORT]]... [--only NAME...] [--parallel auto|N] [--heal-out DIR|--no-heal] [--plan] [--push|--push-dry-run]"},
		args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("scan"); err != nil {
		return 0, err
	}
	mode, _ := scanners.ParseMode(o.str("mode"))
	cat, err := scanners.Load()
	if err != nil {
		return 0, refuse("fix the scanner catalog entry named below, or remove it from $SECURENETES_SCANNERS.", err.Error())
	}
	for _, p := range o.pos {
		if st, err := os.Stat(p); err != nil || !st.IsDir() {
			return 0, refuse("pass the folder of the repo to check.", p+" is not a folder")
		}
	}
	var apps []webApp
	if !o.b["no-apps"] {
		apps = appsFrom(o.pos)
	}
	for _, a := range o.l["app"] {
		w, err := parseApp(a)
		if err != nil {
			return 0, usageErr("--app " + a + ": " + err.Error())
		}
		apps = append(apps, w)
	}
	if len(apps) > 0 {
		if err := c.ent.Require("mirror"); err != nil {
			return 0, err
		}
	}
	plan := scanners.Plan{Mode: mode, Src: o.pos, Cache: cacheDir(), HostNet: os.Getenv("SN_SCANNER_HOSTNET") == "1",
		Log: c.stderr, Only: o.l["only"]}
	if !o.b["no-heal"] && c.ent.Allows("fix") {
		plan.HealDir = o.str("heal-out")
	}
	par, err := parallelFlag(o.str("parallel"))
	if err != nil {
		return 0, err
	}
	plan.Parallel = par
	for _, n := range plan.Only {
		known := false
		for _, s := range cat.For(mode) {
			known = known || s.Name == n
		}
		if !known {
			return 0, usageErr(fmt.Sprintf("--only %s: no scanner of that name runs in %s mode (see --plan)", n, mode))
		}
	}
	for i, a := range apps {
		plan.Apps = append(plan.Apps, scanners.App{Name: a.Name, URL: fmt.Sprintf("http://app-%d:%d", i+1, a.Port)})
	}
	jobs, est := cat.Jobs(plan)
	fmt.Fprintf(c.stderr, "%s check: %d scanner runs, about %s (at most %s)\n", mode, len(jobs), mins(est), mins(mode.Cap()))
	if o.b["plan"] {
		for _, j := range jobs {
			pool := ""
			if j.Scanner.Rotate {
				pool = " (daily pool)"
			}
			fmt.Fprintf(c.stdout, "%-6s %-14s %-40s about %s, at most %s%s\n", j.Scanner.Mode, j.Scanner.Name, j.Name,
				mins(j.Scanner.EstimateDur()), mins(j.Scanner.Limit()), pool)
		}
		return exitOK, nil
	}
	if len(jobs) == 0 {
		return 0, refuse("pass a repo folder, or an app with --app IMAGE=PORT.", "nothing for the scanners to read")
	}

	res, err := runSweep(c, cat, plan, apps, o.str("docker"))
	if err != nil {
		return 0, err
	}

	md := sweepMarkdown(res)
	if p := o.str("out"); p != "" {
		if err := os.WriteFile(p, []byte(md), 0o644); err != nil {
			return 0, err
		}
	}
	if o.b["json"] {
		b, _ := json.MarshalIndent(map[string]any{"mode": mode.String(), "estimate_seconds": int(res.Estimate.Seconds()),
			"took_seconds": int(res.Took.Seconds()), "runs": res.Runs, "findings": res.Findings}, "", "  ")
		fmt.Fprintln(c.stdout, string(b))
	} else {
		fmt.Fprint(c.stdout, md)
	}
	if o.b["push"] || o.b["push-dry-run"] {
		rep := buildReport(res.Findings, nil, c.locked(), sourceName(o.str("source"), o.pos))
		rep.Mode, rep.EstimateSeconds, rep.TookSeconds = mode.String(), int(res.Estimate.Seconds()), int(res.Took.Seconds())
		if len(res.Findings) > len(rep.Findings) {
			fmt.Fprintf(c.stderr, "warning: the dashboard takes %d bugs per check; the %d least severe were left out "+
				"(all are in the report)\n", dash.MaxFindings, len(res.Findings)-len(rep.Findings))
		}
		if o.b["push-dry-run"] {
			jsonOut(c.stderr, rep) // exactly what would be sent
		} else {
			pushReport(c, rep)
		}
	}
	for _, f := range res.Findings {
		if f.Severity == "critical" || f.Severity == "high" {
			return exitFailOn, nil
		}
	}
	return exitOK, nil
}

// parallelFlag reads --parallel: auto (the default: as many scanners at once as the Docker host holds) or 1 to
// scanners.MaxParallel. Auto is 0.
func parallelFlag(s string) (int, error) {
	if s == "auto" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > scanners.MaxParallel {
		return 0, usageErr(fmt.Sprintf("--parallel takes auto or 1 to %d (scanners at once)", scanners.MaxParallel))
	}
	return n, nil
}

// runSweep rebuilds the apps in a fresh mirror (its internal network has no way out) and runs the plan's scanners.
func runSweep(c *ctx, cat *scanners.Catalog, plan scanners.Plan, apps []webApp, docker string) (*scanners.Result, error) {
	start := time.Now()
	m, err := prove.New(docker)
	if err != nil || !m.Available() {
		return nil, refuse("start Docker (or pass --docker \"sudo docker\"): every scanner runs in its own pinned container.",
			"docker is not available")
	}
	plan.Docker = m.Command()
	freshKEV(c) // the scanners' CVE leads: which of them attackers use decides what is proved and shown first
	// --parallel auto: as many as this Docker host holds
	if plan.Parallel == 0 {
		n, mem, cpus := scanners.AutoParallel(plan.Docker)
		if mem == 0 {
			fmt.Fprintf(c.stderr, "--parallel auto: Docker did not say this host's memory and CPUs, so 1 scanner runs at a "+
				"time; pass --parallel N to choose\n")
		} else {
			fmt.Fprintf(c.stderr, "--parallel auto: %d scanners at once (this Docker host: %.1f GiB, %d CPUs, %d GiB per scanner)\n",
				n, float64(mem)/(1<<30), cpus, scanners.ScannerMemory>>30)
		}
		plan.Parallel = n
	} else if fit, mem := scanners.FitParallel(plan.Docker, plan.Parallel); fit < plan.Parallel {
		fmt.Fprintf(c.stderr, "--parallel %d: this Docker host has %.1f GiB of memory and each scanner may use %d GiB, so %d run "+
			"at once (more would starve each other and crash); a bigger host runs more\n", plan.Parallel, float64(mem)/(1<<30),
			scanners.ScannerMemory>>30, fit)
		plan.Parallel = fit
	}
	work, err := os.MkdirTemp("", "securenetes-sweep-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	plan.Work = work
	plan.Apps, plan.Net = nil, ""
	if len(apps) > 0 {
		if err := m.Open(); err != nil {
			return nil, refuse("check that Docker can create networks.", err.Error())
		}
		defer m.Close()
		plan.Net = m.Net
		// every app's mirror copy holds a canary only it has: a file or command lead is proven when it prints it
		pr := &scanners.Prover{Docker: m.Command(), Net: m.Net, Canary: "sn-canary-" + randToken(), CanaryPath: "/etc/sn-canary",
			Sqlmap: scanners.ProofSqlmap}
		for i, a := range apps {
			alias := fmt.Sprintf("app-%d", i+1)
			u, err := m.StartApp(alias, a.Image, a.Port)
			if err != nil {
				fmt.Fprintf(c.stderr, "mirror: %s left out: %v\n", a.Name, err)
				continue
			}
			if err := m.Plant(alias, pr.CanaryPath, pr.Canary); err != nil {
				fmt.Fprintf(c.stderr, "mirror: %s: %v (its leads stay leads)\n", a.Name, err)
			}
			plan.Apps = append(plan.Apps, scanners.App{Name: a.Name, URL: u})
		}
		plan.Prover = pr
	}
	res, err := cat.Execute(context.Background(), plan)
	if err != nil {
		return nil, refuse("check the app list.", err.Error())
	}
	res.Took = time.Since(start) - res.HealTook // the check: rebuilding the apps in the mirror included, the heal not
	rules.MarkExploited(res.Findings)           // what attackers do with each lead's CVE (CISA KEV, FIRST EPSS) puts it first
	rules.SortByPriority(res.Findings)
	return res, nil
}

func randToken() string {
	b := make([]byte, 8)
	_, _ = crand.Read(b)
	return hex.EncodeToString(b)
}

// sweepMarkdown is the report: solution first, then what each scanner did, then every lead.
// distinctProven returns one finding per hole the mirror proved, and how many scanner reports it proved in all.
// Several scanners can report one hole; the mirror proves it once (one app, method, path, parameter, kind), so its
// evidence, attack request included, is the same for each of them: it counts once.
func distinctProven(fs []rules.Finding) ([]rules.Finding, int) {
	var out []rules.Finding
	seen, reports := map[string]bool{}, 0
	for _, f := range fs {
		ev, ok := strings.CutPrefix(f.Detail, scanners.ProvenPrefix)
		if !ok {
			continue
		}
		reports++
		ev, _, _ = strings.Cut(ev, " (reported by ")
		if !seen[ev] {
			seen[ev] = true
			out = append(out, f)
		}
	}
	return out, reports
}

// scannerReports is how many scanner reports the proven holes stand for: each hole names every scanner that
// reported it ("(reported by a, b)"), since one finding stands for the hole whichever scanners saw it.
func scannerReports(holes []rules.Finding) int {
	n := 0
	for _, f := range holes {
		_, by, ok := strings.Cut(f.Detail, " (reported by ")
		if !ok {
			n++
			continue
		}
		by = strings.TrimSuffix(by, ")")
		n += len(strings.Split(by, ", "))
	}
	return n
}

// healMarkdown says what the virtual patch of each app did on the mirror.
func healMarkdown(r *scanners.Result) string {
	if len(r.Heals) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n### Healed on the mirror (%s)\n\n", mins(r.HealTook))
	for _, w := range r.Heals {
		closed := 0
		for _, h := range w.Holes {
			if h.Closed {
				closed++
			}
		}
		verdict := "**PASSED**: ship it"
		if !w.Passed {
			verdict = "**NOT PROVEN**: do not apply"
		}
		fmt.Fprintf(&b, "- %s: virtual patch %s. Securenetes's own attack failed through it on %d of %d proven holes; %d of the "+
			"app's %d own requests answered the same with it as without it.", w.Name, verdict, closed, len(w.Holes), w.Checked-len(w.Broken), w.Checked)
		if w.Dir != "" {
			fmt.Fprintf(&b, " Files: `%s`.", w.Dir)
		}
		b.WriteString("\n")
		for _, h := range w.Holes {
			if !h.Closed {
				fmt.Fprintf(&b, "  - still open: %s %s (%s): %s\n", h.Lead.Kind, h.Lead.Path, h.Lead.Param, h.Note)
			}
		}
		for _, x := range w.Broken {
			fmt.Fprintf(&b, "  - changed: %s\n", x)
		}
		if w.Note != "" {
			fmt.Fprintf(&b, "  - %s\n", w.Note)
		}
	}
	return b.String()
}

func sweepMarkdown(r *scanners.Result) string {
	var b strings.Builder
	count := map[string]int{}
	for _, f := range r.Findings {
		count[f.Severity]++
	}
	failed, skipped := 0, 0
	for _, run := range r.Runs {
		switch run.Status {
		case "failed":
			failed++
		case "skipped":
			if strings.HasPrefix(run.Note, "no time left") {
				skipped++
			}
		}
	}
	var passed []scanners.WebHeal
	for _, w := range r.Heals {
		if w.Passed {
			passed = append(passed, w)
		}
	}
	switch {
	case len(passed) > 0:
		var where []string
		for _, w := range passed {
			where = append(where, filepath.Join(w.Dir, "APPLY.md"))
		}
		fmt.Fprintf(&b, "SOLUTION: put the virtual patch in front of the real app now (%s): on the mirror it stopped every "+
			"proven attack and changed nothing the app does. Then fix the code: each lead below names its fix.\n\n", strings.Join(where, ", "))
	case count["critical"]+count["high"] > 0:
		fmt.Fprintf(&b, "SOLUTION: fix the %d critical and %d high leads below first (each names its fix), then run the check again.\n\n",
			count["critical"], count["high"])
	case len(r.Findings) > 0:
		fmt.Fprintf(&b, "SOLUTION: no critical or high leads; fix the %d medium and lower ones below when you can.\n\n", len(r.Findings))
	default:
		b.WriteString("SOLUTION: nothing to fix: no scanner reported a lead.\n\n")
	}
	fmt.Fprintf(&b, "## Securenetes %s check: took %s (estimate %s, at most %s)\n\n", r.Mode, mins(r.Took), mins(r.Estimate), mins(r.Mode.Cap()))
	holes, proven := distinctProven(r.Findings)
	fmt.Fprintf(&b, "%d critical, %d high, %d medium, %d low, %d info. **%d distinct holes proven on the mirror** (%d scanner reports; Securenetes attacked the app's mirror copy again with its own payloads and saw its own canary, marker or answer come back); the rest are leads a scanner reported.\n",
		count["critical"], count["high"], count["medium"], count["low"], count["info"], len(holes), scannerReports(holes))
	if failed+skipped > 0 {
		fmt.Fprintf(&b, "\n%d scanner runs failed and %d did not fit in the time budget: see the table. A scanner that did not run found nothing, it did not clear anything.\n", failed, skipped)
	}
	b.WriteString(healMarkdown(r))
	b.WriteString("\n| Scanner | Mode | Target | Result | Took |\n|---|---|---|---|---|\n")
	for _, run := range r.Runs {
		res := run.Status
		switch run.Status {
		case "done":
			res = fmt.Sprintf("%d leads", run.Leads)
			if run.Crawl {
				res = fmt.Sprintf("mapped %d requests on the app for the scanners after it", run.Mapped)
			}
			if run.Proven > 0 {
				res += fmt.Sprintf(", %d proven", run.Proven)
			}
		case "failed", "skipped":
			res = run.Status + ": " + strings.ReplaceAll(run.Note, "|", "/")
		}
		if run.Egress != "" { // an AI agent: where it went outside the mirror
			res += "; " + strings.ReplaceAll(run.Egress, "|", "/")
		}
		name := run.Scanner
		if run.Round > 1 {
			name += fmt.Sprintf(" (round %d)", run.Round)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", name, run.Mode, strings.ReplaceAll(run.Target, "|", "/"), res, mins(run.Took))
	}
	if len(r.Findings) > 0 {
		esc := strings.NewReplacer("|", "/", "\n", " ")
		title := func(f rules.Finding) string { // a lead whose CVE attackers use says so where it is named
			if w := f.InTheWild(); w != "" {
				if f.Exploited {
					return "**" + esc.Replace(w) + "**: " + esc.Replace(f.Title)
				}
				return esc.Replace(f.Title) + " (" + esc.Replace(w) + ")"
			}
			return esc.Replace(f.Title)
		}
		if proven > 0 {
			b.WriteString("\n### Proven on the mirror\n\n| Severity | Bug | Where | Proof | Fix |\n|---|---|---|---|---|\n")
			for _, f := range r.Findings {
				if ev, ok := strings.CutPrefix(f.Detail, scanners.ProvenPrefix); ok {
					fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", f.Severity, title(f), esc.Replace(f.Resource),
						esc.Replace(ev), esc.Replace(f.Solution))
				}
			}
		}
		if proven < len(r.Findings) { // every finding proven: no empty table of leads
			b.WriteString("\n### Leads\n\n| Severity | Lead | Where | Fix |\n|---|---|---|---|\n")
			for _, f := range r.Findings {
				if !strings.HasPrefix(f.Detail, scanners.ProvenPrefix) {
					fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", f.Severity, title(f), esc.Replace(f.Resource), esc.Replace(f.Solution))
				}
			}
		}
	}
	return b.String()
}

// sweepStage runs the scanners of a mode as one stage of `on`. Web apps join only where the plan has the mirror.
func sweepStage(c *ctx, r *onResult, roots []string, modeName, docker, out string, parallel int) {
	mode, _ := scanners.ParseMode(modeName)
	cat, err := scanners.Load()
	if err != nil {
		r.add("sweep", "failed", "scanner catalog: "+err.Error())
		return
	}
	var apps []webApp
	if c.ent.Allows("mirror") {
		apps = appsFrom(roots)
	}
	plan := scanners.Plan{Mode: mode, Src: roots, Cache: cacheDir(), HostNet: os.Getenv("SN_SCANNER_HOSTNET") == "1",
		Log: c.stderr, Parallel: parallel}
	if c.ent.Allows("fix") && out != "" {
		plan.HealDir = filepath.Join(out, "web-heal")
	}
	res, err := runSweep(c, cat, plan, apps, docker)
	if err != nil {
		r.add("sweep", "failed", err.Error())
		return
	}
	count := map[string]int{}
	for _, f := range res.Findings {
		count[f.Severity]++
	}
	holes, _ := distinctProven(res.Findings)
	var detail []string
	healed := 0
	for _, w := range res.Heals { // the heal leads: it is what to put in front of the real app now
		closed := 0
		for _, h := range w.Holes {
			if h.Closed {
				closed++
			}
		}
		word := "HEALED"
		if !w.Passed {
			word = "NOT HEALED"
		} else {
			healed += closed
		}
		detail = append(detail, fmt.Sprintf("%s %s: virtual patch closed %d of %d proven holes on the mirror, %d of %d of the app's requests "+
			"unchanged (%s)", word, w.Name, closed, len(w.Holes), w.Checked-len(w.Broken), w.Checked, w.Dir))
	}
	for _, f := range holes { // what the mirror proved comes first: it is what to fix first
		ev, _ := strings.CutPrefix(f.Detail, scanners.ProvenPrefix)
		ev, _, _ = strings.Cut(ev, " (reported by ")
		detail = append(detail, fmt.Sprintf("PROVEN %s %s: %s", f.Severity, f.Resource, ev))
	}
	failed := 0
	for _, run := range res.Runs {
		line := fmt.Sprintf("%s on %s: %s", run.Scanner, run.Target, run.Status)
		if run.Round > 1 {
			line = fmt.Sprintf("%s (round %d) on %s: %s", run.Scanner, run.Round, run.Target, run.Status)
		}
		if run.Status == "done" {
			if run.Crawl {
				line += fmt.Sprintf(", mapped %d requests in %s", run.Mapped, mins(run.Took))
			} else {
				line += fmt.Sprintf(", %d leads in %s", run.Leads, mins(run.Took))
			}
		} else {
			line += ": " + run.Note
			if run.Status == "failed" {
				failed++
			}
		}
		detail = append(detail, line)
	}
	status := "done"
	if failed > 0 {
		status = "partial"
	}
	r.add("sweep", status, fmt.Sprintf("%s check in %s (estimate %s, at most %s): %d holes proven on the mirror by "+
		"Securenetes's own attack, %d healed there by a virtual patch; %d critical, %d high, %d medium leads from %d scanner runs",
		mode, mins(res.Took), mins(res.Estimate), mins(mode.Cap()), len(holes), healed, count["critical"], count["high"],
		count["medium"], len(res.Runs)), detail...)
}
