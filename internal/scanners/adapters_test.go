package scanners

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/rules"
)

// shipped returns one entry of the built-in catalog, so a golden test reads its output through the real entry.
func shipped(t *testing.T, name string) *Scanner {
	t.Helper()
	t.Setenv("SECURENETES_SCANNERS", "")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range c.Scanners {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("%s is not in the catalog", name)
	return nil
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "adapters", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Each adapter finds its planted bugs, and nothing on the clean twin.
func TestAdapterGoldens(t *testing.T) {
	th := shipped(t, "trufflehog")
	if th.Format != JSON || th.Network != "none" || th.Domain != "code" || !strings.HasPrefix(th.Licence, "AGPL-3.0") {
		t.Fatalf("trufflehog entry: %+v", th)
	}
	leads, err := parseFields(th.Fields, fixture(t, "trufflehog.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	// the same key found plain and base64-decoded is one place with two sightings
	if len(leads) != 2 || leads[0].ID != "Stripe" || leads[0].Where != "deploy/settings.py:12" || leads[0].Count != 2 ||
		leads[0].Severity != "high" || leads[1].ID != "Postgres" || leads[1].Where != "app/db.go:3" {
		t.Fatalf("trufflehog leads: %+v", leads)
	}
	for _, f := range th.Findings(leads, "repo") {
		for _, s := range []string{f.Title, f.Detail, f.Resource, f.Solution} {
			if strings.Contains(s, "sn-planted-fake-key") {
				t.Fatalf("the key itself reached a finding: %+v", f)
			}
		}
	}
	if leads, err := parseFields(th.Fields, fixture(t, "trufflehog-clean.jsonl")); err != nil || len(leads) != 0 {
		t.Fatalf("clean twin: %v %+v", err, leads)
	}

	nb := shipped(t, "naabu")
	if nb.Target != Network || nb.Format != JSON || nb.Domain != "network" || nb.Licence != "MIT" || nb.Outcome != OutcomePlan {
		t.Fatalf("naabu entry: %+v", nb)
	}
	// recorded from naabu v2.8.0 (the pinned image) scanning a container in an internal docker network
	leads, err = parseFields(nb.Fields, fixture(t, "naabu.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 1 || leads[0].ID != "8080" || leads[0].Where != "sn-a1-web" || leads[0].Severity != "info" {
		t.Fatalf("naabu leads: %+v", leads)
	}
	if leads, err := parseFields(nb.Fields, fixture(t, "naabu-clean.jsonl")); err != nil || len(leads) != 0 {
		t.Fatalf("naabu clean twin: %v %+v", err, leads)
	}

	zz := shipped(t, "zizmor")
	if zz.Format != SARIF || zz.Domain != "cicd" || zz.Network != "none" || zz.Licence != "MIT" {
		t.Fatalf("zizmor entry: %+v", zz)
	}
	leads, err = Parse(zz.Format, fixture(t, "zizmor.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 2 || leads[0].ID != "zizmor/template-injection" || leads[0].Severity != "high" ||
		leads[0].Where != ".github/workflows/pr.yml:21" || leads[1].Severity != "medium" ||
		leads[0].Ref != "https://docs.zizmor.sh/audits/#template-injection" {
		t.Fatalf("zizmor leads: %+v", leads)
	}
	if leads, err := Parse(zz.Format, fixture(t, "zizmor-clean.sarif")); err != nil || len(leads) != 0 {
		t.Fatalf("clean twin: %v %+v", err, leads)
	}
	// it runs only where there is a workflow or an action, not on any YAML
	repo := t.TempDir()
	os.WriteFile(filepath.Join(repo, "deploy.yml"), []byte("a: 1"), 0o644)
	if hasFiles(repo, zz.Files) {
		t.Fatal("ran on a repo with no workflow")
	}
	os.MkdirAll(filepath.Join(repo, ".github", "workflows"), 0o755)
	os.WriteFile(filepath.Join(repo, ".github", "workflows", "ci.yml"), []byte("on: push"), 0o644)
	if !hasFiles(repo, zz.Files) {
		t.Fatal("missed the workflow")
	}
}

// A tool that writes its own JSON plugs in with one YAML entry and no code.
func TestNewToolPlugsInWithYAMLOnly(t *testing.T) {
	dir := t.TempDir()
	entry := `scanners:
  - name: depcheck-x
    mode: normal
    target: repo
    image: example/depcheck:1.0@sha256:` + strings.Repeat("b", 64) + `
    args: [scan, /src, --json, --out, /out/r.json]
    output: r.json
    format: json
    fields:
      records: report.packages.*.vulns
      id: id
      name: summary
      severity: sev
      levels: {CRIT: critical, MOD: medium}
      score: cvss
      file: manifest
      cwe: weakness
      aliases: also
      fix: fixed_in
      ref: link
    network: none
    estimate: 1m
    timeout: 3m
    rule: SCN990
    domain: deps
    techniques: [T1190]
    solution: "Upgrade the package."
    licence: MIT
    outcome: heal
    url: https://example.com/depcheck
  - name: webprobe-x
    mode: deep
    target: web
    image: example/webprobe:2.0@sha256:` + strings.Repeat("c", 64) + `
    args: ["{url}", --json]
    output: "-"
    format: json
    fields: {id: check, name: title, severity: risk, url: at, method: verb, param: field, cwe: cwe}
    estimate: 2m
    timeout: 5m
    rule: SCN991
    domain: web
    techniques: [T1190]
    solution: "Fix the page."
    licence: Apache-2.0
    outcome: heal
    url: https://example.com/webprobe
`
	if err := os.WriteFile(filepath.Join(dir, "extra.yaml"), []byte(entry), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECURENETES_SCANNERS", dir)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	var dep, web *Scanner
	for _, s := range c.Scanners {
		switch s.Name {
		case "depcheck-x":
			dep = s
		case "webprobe-x":
			web = s
		}
	}
	if dep == nil || web == nil {
		t.Fatal("the new entries were not loaded")
	}
	raw := `{"report":{"packages":[
	  {"name":"lodash","vulns":[{"id":"GHSA-jf85-cpcp-j695","summary":"Prototype pollution\nmore","sev":"CRIT","manifest":"/src/web/package-lock.json","weakness":["CWE-1321"],"also":["CVE-2019-10744"],"fixed_in":"upgrade to 4.17.12","link":"https://github.com/advisories/GHSA-jf85-cpcp-j695"}]},
	  {"name":"yaml","vulns":[{"id":"CVE-2017-18342","summary":"Unsafe load","cvss":9.8,"manifest":"api/requirements.txt","weakness":502,"link":"http://insecure.example"},
	                          {"id":"","summary":"a stats record, not a finding"},
	                          {"id":"X-1","summary":"Weird level","sev":"SPICY","manifest":"a.txt"}]}]}}`
	leads, err := parseFields(dep.Fields, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 3 {
		t.Fatalf("leads: %+v", leads)
	}
	l := leads[0]
	if l.ID != "GHSA-jf85-cpcp-j695" || l.Name != "Prototype pollution" || l.Severity != "critical" ||
		l.Where != "web/package-lock.json" || l.CWE != "CWE-1321" || len(l.Aliases) != 1 || l.Aliases[0] != "CVE-2019-10744" ||
		l.Fix != "upgrade to 4.17.12" || l.Ref != "https://github.com/advisories/GHSA-jf85-cpcp-j695" {
		t.Fatalf("first: %+v", l)
	}
	if l := leads[1]; l.Severity != "critical" || l.CWE != "CWE-502" || l.Ref != "" || l.Where != "api/requirements.txt" {
		t.Fatalf("score and a bare CWE number: %+v", l)
	}
	if leads[2].Severity != "info" {
		t.Fatalf("a level the map does not name: %+v", leads[2])
	}
	// web: the CWE gives the kind, so the mirror replays the parameter it names
	wraw := `{"check":"xss-reflect","title":"Reflected XSS","risk":"high","at":"http://app-1:80/search?q=1","verb":"get","field":"q","cwe":"CWE-79"}
{"check":"hdr","title":"Missing header","risk":"low","at":"http://app-1:80/","cwe":"CWE-693"}`
	leads, err = parseFields(web.Fields, []byte(wraw))
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 2 || leads[0].Kind != "xss" || leads[0].Path != "/search" || leads[0].Method != "GET" ||
		leads[0].Param != "q" || leads[1].Kind != "" {
		t.Fatalf("web leads: %+v", leads)
	}
	// a pretty-printed list and objects one after another read the same as JSON lines
	for _, raw := range []string{"[\n {\"check\":\"a\",\"risk\":\"low\",\"at\":\"http://x/\"}\n]", "{\n\"check\":\"a\",\"risk\":\"low\",\"at\":\"http://x/\"\n}\n{\"check\":\"b\",\"risk\":\"low\",\"at\":\"http://x/\"}"} {
		if leads, err := parseFields(web.Fields, []byte(raw)); err != nil || len(leads) == 0 || leads[0].ID != "a" {
			t.Fatalf("%q: %v %+v", raw, err, leads)
		}
	}
	for _, raw := range []string{"not json", `{"check":`, `{"report":{"packages":{"a":1}}}`} {
		f := web.Fields
		if strings.HasPrefix(raw, `{"report"`) {
			f = &FieldMap{Records: "report.packages", ID: "id", File: "f", Severity: "s"}
		}
		if _, err := parseFields(f, []byte(raw)); err == nil {
			t.Fatalf("%q read as a report", raw)
		}
	}
	if _, err := Parse(JSON, []byte("[]")); err == nil {
		t.Fatal("a json report read without its field map")
	}
}

func TestCatalogRefusesBadFieldMaps(t *testing.T) {
	jsonEntry := func() *Scanner {
		s := good()
		s.Format, s.Fields = JSON, &FieldMap{ID: "id", File: "path", Severity: "level"}
		return s
	}
	if _, err := build([]*Scanner{jsonEntry()}); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Scanner){
		"json with no map":  func(s *Scanner) { s.Fields = nil },
		"map on sarif":      func(s *Scanner) { s.Format = SARIF },
		"no id":             func(s *Scanner) { s.Fields.ID = "" },
		"repo with a url":   func(s *Scanner) { s.Fields.URL = "u" },
		"repo with no file": func(s *Scanner) { s.Fields.File = "" },
		"no way to rank":    func(s *Scanner) { s.Fields.Severity = "" },
		"bad level":         func(s *Scanner) { s.Fields.Levels = map[string]string{"E": "urgent"} },
		"bad default":       func(s *Scanner) { s.Fields.Default = "severe" },
		"levels with no field": func(s *Scanner) {
			s.Fields.Severity, s.Fields.Score, s.Fields.Levels = "", "cvss", map[string]string{"E": "high"}
		},
		"star outside records":   func(s *Scanner) { s.Fields.ID = "a.*.id" },
		"bad path":               func(s *Scanner) { s.Fields.File = "a..b" },
		"path with a bracket":    func(s *Scanner) { s.Fields.Name = "a[0]" },
		"web with a file":        func(s *Scanner) { s.Target, s.Args, s.Network, s.Fields.URL = Web, []string{"{url}"}, "", "u" },
		"files outside the repo": func(s *Scanner) { s.Files = []string{"../x/*.yml"} },
		"files from root":        func(s *Scanner) { s.Files = []string{"/etc/*.conf"} },
	} {
		s := jsonEntry()
		mut(s)
		if _, err := build([]*Scanner{s}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// One scanner names the CVE, another the same bug's GHSA (with the CVE as an alias): one finding, both scanners.
func TestCorrelateJoinsACVEAndItsGHSA(t *testing.T) {
	in := []rules.Finding{
		{Title: "trivy: CVE-2019-10744 lodash", Severity: "high", Resource: "web/package-lock.json:10", Source: "trivy", Detail: "d"},
		{Title: "depcheck: GHSA-jf85-cpcp-j695 Prototype pollution", Severity: "critical", Resource: "web/package-lock.json",
			Source: "depcheck", Aliases: "CVE-2019-10744", Detail: "d"},
		{Title: "osv: GHSA-JF85-CPCP-J695 lodash", Severity: "high", Resource: "web/package-lock.json:3", Source: "osv", Detail: "d"},
		{Title: "trivy: CVE-2019-10744 lodash", Severity: "high", Resource: "other/package-lock.json", Source: "trivy", Detail: "d"},
	}
	out := correlate(in)
	if len(out) != 2 || out[0].Source != "depcheck" || !strings.Contains(out[0].Detail, "trivy, depcheck, osv (3 scanners agree)") {
		t.Fatalf("%+v", out)
	}
	if out[1].Resource != "other/package-lock.json" {
		t.Fatalf("another place was folded: %+v", out[1])
	}
}

// SARIF tags such as "CWE-89: SQL Injection" (semgrep, gosec) name the weakness; a bare number in tags does not.
func TestSARIFNamesTheWeakness(t *testing.T) {
	raw := `{"runs":[{"tool":{"driver":{"rules":[{"id":"r1","shortDescription":{"text":"SQL"},"properties":{"tags":["security","CWE-89: Improper Neutralization"]}},
	{"id":"r2","shortDescription":{"text":"Other"},"properties":{"tags":["2021","external/cwe/cwe-079"]}},{"id":"r3","properties":{"tags":["2021"]}}]}},
	"results":[{"ruleId":"r1","level":"error","message":{"text":"m"}},{"ruleId":"r2","level":"error","message":{"text":"m"}},{"ruleId":"r3","level":"error","message":{"text":"m"}}]}]}`
	leads, err := Parse(SARIF, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 3 || leads[0].CWE != "CWE-89" || leads[1].CWE != "CWE-79" || leads[2].CWE != "" {
		t.Fatalf("%+v", leads)
	}
	f := (&Scanner{Name: "s", Rule: "SCN901"}).Findings(leads[:1], "repo")
	if f[0].CWE != "CWE-89" {
		t.Fatalf("finding lost its CWE: %+v", f[0])
	}
}

// A JSON-lines tool that finds nothing prints nothing: a clean exit is "none", a failed one is a failure.
func TestJSONLinesToolThatFindsNothing(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "docker")
	body := "#!/bin/sh\ncase \"$*\" in *rm\\ -f*) exit 0;; *crash*) echo dead >&2; exit 2;; esac\nexit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	quiet := good()
	quiet.Name, quiet.Output, quiet.Format = "quiet", "-", JSON
	quiet.Fields = &FieldMap{ID: "id", File: "f", Default: "high"}
	crash := good()
	crash.Name, crash.Rule, crash.Output, crash.Format, crash.Args = "crash", "SCN902", "-", JSON, []string{"crash", "{src}"}
	crash.Fields = &FieldMap{ID: "id", File: "f", Default: "high"}
	c, err := build([]*Scanner{quiet, crash})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Execute(context.Background(), Plan{Mode: Normal, Src: []string{t.TempDir()}, Docker: []string{script},
		Work: t.TempDir(), Cache: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Runs) != 2 || res.Runs[0].Status != "done" || res.Runs[0].Leads != 0 || res.Runs[1].Status != "failed" ||
		!strings.Contains(res.Runs[1].Note, "dead") {
		t.Fatalf("%+v", res.Runs)
	}
}

// A report file past MaxParseBytes is refused while it is read, alone or as one of several joined by a * name.
func TestReportReadStopsPastTheCap(t *testing.T) {
	dir := t.TempDir()
	big := make([]byte, MaxParseBytes+1)
	if err := os.WriteFile(filepath.Join(dir, "big.json"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOutput(dir, "big.json"); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversize report read: err=%v", err)
	}
	for _, n := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Join(dir, n), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, n, "log"), make([]byte, MaxParseBytes/2+1), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := readOutput(dir, "*/log"); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("joined reports past the cap read: err=%v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ok.json"), []byte(`{"x":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := readOutput(dir, "ok.json"); err != nil || string(b) != `{"x":1}` {
		t.Fatalf("small report: %q %v", b, err)
	}
	if _, err := parseFields(&FieldMap{ID: "id", File: "f", Default: "high"}, big); err == nil {
		t.Fatal("oversize json report accepted by the field-map reader")
	}
}

// dalfox (XSS on every parameter) and mobsfscan (Android and iOS code): fixtures written from each tool's own output
// code (dalfox src/scanning/result/format_json.rs, mobsfscan mobsfscan/formatters/sarif.py), with clean twins.
func TestXSSAndMobileAdapterGoldens(t *testing.T) {
	dx := shipped(t, "dalfox")
	if dx.Format != JSON || dx.Target != Web || dx.Domain != "web" || dx.Licence != "MIT" || dx.MinMode() != Deep {
		t.Fatalf("dalfox entry: %+v", dx)
	}
	leads, err := parseFields(dx.Fields, fixture(t, "dalfox.json"))
	if err != nil {
		t.Fatal(err)
	}
	// two payloads that broke out on q are one place seen twice; each place names method, page and parameter
	want := []Lead{
		{ID: "inHTML", Severity: "high", Where: "GET http://shop.mirror:8080/search (q)", Count: 2, Kind: "xss", Method: "GET", Path: "/search", Param: "q", CWE: "CWE-79"},
		{ID: "inJS", Severity: "medium", Where: "POST http://shop.mirror:8080/profile (name)", Count: 1, Kind: "xss", Method: "POST", Path: "/profile", Param: "name", CWE: "CWE-79"},
		{ID: "OutdatedComponent", Severity: "info", Where: "GET http://shop.mirror:8080/", Count: 1, CWE: "CWE-1104"},
	}
	if len(leads) != len(want) {
		t.Fatalf("dalfox leads: %+v", leads)
	}
	for i, w := range want {
		g := leads[i]
		if g.ID != w.ID || g.Severity != w.Severity || g.Where != w.Where || g.Count != w.Count || g.Kind != w.Kind ||
			g.Method != w.Method || g.Path != w.Path || g.Param != w.Param || g.CWE != w.CWE || g.Name == "" {
			t.Fatalf("dalfox lead %d:\n got  %+v\n want %+v", i, g, w)
		}
	}
	// the payload dalfox attacked with never reaches a lead or a finding
	for _, f := range dx.Findings(leads, "web") {
		for _, s := range []string{f.Title, f.Detail, f.Resource, f.Solution} {
			if strings.Contains(s, "onload") || strings.Contains(s, "onerror") || strings.Contains(s, "alert(") {
				t.Fatalf("an attack payload reached a finding: %+v", f)
			}
		}
	}
	if leads, err := parseFields(dx.Fields, fixture(t, "dalfox-clean.json")); err != nil || len(leads) != 0 {
		t.Fatalf("clean twin: %v %+v", err, leads)
	}

	mb := shipped(t, "mobsfscan")
	if mb.Format != SARIF || mb.Network != "none" || mb.Domain != "code" || !strings.HasPrefix(mb.Licence, "LGPL-3.0") {
		t.Fatalf("mobsfscan entry: %+v", mb)
	}
	leads, err = Parse(mb.Format, fixture(t, "mobsfscan.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 3 ||
		leads[0].ID != "android_logging" || leads[0].Severity != "low" || leads[0].CWE != "CWE-532" ||
		leads[0].Where != "app/src/main/java/com/shop/Login.java:41" ||
		leads[1].ID != "android_webview_ignore_ssl" || leads[1].Severity != "critical" || leads[1].CWE != "CWE-295" ||
		leads[2].Where != "app/src/main/AndroidManifest.xml:8" || leads[2].Severity != "medium" {
		t.Fatalf("mobsfscan leads: %+v", leads)
	}
	for _, l := range leads { // the matched code (here a logged token) is never kept
		if strings.Contains(l.Name+l.Where+l.Fix, "token") || strings.Contains(l.Name+l.Fix, "proceed()") {
			t.Fatalf("a code snippet reached a lead: %+v", l)
		}
	}
	if leads, err := Parse(mb.Format, fixture(t, "mobsfscan-clean.sarif")); err != nil || len(leads) != 0 {
		t.Fatalf("clean twin: %v %+v", err, leads)
	}
	// it runs on a mobile app, not on every Java or Kotlin service
	repo := t.TempDir()
	os.MkdirAll(filepath.Join(repo, "svc"), 0o755)
	os.WriteFile(filepath.Join(repo, "svc", "Main.java"), []byte("class Main {}"), 0o644)
	if hasFiles(repo, mb.Files) {
		t.Fatal("ran on a server-side Java repo")
	}
	os.MkdirAll(filepath.Join(repo, "app", "src", "main"), 0o755)
	os.WriteFile(filepath.Join(repo, "app", "src", "main", "AndroidManifest.xml"), []byte("<manifest/>"), 0o644)
	if !hasFiles(repo, mb.Files) {
		t.Fatal("missed the Android app")
	}
	ios := t.TempDir()
	os.WriteFile(filepath.Join(ios, "AppDelegate.swift"), []byte("import UIKit"), 0o644)
	if !hasFiles(ios, mb.Files) {
		t.Fatal("missed the iOS app")
	}
}

// docs/COVERAGE.md is the honest list of what Securenetes covers: every shipped scanner is named there, and every
// scanner it names under "Adapters (shipped)" ships, so the page can neither forget a tool nor promise one.
func TestCoverageNamesEveryShippedScanner(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "COVERAGE.md"))
	if err != nil {
		t.Fatal(err)
	}
	red := string(doc)
	start := strings.Index(red, "## Red")
	end := strings.Index(red, "## Blue")
	if start < 0 || end < start {
		t.Fatal("COVERAGE.md lost its Red or Blue section")
	}
	red = red[start:end]
	named := map[string]bool{}
	for _, line := range strings.Split(red, "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 4 {
			continue
		}
		segs := strings.Split(cells[3], "`") // the odd pieces are the names in backticks
		for i := 1; i < len(segs); i += 2 {
			named[segs[i]] = true
		}
	}
	shipped := map[string]bool{}
	for _, s := range c.Scanners {
		shipped[s.Name] = true
		if !named[s.Name] {
			t.Errorf("shipped scanner %q is missing from docs/COVERAGE.md", s.Name)
		}
	}
	engine := map[string]bool{"purple": true, "deps": true, "cicd": true, "exploited": true, "prove": true, "images": true, "aws": true, "host": true, "--cve": true}
	for n := range named {
		if !shipped[n] && !engine[n] {
			t.Errorf("docs/COVERAGE.md names %q as shipped, but no scanner or engine of that name ships", n)
		}
	}
}
