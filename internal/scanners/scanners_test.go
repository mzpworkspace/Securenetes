package scanners

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mzpworkspace/securenetes/internal/intel"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

func TestBuiltInCatalogLoadsAndEveryTechniqueHasAHeal(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	modes := map[Mode]int{}
	for _, s := range c.Scanners {
		modes[s.MinMode()]++
		for _, id := range s.Techniques {
			if len(intel.LayersFor(id)) == 0 {
				t.Errorf("%s: technique %s has no heal plan", s.Name, id)
			}
		}
	}
	if modes[Normal] < 3 || modes[Deep] < 2 || modes[Ultra] < 1 {
		t.Fatalf("every mode needs its own scanners: %v", modes)
	}
	// each mode runs everything the smaller one runs, then more
	if !(len(c.For(Normal)) < len(c.For(Deep)) && len(c.For(Deep)) < len(c.For(Ultra))) {
		t.Fatal("modes do not grow")
	}
	for i := 1; i < len(c.Scanners); i++ {
		if c.Scanners[i].MinMode() < c.Scanners[i-1].MinMode() {
			t.Fatal("scanners are not in mode order")
		}
	}
}

func TestModesAndCaps(t *testing.T) {
	for s, want := range map[string]time.Duration{"normal": 15 * time.Minute, "deep": time.Hour, "ultra": 6 * time.Hour} {
		m, err := ParseMode(s)
		if err != nil || m.Cap() != want || m.String() != s {
			t.Fatalf("%s: %v %v", s, m.Cap(), err)
		}
	}
	if _, err := ParseMode("extreme"); err == nil {
		t.Fatal("unknown mode accepted")
	}
}

func good() *Scanner {
	return &Scanner{Name: "xs", Mode: "normal", Target: Repo, Image: "a/b:1@sha256:" + strings.Repeat("a", 64),
		Args: []string{"{src}"}, Output: "o.sarif", Format: SARIF, Network: "none", Estimate: "1m", Timeout: "2m",
		Rule: "SCN901", Domain: "code", Techniques: []string{"T1190"}, Solution: "fix", Licence: "MIT", URL: "https://x", Outcome: OutcomePlan}
}

func TestCatalogRefusesUnsafeEntries(t *testing.T) {
	if _, err := build([]*Scanner{good()}); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Scanner){
		"unpinned image":      func(s *Scanner) { s.Image = "a/b:latest" },
		"web on a network":    func(s *Scanner) { s.Target, s.Args, s.Network = Web, []string{"{url}"}, "internet" },
		"repo placeholder":    func(s *Scanner) { s.Target, s.Network = Web, "" }, // {src} is not given to a web scanner
		"timeout over mode":   func(s *Scanner) { s.Timeout = "16m" },
		"estimate over limit": func(s *Scanner) { s.Estimate = "3m" },
		"output path":         func(s *Scanner) { s.Output = "../x" },
		"no technique":        func(s *Scanner) { s.Techniques = nil },
		"bad technique":       func(s *Scanner) { s.Techniques = []string{"X1"} },
		"bad rule":            func(s *Scanner) { s.Rule = "SN001" },
		"unknown domain":      func(s *Scanner) { s.Domain = "mars" },
		"assets with none":    func(s *Scanner) { s.Args = []string{"{assets}"} },
		"asset not https":     func(s *Scanner) { s.Asset = &Asset{Git: "git://x", Ref: "v1", Mount: "/t"} },
		"asset ref option":    func(s *Scanner) { s.Asset = &Asset{Git: "https://x", Ref: "--upload-pack=x", Mount: "/t"} },
	} {
		s := good()
		mut(s)
		if _, err := build([]*Scanner{s}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	a, b := good(), good()
	b.Name = "ys"
	if _, err := build([]*Scanner{a, a}); err == nil {
		t.Error("a scanner listed twice was accepted")
	}
	b.Domain = "web"
	b.Target, b.Network, b.Args = Web, "", []string{"{url}"}
	if _, err := build([]*Scanner{a, b}); err == nil {
		t.Error("one rule in two domains was accepted")
	}
}

func TestSARIFKeepsNoSnippetAndRedactsKeys(t *testing.T) {
	raw := `{"runs":[{"tool":{"driver":{"rules":[
	  {"id":"CVE-2019-14234","shortDescription":{"text":"Django: SQL injection"},"helpUri":"https://avd.example/cve",
	   "properties":{"security-severity":"9.8"}},
	  {"id":"slack-bot-token","shortDescription":{"text":"Slack bot token"}}]}},
	 "results":[
	  {"ruleId":"CVE-2019-14234","level":"error","message":{"text":"Package: django\nInstalled Version: 2.2.0\nFixed Version: 2.2.4"},
	   "locations":[{"physicalLocation":{"artifactLocation":{"uri":"requirements.txt"},"region":{"startLine":1}}}]},
	  {"ruleId":"slack-bot-token","level":"error","message":{"text":"found xoxb-123456789012-123456789012-abcdefghijklmnopqrstuvwx"},
	   "locations":[{"physicalLocation":{"artifactLocation":{"uri":"/src/settings.py"},"region":{"startLine":3,
	   "snippet":{"text":"SLACK = xoxb-123456789012-123456789012-abcdefghijklmnopqrstuvwx"}}}}]}]}]}`
	leads, err := Parse(SARIF, []byte(raw))
	if err != nil || len(leads) != 2 {
		t.Fatalf("%v %+v", err, leads)
	}
	cve := leads[0]
	if cve.Severity != "critical" || cve.Where != "requirements.txt:1" || !strings.Contains(cve.Name, "django 2.2.0") ||
		!strings.Contains(cve.Fix, "upgrade django to 2.2.4") || cve.Ref != "https://avd.example/cve" {
		t.Fatalf("CVE lead: %+v", cve)
	}
	key := leads[1]
	if key.Severity != "high" || key.Where != "settings.py:3" {
		t.Fatalf("key lead: %+v", key)
	}
	s := good()
	for _, f := range s.Findings(leads, "repo") {
		all := f.Title + f.Resource + f.Solution + f.Detail
		if strings.Contains(all, "abcdefghijklmnop") || strings.Contains(all, "xoxb-1234") {
			t.Fatalf("a key reached the finding: %+v", f)
		}
		if f.RuleID != "SCN901" || !strings.Contains(f.Detail, "lead") {
			t.Fatalf("finding: %+v", f)
		}
	}
	if _, err := Parse(SARIF, []byte("{")); err == nil {
		t.Fatal("broken SARIF accepted")
	}
}

func TestNucleiAndZAP(t *testing.T) {
	nuc := `{"template-id":"git-config","info":{"name":"Git Config - Detect","severity":"medium","remediation":"Remove .git"},"matched-at":"http://app/.git/config","response":"HTTP/1.1 200 OK secret-body"}
{"template-id":"git-config","info":{"name":"Git Config - Detect","severity":"medium"},"matched-at":"http://app/.git/config"}
{"template-id":"http-missing-security-headers","matcher-name":"x-frame-options","info":{"name":"HTTP Missing Security Headers","severity":"info"},"matched-at":"http://app"}`
	leads, err := Parse(Nuclei, []byte(nuc))
	if err != nil || len(leads) != 2 || leads[0].Count != 2 || leads[0].Where != "http://app/.git/config" {
		t.Fatalf("%v %+v", err, leads)
	}
	if strings.Contains(leads[0].Name+leads[0].Fix, "secret-body") {
		t.Fatal("a response body was kept")
	}
	zap := `{"site":[{"alerts":[
	 {"pluginid":"10038","name":"Content Security Policy (CSP) Header Not Set","riskcode":"2","confidence":"3","solution":"<p>Set the CSP header.</p>","cweid":"693",
	  "instances":[{"uri":"http://app/","method":"GET"},{"uri":"http://app/a","method":"GET"}]},
	 {"pluginid":"40018","name":"SQL Injection","riskcode":"3","confidence":"0","solution":"x","cweid":"89","instances":[{"uri":"http://app/?id=1"}]}]}]}`
	leads, err = Parse(ZAP, []byte(zap))
	if err != nil || len(leads) != 1 {
		t.Fatalf("ZAP (false positive must be dropped): %v %+v", err, leads)
	}
	if l := leads[0]; l.Severity != "medium" || l.Count != 2 || l.Fix != "Set the CSP header." || l.ID != "zap-10038 CWE-693" {
		t.Fatalf("%+v", l)
	}
}

// fakeDocker writes a scanner's output the way the real image would, or hangs, so the runner's order, budget,
// failure handling and clean-up are tested without Docker.
func fakeDocker(t *testing.T, dir string) []string {
	t.Helper()
	script := filepath.Join(dir, "docker")
	body := `#!/bin/sh
echo "$@" >> "` + filepath.Join(dir, "calls") + `"
[ "$1" = rm ] && exit 0
out=""; prev=""
for a in "$@"; do
  case "$prev" in -v) case "$a" in *:/out:rw) out="${a%%:/out:rw}";; esac;; esac
  prev="$a"
done
case "$*" in
  *hang*) sleep 30;;
  *nap*) sleep 1; cp "` + filepath.Join(dir, "fixture.sarif") + `" "$out/o.sarif";;
  *broken*) echo "boom" >&2; exit 3;;
  *) cp "` + filepath.Join(dir, "fixture.sarif") + `" "$out/o.sarif";;
esac
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	fx := `{"runs":[{"tool":{"driver":{"rules":[{"id":"R1","shortDescription":{"text":"Bad thing"}}]}},
	"results":[{"ruleId":"R1","level":"warning","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/src/a.go"},"region":{"startLine":7}}}]}]}]}`
	if err := os.WriteFile(filepath.Join(dir, "fixture.sarif"), []byte(fx), 0o644); err != nil {
		t.Fatal(err)
	}
	return []string{script}
}

func TestExecuteRunsInOrderKeepsGoingAndRemovesContainers(t *testing.T) {
	dir := t.TempDir()
	docker := fakeDocker(t, dir)
	ok, broken, slow := good(), good(), good()
	broken.Name, broken.Args = "broken", []string{"broken", "{src}"}
	slow.Name, slow.Mode, slow.Estimate, slow.Timeout, slow.Rule = "slow", "deep", "61m", "61m", "SCN902"
	c, err := build([]*Scanner{ok, broken, slow})
	if err == nil {
		t.Fatal("a deep scanner over the hour was accepted")
	}
	slow.Estimate, slow.Timeout = "50m", "55m"
	if c, err = build([]*Scanner{ok, broken, slow}); err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	p := Plan{Mode: Normal, Src: []string{src}, Docker: docker, Work: t.TempDir(), Cache: t.TempDir()}
	res, err := c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Runs) != 2 || res.Runs[0].Status != "done" || res.Runs[1].Status != "failed" ||
		!strings.Contains(res.Runs[1].Note, "boom") {
		t.Fatalf("normal runs: %+v", res.Runs)
	}
	if len(res.Findings) != 1 || res.Findings[0].Resource != "a.go:7" || res.Findings[0].Severity != "medium" {
		t.Fatalf("findings: %+v", res.Findings)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if strings.Count(string(calls), "rm -f sn-scan-") != 2 || !strings.Contains(string(calls), "--network none") ||
		!strings.Contains(string(calls), src+":/src:ro") || !strings.Contains(string(calls), "--cap-drop ALL") {
		t.Fatalf("docker calls:\n%s", calls)
	}
	// deep runs the normal scanners and then its own
	p.Mode = Deep
	if est := c.Estimate(p); est != 52*time.Minute {
		t.Fatalf("deep estimate %s", est)
	}
	if res, _ = c.Execute(context.Background(), p); len(res.Runs) != 3 || res.Runs[2].Scanner != "slow" {
		t.Fatalf("deep runs: %+v", res.Runs)
	}
}

func TestExecuteSkipsWhatNoLongerFitsAndStopsAtTheLimit(t *testing.T) {
	dir := t.TempDir()
	docker := fakeDocker(t, dir)
	hang := good()
	hang.Name, hang.Args, hang.Estimate, hang.Timeout = "hang", []string{"hang"}, "1s", "2s"
	big := good()
	big.Name, big.Estimate, big.Timeout, big.Rule = "big", "14m", "15m", "SCN903"
	c, err := build([]*Scanner{hang, big})
	if err != nil {
		t.Fatal(err)
	}
	p := Plan{Mode: Normal, Src: []string{t.TempDir()}, Docker: docker, Work: t.TempDir(), Cache: t.TempDir()}
	res, err := c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if res.Runs[0].Status != "failed" || !strings.Contains(res.Runs[0].Note, "time limit") {
		t.Fatalf("hanging scanner: %+v", res.Runs[0])
	}
	if res.Runs[1].Status != "done" {
		t.Fatalf("big: %+v", res.Runs[1])
	}
	// a web scanner never runs against something that is not an app in the mirror
	web := good()
	web.Target, web.Network, web.Args = Web, "", []string{"{url}"}
	c, _ = build([]*Scanner{web})
	if _, err := c.Execute(context.Background(), Plan{Mode: Normal, Docker: docker, Work: t.TempDir(),
		Apps: []App{{Name: "prod", URL: "https://shop.example.com"}}}); err == nil {
		t.Fatal("a web scanner was pointed outside the mirror")
	}
}

func TestDedupeKeepsTheDeeperScannersLead(t *testing.T) {
	in := []rules.Finding{
		{RuleID: "SCN202", Title: "nuclei-quick: git-config Git Config", Resource: "shop (mirror) /.git/config"},
		{RuleID: "SCN201", Title: "zap-baseline: zap-10038 CSP not set", Resource: "GET shop (mirror) (+2 more)"},
		{RuleID: "SCN203", Title: "nuclei-full: git-config Git Config", Resource: "shop (mirror) /.git/config"},
		{RuleID: "SCN204", Title: "zap-full: zap-10038 CSP not set", Resource: "GET shop (mirror) (+6 more)"},
		{RuleID: "SCN204", Title: "zap-full: zap-40018 SQL Injection", Resource: "GET shop (mirror) /?id=1"},
	}
	out := dedupe(in)
	if len(out) != 3 || out[0].RuleID != "SCN203" || out[1].RuleID != "SCN204" || !strings.Contains(out[1].Resource, "+6") {
		t.Fatalf("%+v", out)
	}
}

// Advisory and rule ids stay whole and distinct; only key-shaped runs are redacted.
func TestIDsAreKeptAndKeysAreNot(t *testing.T) {
	raw := `{"runs":[{"tool":{"driver":{"rules":[]}},"results":[
	 {"ruleId":"GHSA-2gwj-7jmv-h26r-django","level":"error","message":{"text":"critical in django"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/requirements.txt"}}}]},
	 {"ruleId":"GHSA-2m34-jcjv-45xf-django","level":"warning","message":{"text":"medium in django"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/requirements.txt"}}}]},
	 {"ruleId":"e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10","level":"note","message":{"text":"token AKIAZZZZZZZZZZZZ9999 and ghp9Xq2LmN4oP6rS8tU0vW2yZ4aB6cD8eF0g in config"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/a.tf"}}}]}]}]}`
	leads, err := Parse(SARIF, []byte(raw))
	if err != nil || len(leads) != 3 {
		t.Fatalf("%v %+v", err, leads)
	}
	if leads[0].ID != "GHSA-2gwj-7jmv-h26r-django" || leads[2].ID != "e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10" {
		t.Fatalf("ids: %+v", leads)
	}
	if strings.Contains(leads[2].Name, "AKIAZZZZ") || strings.Contains(leads[2].Name, "ghp9Xq2") {
		t.Fatalf("a key was kept: %q", leads[2].Name)
	}
}

func TestSrcPath(t *testing.T) {
	for in, want := range map[string]string{"/src/a/b.tf": "a/b.tf", "../../src/k8s/d.yaml": "k8s/d.yaml",
		"file:///src/x.go": "x.go", "requirements.txt": "requirements.txt", "/requirements.txt": "requirements.txt"} {
		if got := srcPath(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

// The daily pool turns by one place a day: core scanners first every day, and each pool scanner leads the pool
// once every len(pool) days.
func TestDailyPoolTurns(t *testing.T) {
	core := good()
	core.Name = "core"
	var all []*Scanner
	all = append(all, core)
	for i, n := range []string{"pa", "pb", "pc"} {
		s := good()
		s.Name, s.Rotate, s.Rule = n, true, "SCN91"+string(rune('0'+i))
		all = append(all, s)
	}
	c, err := build(all)
	if err != nil {
		t.Fatal(err)
	}
	day0 := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	leads := map[string]int{}
	for d := 0; d < 3; d++ {
		o := c.Order(Normal, day0.AddDate(0, 0, d))
		if len(o) != 4 || o[0].Name != "core" {
			t.Fatalf("day %d: %v", d, o)
		}
		leads[o[1].Name]++
	}
	if len(leads) != 3 {
		t.Fatalf("over 3 days each pool scanner must lead once: %v", leads)
	}
	if a, b := c.Order(Normal, day0), c.Order(Normal, day0.Add(10*time.Hour)); a[1] != b[1] {
		t.Fatal("the order changed within one day")
	}
}

func TestWebParsersCarryWhatTheMirrorProves(t *testing.T) {
	wap := `{"classifications":{"SQL Injection":{"sol":"Use prepared statements."}},"vulnerabilities":{
	 "SQL Injection":[{"method":"GET","path":"/item","info":"SQL Injection via injection in the parameter id","level":4,"parameter":"id","module":"sql","http_request":"GET /item?id=1 HTTP/1.1 cookie: session=abc"}],
	 "Path Traversal":[{"method":"GET","path":"/file","info":"file disclosure","level":4,"parameter":"name","module":"file"}],
	 "Backup file":[{"method":"GET","path":"/a.bak","info":"backup","level":1,"parameter":"","module":"backup"}]}}`
	leads, err := Parse(Wapiti, []byte(wap))
	if err != nil || len(leads) != 3 {
		t.Fatalf("%v %+v", err, leads)
	}
	for _, l := range leads {
		if strings.Contains(l.Name+l.Where+l.Fix, "session=abc") {
			t.Fatal("a request (and its cookie) was kept")
		}
	}
	kinds := map[string]Lead{}
	for _, l := range leads {
		kinds[l.Kind] = l
	}
	if k := kinds["sql"]; k.Path != "/item" || k.Param != "id" || k.Severity != "critical" || k.Fix != "Use prepared statements." {
		t.Fatalf("sql: %+v", k)
	}
	if kinds["file"].Param != "name" || kinds[""].ID != "wapiti-backup" {
		t.Fatalf("%+v", kinds)
	}
	csvOut := "Target URL,Place,Parameter,Technique(s),Note(s)\nhttp://app-1:80/item?id=1,GET,id,BESTU,\nhttp://app-1:80/,GET,,,\n"
	if leads, err = Parse(Sqlmap, []byte(csvOut)); err != nil || len(leads) != 1 || leads[0].Path != "/item" ||
		leads[0].Param != "id" || !strings.Contains(leads[0].Name, "UNION query") {
		t.Fatalf("sqlmap: %v %+v", err, leads)
	}
	nuc := `{"template-id":"linux-lfi-fuzzing","info":{"name":"LFI","severity":"high","tags":["lfi","linux","fuzz"]},"matched-at":"http://app-1:80/file?name=..%2f..%2fetc/passwd"}`
	if leads, err = Parse(Nuclei, []byte(nuc)); err != nil || leads[0].Kind != "file" || leads[0].Param != "name" || leads[0].Path != "/file" {
		t.Fatalf("nuclei: %v %+v", err, leads)
	}
	nm := `<nmaprun><host><address addr="172.20.0.2"/><hostnames><hostname name="app-1"/></hostnames><ports>
	 <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.27"/>
	  <script id="http-vuln-cve2017-5638" output="VULNERABLE:&#xa;Apache Struts RCE"/><script id="http-csrf" output="Couldn't find any CSRF"/></port>
	 <port protocol="tcp" portid="22"><state state="closed"/></port></ports></host></nmaprun>`
	if leads, err = Parse(Nmap, []byte(nm)); err != nil || len(leads) != 2 || leads[1].Severity != "high" || leads[0].Where != "app-1:80/tcp" {
		t.Fatalf("nmap: %v %+v", err, leads)
	}
}

// With --parallel, that many scanners run at once; results keep the catalog order whatever finishes first.
func TestExecuteInParallel(t *testing.T) {
	dir := t.TempDir()
	docker := fakeDocker(t, dir)
	var all []*Scanner
	for i, n := range []string{"na", "nb", "nc"} {
		s := good()
		s.Name, s.Args, s.Rule = n, []string{"nap", "{src}"}, "SCN92"+string(rune('0'+i))
		all = append(all, s)
	}
	c, err := build(all)
	if err != nil {
		t.Fatal(err)
	}
	p := Plan{Mode: Normal, Src: []string{t.TempDir()}, Docker: docker, Work: t.TempDir(), Cache: t.TempDir(), Parallel: 3}
	t0 := time.Now()
	res, err := c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(t0); took > 2500*time.Millisecond {
		t.Fatalf("3 one-second scanners took %s in parallel", took)
	}
	for i, n := range []string{"na", "nb", "nc"} {
		if res.Runs[i].Scanner != n || res.Runs[i].Status != "done" {
			t.Fatalf("runs out of order or not done: %+v", res.Runs)
		}
	}
	// the same lead from three scanners is one finding, and the one kept is the last in catalog order (not the
	// last to finish), so a parallel check reads the same as a serial one
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "SCN922" {
		t.Fatalf("findings: %+v", res.Findings)
	}
}

// One bug that several scanners report is one finding that names them all: the same advisory in the same file
// (any line, the id written each scanner's way), or the same hole the mirror proved. Different bugs, and two places
// one scanner names, stay apart.
func TestCorrelateFoldsOneBugAcrossScanners(t *testing.T) {
	in := []rules.Finding{
		{Source: "trivy", Severity: "high", Title: "trivy: CVE-2019-14234 Django: SQL injection (django 2.2.0)", Resource: "requirements.txt:3", Detail: "reported by trivy; a lead until the mirror proves it"},
		{Source: "grype", Severity: "critical", Title: "grype: CVE-2019-14234-django django 2.2.0", Resource: "requirements.txt", Detail: "reported by grype; a lead until the mirror proves it"},
		{Source: "osv-scanner", Severity: "high", Title: "osv-scanner: GHSA-6r97-cj55-9hrq-django SQL injection", Resource: "requirements.txt", Detail: "reported by osv-scanner; a lead until the mirror proves it"},
		{Source: "osv-scanner", Severity: "medium", Title: "osv-scanner: cve-2019-14234 again", Resource: "requirements.txt:9", Detail: "reported by osv-scanner; a lead until the mirror proves it"},
		{Source: "trivy", Severity: "high", Title: "trivy: CVE-2019-14234 Django: SQL injection", Resource: "api/requirements.txt:3", Detail: "reported by trivy; a lead until the mirror proves it"},
		{Source: "semgrep", Severity: "medium", Title: "semgrep: python.django.security.injection.sql raw SQL", Resource: "app/views.py:12", Detail: "reported by semgrep; a lead until the mirror proves it"},
		{Source: "zap-full", Severity: "high", Title: "zap-full: zap-40018 SQL Injection", Resource: "GET shop (mirror) /?id=1", Detail: ProvenPrefix + "id answered our query (reported by zap-full)"},
		{Source: "sqlmap", Severity: "critical", Title: "sqlmap: sqli id", Resource: "GET shop (mirror) /?id=1", Detail: ProvenPrefix + "id answered our query (reported by sqlmap)"},
		{Source: "nuclei-full", Severity: "medium", Title: "nuclei-full: CVE-2021-41773 Apache path traversal", Resource: "shop (mirror) /icons/.%2e/%2e%2e/etc/passwd", Detail: "reported by nuclei-full; a lead until the mirror proves it"},
		{Source: "nikto", Severity: "high", Title: "nikto: CVE-2021-41773 path traversal", Resource: "shop (mirror) /icons/.%2e/%2e%2e/etc/passwd (+2 more)", Detail: "reported by nikto; a lead until the mirror proves it"},
	}
	out := correlate(in)
	if len(out) != 6 {
		for _, f := range out {
			t.Logf("%s | %s | %s", f.Title, f.Resource, f.Detail)
		}
		t.Fatalf("want 6 findings, got %d", len(out))
	}
	// trivy and grype name the same CVE in requirements.txt: one finding, the most severe kept, both named.
	// The GHSA id is another advisory id (an alias needs an alias feed), so it stays its own finding.
	if out[0].Source != "grype" || out[0].Severity != "critical" ||
		out[0].Detail != "reported by trivy, grype, osv-scanner (3 scanners agree); a lead until the mirror proves it" {
		t.Fatalf("CVE cluster: %+v", out[0])
	}
	if out[1].Source != "osv-scanner" || !strings.HasPrefix(out[1].Title, "osv-scanner: GHSA-") || out[1].Detail != "reported by osv-scanner; a lead until the mirror proves it" {
		t.Fatalf("GHSA stays apart: %+v", out[1])
	}
	if out[2].Resource != "api/requirements.txt:3" || out[3].Source != "semgrep" {
		t.Fatalf("other file / no advisory folded: %+v %+v", out[2], out[3])
	}
	if out[4].Source != "sqlmap" || out[4].Detail != ProvenPrefix+"id answered our query (reported by zap-full, sqlmap)" {
		t.Fatalf("proven hole: %+v", out[4])
	}
	if out[5].Source != "nikto" || !strings.Contains(out[5].Detail, "nuclei-full, nikto (2 scanners agree)") ||
		!strings.Contains(out[5].Resource, "(+2 more)") {
		t.Fatalf("web advisory: %+v", out[5])
	}
	// one scanner naming one advisory at two lines of one file: two places to fix, never folded
	two := []rules.Finding{in[0], in[0]}
	two[1].Resource = "requirements.txt:7"
	if got := correlate(two); len(got) != 2 {
		t.Fatalf("one scanner's two places folded: %+v", got)
	}
	// nothing to fold: the same findings come back in the same order
	if got := correlate(in[5:6]); len(got) != 1 || got[0] != in[5] {
		t.Fatalf("lone finding changed: %+v", got)
	}
}
