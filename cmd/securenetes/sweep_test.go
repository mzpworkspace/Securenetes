package main

import (
	"bytes"
	"crypto/rand"
	"github.com/mzpworkspace/securenetes/internal/scanners"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/rules"
	"github.com/mzpworkspace/securenetes/pkg/dash"
)

func TestSweepPlanGrowsWithTheModeAndFindsTheWebApps(t *testing.T) {
	t.Setenv("SECURENETES_SCANNERS", "")
	var counts []int
	for _, m := range []string{"normal", "deep", "ultra"} {
		var out, errb bytes.Buffer
		if code := run([]string{"sweep", "../../testdata/sweep/k8s", "--mode", m, "--plan"}, &out, &errb); code != 0 {
			t.Fatalf("%s: exit %d %s", m, code, errb.String())
		}
		if !strings.Contains(errb.String(), m+" check:") || !strings.Contains(out.String(), "Deployment/web/shop") {
			t.Fatalf("%s plan:\n%s%s", m, errb.String(), out.String())
		}
		if strings.Contains(out.String(), "postgres") || strings.Contains(out.String(), "metrics") {
			t.Fatalf("a database or a portless sidecar was put in front of the web scanners:\n%s", out.String())
		}
		counts = append(counts, strings.Count(out.String(), "\n"))
	}
	if !(counts[0] < counts[1] && counts[1] < counts[2]) {
		t.Fatalf("each mode must run what the smaller one runs, then more: %v", counts)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"sweep", ".", "--mode", "extreme", "--plan"}, &out, &errb); code == 0 {
		t.Fatal("an unknown mode ran")
	}
}

func TestParseApp(t *testing.T) {
	for in, want := range map[string]webApp{
		"nginx":                        {Name: "nginx", Image: "nginx", Port: 80},
		"nginx:1.27-alpine=8080":       {Name: "nginx:1.27-alpine", Image: "nginx:1.27-alpine", Port: 8080},
		"registry:5000/shop/web:2=443": {Name: "registry:5000/shop/web:2", Image: "registry:5000/shop/web:2", Port: 443},
	} {
		if got, err := parseApp(in); err != nil || got != want {
			t.Errorf("%s: %+v %v", in, got, err)
		}
	}
	for _, bad := range []string{"nginx=0", "nginx=70000", "nginx=http", "=80", "--privileged", "a b"} {
		if _, err := parseApp(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// --parallel is auto by default (the host decides) or a number from 1 to MaxParallel; anything else is refused.
func TestParallelFlag(t *testing.T) {
	for in, want := range map[string]int{"auto": 0, "1": 1, "16": 16} {
		if got, err := parallelFlag(in); err != nil || got != want {
			t.Errorf("%s: %d %v", in, got, err)
		}
	}
	for _, bad := range []string{"0", "17", "-1", "two", "", "Auto"} {
		if _, err := parallelFlag(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A proven hole that several scanners reported is one finding naming them all; the report still counts each report.
func TestScannerReportsCountsEveryScannerOfAHole(t *testing.T) {
	holes := []rules.Finding{
		{Detail: scanners.ProvenPrefix + "id answered our query (reported by zap-full, sqlmap, nuclei-dast)"},
		{Detail: scanners.ProvenPrefix + "canary came back (reported by wapiti)"},
	}
	if n := scannerReports(holes); n != 4 {
		t.Fatalf("scanner reports: %d", n)
	}
}

func TestSweepReportCarriesModeTimeAndLeads(t *testing.T) {
	rep := buildReport([]rules.Finding{
		{RuleID: "SCN202", Title: "nuclei-quick: git-config", Severity: "medium", Resource: "shop (mirror) /.git/config", Solution: "remove it"},
		{RuleID: "SN014", Title: "Service exposed", Severity: "high", Resource: "web/Service/shop", Solution: "make it internal"},
	}, nil, nil, "shop")
	rep.Mode, rep.EstimateSeconds, rep.TookSeconds = "deep", 1320, 900
	if rep.Findings[0].Domain != "web" || rep.Findings[0].Proof != "lead" || len(rep.Findings[0].Techniques) == 0 {
		t.Fatalf("scanner finding: %+v", rep.Findings[0])
	}
	if rep.Findings[1].Proof != "" || rep.Findings[1].Domain != "kubernetes" {
		t.Fatalf("rule finding: %+v", rep.Findings[1])
	}
	if err := rep.Check(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*dash.Report){
		"unknown mode":         func(r *dash.Report) { r.Mode = "extreme" },
		"over the mode's time": func(r *dash.Report) { r.Mode, r.TookSeconds = "normal", 3*3600 },
		"time with no mode":    func(r *dash.Report) { r.Mode = "" },
		"made-up proof":        func(r *dash.Report) { r.Findings[0].Proof = "proven-by-me" },
	} {
		r := rep
		r.Findings = append([]dash.Finding(nil), rep.Findings...)
		mut(&r)
		if r.Check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The real thing, on Docker: a repo with a leaked key and a leaky web app rebuilt in the mirror. The normal check
// must find the key (without ever printing it), the exposed .git folder and the missing headers, and the app must
// have been reached only through the mirror's internal network. Needs Docker and the internet (scanner databases).
func TestSweepNormalOnRealDocker(t *testing.T) {
	if os.Getenv("SN_DOCKER_MIRROR") != "1" || os.Getenv("SN_SCANNER_E2E") != "1" {
		t.Skip("set SN_DOCKER_MIRROR=1 and SN_SCANNER_E2E=1")
	}
	build := exec.Command("docker", "build", "-q", "-t", "securenetes-test/leaky-web:1", "../../testdata/sweep/leaky-web")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	repo := t.TempDir()
	const abc = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	key := "xox" + "b-"
	for i := 0; i < 12; i++ {
		key += "7"
	}
	key += "-"
	for i := 0; i < 12; i++ {
		key += "3"
	}
	key += "-"
	for i := 0; i < 24; i++ {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(abc))))
		key += string(abc[n.Int64()])
	}
	files := map[string]string{"settings.py": "SLACK = \"" + key + "\"\n", "requirements.txt": "django==2.2.0\n",
		"app.py": "import subprocess\nfrom flask import request\ndef run():\n    subprocess.call(request.args.get(\"cmd\"), shell=True)\n",
		"go.mod": "module example.com/shop\n\ngo 1.22\n",
		"main.go": "package main\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\nfunc h(db *sql.DB) http.HandlerFunc {\n" +
			"\treturn func(w http.ResponseWriter, r *http.Request) {\n\t\tdb.Query(\"SELECT * FROM u WHERE n = '\" + r.URL.Query().Get(\"n\") + \"'\")\n\t}\n}\n\n" +
			"func main() { http.ListenAndServe(\":8080\", h(nil)) }\n",
		"k8s/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: shop}\nspec:\n  selector: {matchLabels: {app: shop}}\n" +
			"  template:\n    metadata: {labels: {app: shop}}\n    spec:\n      containers:\n        - name: shop\n          image: nginx:latest\n" +
			"          securityContext: {privileged: true}\n",
		"tf/main.tf": "resource \"aws_security_group\" \"ssh\" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n" +
			"    protocol    = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n"}
	for n, b := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(repo, n)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, n), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	md := filepath.Join(t.TempDir(), "sweep.md")
	var out, errb bytes.Buffer
	code := run([]string{"sweep", repo, "--mode", "normal", "--app", "securenetes-test/leaky-web:1=80", "-o", md}, &out, &errb)
	all := out.String() + errb.String()
	if code != exitFailOn {
		t.Fatalf("exit %d (want %d: critical leads)\n%s", code, exitFailOn, all)
	}
	if strings.Contains(all, key) || strings.Contains(all, key[len(key)-24:]) {
		t.Fatal("the leaked key was printed")
	}
	for _, want := range []string{"| trivy | normal |", "| gitleaks | normal |", "| semgrep | normal |",
		"| zap-baseline | normal |", "| nuclei-quick | normal |", "CVE-", "slack", "git-config",
		"gosec: G202", "kube-linter: privileged", "checkov: CKV_AWS_24", "kics:", "osv-scanner:", "grype: GHSA-",
		"securenetes-test/leaky-web:1 (mirror) /.git/config", "Content Security Policy"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(all, "| failed") || strings.Contains(all, "skipped:") {
		t.Errorf("a scanner did not run:\n%s", all)
	}
	if b, _ := os.ReadFile(md); !strings.HasPrefix(string(b), "SOLUTION: ") {
		t.Fatalf("report:\n%s", b)
	}
}

// The deep check on Docker, against a deliberately vulnerable app rebuilt in the mirror: every hole it has must come
// back proven by Securenetes's own attack (planted canary, marker, query answer, unknown host), not only reported.
func TestSweepDeepProvesOnRealDocker(t *testing.T) {
	if os.Getenv("SN_DOCKER_MIRROR") != "1" || os.Getenv("SN_SCANNER_E2E") != "1" {
		t.Skip("set SN_DOCKER_MIRROR=1 and SN_SCANNER_E2E=1")
	}
	app := "../../testdata/sweep/vuln-app"
	gb := exec.Command("go", "build", "-o", filepath.Join(app, "vuln-app"), "./"+filepath.ToSlash(app))
	gb.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	if out, err := gb.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v %s", err, out)
	}
	if out, err := exec.Command("docker", "build", "-q", "-t", "securenetes-test/vuln-app:1", app).CombinedOutput(); err != nil {
		t.Fatalf("docker build: %v %s", err, out)
	}
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	md := filepath.Join(t.TempDir(), "deep.md")
	healDir := filepath.Join(t.TempDir(), "heal")
	var out, errb bytes.Buffer
	code := run([]string{"sweep", t.TempDir(), "--mode", "deep", "--app", "securenetes-test/vuln-app:1=80",
		"--only", "katana", "nuclei-dast", "wapiti", "sqlmap", "--parallel", "2", "--heal-out", healDir, "-o", md}, &out, &errb)
	all := out.String() + errb.String()
	if code != exitFailOn {
		t.Fatalf("exit %d\n%s", code, all)
	}
	// nine holes, every one proven by Securenetes's own attack: the query and form fields of the pages linked from
	// /, the login form (POST), and /archive, seven links deep, which only a crawl that goes on round after round
	// reaches; no lead is left unproven
	for _, want := range []string{"**9 distinct holes proven on the mirror**", "SQL injection confirmed by sqlmap",
		"printed the planted canary through host", "read the planted canary file through name",
		"the database ran Securenetes's own query through id", "the database ran Securenetes's own query through the form field user",
		"marker as live markup through q", "marker as live markup through msg (POST http://app-1:80/note with msg=",
		"marker as live markup through year", "a host that exists nowhere through to", "| sqlmap | deep |",
		"| katana | deep |", "| katana (round 2) | deep |", "| nuclei-dast (round 2) | deep |"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(all, "### Leads") {
		t.Errorf("a lead was left unproven:\n%s", all)
	}
	// the heal: a virtual patch in front of the app's mirror copy; the same nine attacks fail through it, and every
	// request the crawl saw the app answer comes back the same
	for _, want := range []string{"SOLUTION: put the virtual patch in front of the real app now", "virtual patch **PASSED**",
		"failed through it on 9 of 9 proven holes"} {
		if !strings.Contains(all, want) {
			t.Errorf("heal: missing %q", want)
		}
	}
	for _, f := range []string{scanners.PatchFile, "APPLY.md"} {
		if _, err := os.Stat(filepath.Join(healDir, "app-1", f)); err != nil {
			t.Errorf("heal file: %v", err)
		}
	}
	if strings.Contains(all, "| failed") {
		t.Errorf("a scanner failed:\n%s", all)
	}
}
