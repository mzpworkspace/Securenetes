package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/exploited/exploitedtest"
	"github.com/mzpworkspace/securenetes/internal/rules"
	"github.com/mzpworkspace/securenetes/internal/scanners"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// TestMain keeps every test of this package off this machine's own copy of CISA KEV and FIRST EPSS (and off the
// network for them): a test that wants marks downloads into a copy of its own.
func TestMain(m *testing.M) {
	d, err := os.MkdirTemp("", "sn-kev-test-")
	if err != nil {
		panic(err)
	}
	os.Setenv("SN_KEV_DIR", d)
	os.Setenv("SN_KEV_UPDATE", "off")
	plans.OpenAccess = false // these tests check plan behaviour; open_test.go checks the open release
	code := m.Run()
	if err := os.RemoveAll(d); err != nil {
		panic(err)
	}
	os.Exit(code)
}

// `kev update --kev-file F --epss-file F` imports the feeds downloaded elsewhere; `kev status` and `kev CVE…` read
// the copy; an exploited CVE exits 2 so a script can stop on it.
func TestKEVCommand(t *testing.T) {
	d := t.TempDir()
	t.Setenv("SN_KEV_DIR", d)
	var out, errb bytes.Buffer
	if code := run([]string{"kev", "status"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "CISA KEV not downloaded") ||
		!strings.Contains(out.String(), "SOLUTION: run `securenetes kev update`") {
		t.Fatalf("empty status: %d %s %s", code, out.String(), errb.String())
	}
	out.Reset()
	if code := run([]string{"kev", "CVE-2021-44228"}, &out, &errb); code == 0 {
		t.Fatal("lookup with no copy was answered")
	}
	kevF, epssF := writeFeeds(t)
	out.Reset()
	if code := run([]string{"kev", "update", "--kev-file", kevF, "--epss-file", epssF}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "CISA KEV 2026.12.10 (2 exploited CVEs); FIRST EPSS 2026-12-10 (4 CVEs scored") {
		t.Fatalf("import: %d %s %s", code, out.String(), errb.String())
	}
	out.Reset()
	code := run([]string{"kev", "cve-2021-44228", exploitedtest.HighEPSS, "CVE-2030-12345"}, &out, &errb)
	for _, want := range []string{"CVE-2021-44228: EXPLOITED IN THE WILD (CISA KEV since 2021-12-10, used in ransomware campaigns)",
		"EPSS 99.9% chance of exploitation in the next 30 days (top 0.1% of CVEs); FIRST scores of 2026-12-10",
		"CVE-2024-0002: not on CISA KEV", "EPSS 50.0% chance",
		"CVE-2030-12345: not on CISA KEV and not scored by FIRST EPSS"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("lookup lacks %q:\n%s", want, out.String())
		}
	}
	if code != exitFailOn {
		t.Fatalf("exploited CVE exit %d", code)
	}
	if code := run([]string{"kev", "log4j"}, &out, &errb); code == 0 {
		t.Fatal("a name that is not a CVE id was accepted")
	}
}

// writeFeeds writes the feeds in CISA's and FIRST's own formats for an import.
func writeFeeds(t *testing.T) (string, string) {
	t.Helper()
	d := t.TempDir()
	rows := []map[string]string{
		{"cveID": "CVE-2021-44228", "vulnerabilityName": "Apache Log4j2 RCE", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"},
		{"cveID": "CVE-2026-136858", "vulnerabilityName": "TeamCity", "dateAdded": "2026-12-10", "knownRansomwareCampaignUse": "Unknown"},
	}
	k, _ := json.Marshal(map[string]any{"catalogVersion": "2026.12.10", "count": 2, "vulnerabilities": rows})
	var e bytes.Buffer
	w := gzip.NewWriter(&e)
	fmt.Fprint(w, "#model_version:v2026.06.15,score_date:2026-12-10T12:00:21Z\ncve,epss,percentile\n"+
		"CVE-2021-44228,0.99999,1.0\nCVE-2026-136858,0.01662,0.77767\nCVE-2024-0002,0.5,0.99\nCVE-1999-0001,0.04753,0.92221\n")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	kp, ep := filepath.Join(d, "kev.json"), filepath.Join(d, "epss.csv.gz")
	if err := os.WriteFile(kp, k, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ep, e.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return kp, ep
}

// Every surface that shows findings says what attackers do with their CVE: the terminal, the sweep's report and the
// pull-request report (which also says what the marks rest on).
func TestFindingsSayWhatAttackersDo(t *testing.T) {
	exploitedtest.Use(t)
	fs := []rules.Finding{{RuleID: "SCN001", Severity: "medium", Title: "nuclei: CVE-2021-44228 log4j", Resource: "app",
		Solution: "upgrade log4j-core", Detail: "lead"}}
	rules.MarkExploited(fs)
	var out bytes.Buffer
	c := &ctx{stdout: &out, stderr: &out}
	c.printFindings(fs, nil)
	if !strings.Contains(out.String(), "    attacks:  CVE-2021-44228 is exploited in the wild (CISA KEV, used in ransomware campaigns)") {
		t.Fatalf("terminal:\n%s", out.String())
	}
	md := sweepMarkdown(&scanners.Result{Findings: fs})
	if !strings.Contains(md, "| medium | **CVE-2021-44228 is exploited in the wild (CISA KEV, used in ransomware campaigns); EPSS 99.9%") {
		t.Fatalf("sweep report:\n%s", md)
	}
}
