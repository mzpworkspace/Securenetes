package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
	"github.com/mzpworkspace/securenetes/pkg/license"
)

func businessLicence(t *testing.T) string {
	raw, err := os.ReadFile("../../testdata/license.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Kid, Pub, Business string }
	_ = json.Unmarshal(raw, &f)
	old := license.PublicKeys
	license.PublicKeys = map[string]string{f.Kid: f.Pub}
	t.Cleanup(func() { license.PublicKeys = old })
	return f.Business
}

func runOn(t *testing.T, args ...string) onResult {
	t.Helper()
	var out bytes.Buffer
	run(append([]string{"on", "--json"}, args...), &out, io.Discard)
	var r onResult
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	return r
}

func status(r onResult) map[string]string {
	m := map[string]string{}
	for _, s := range r.Stages {
		m[s.Name] = s.Status
	}
	return m
}

// Free runs the whole loop once (find, heal, mirror, apply after the mirror); the guard that stays on as long as
// a company pays (live defence, lock, gate, AI hunters) says which plan has it.
func TestFreeRunsTheLoopOnceAndLeavesTheGuardToAPlan(t *testing.T) {
	t.Setenv("SECURENETES_LICENSE", "")
	t.Setenv("SECURENETES_LICENSE_FILE", "/nonexistent/sn")
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none")) // no mirror API server on this machine
	r := runOn(t, "--out", t.TempDir(), "--docker", "/nonexistent/docker", "../../examples/vulnerable")
	st := status(r)
	if r.Plan != "free" || st["scan"] != "done" || st["heal"] != "done" || st["mirror"] == "locked" {
		t.Fatalf("free heals and mirrors: %+v", r.Stages)
	}
	if st["defend"] != "locked" || st["lock"] != "locked" {
		t.Fatalf("live defence and the lock are a plan's: %+v", r.Stages)
	}
	for _, s := range r.Stages {
		if s.Status == "locked" && !strings.Contains(s.Summary, "Starter plan and up") {
			t.Errorf("%s must name the plan: %q", s.Name, s.Summary)
		}
	}
}

func TestPaidHealsACopyLocksAndLeavesOriginals(t *testing.T) {
	tok := businessLicence(t)
	src := "../../examples/vulnerable/app.yaml"
	before, _ := os.ReadFile(src)
	out := t.TempDir()
	r := runOn(t, "--license", tok, "--out", out, "../../examples/vulnerable")
	st := status(r)
	if st["heal"] != "done" || st["lock"] != "done" || st["apply"] != "skipped" || r.Plan != "business" {
		t.Fatalf("got %+v", r.Stages)
	}
	for _, s := range r.Stages {
		if s.Name == "heal" && !bytes.Contains([]byte(s.Summary), []byte("healed 52 Kubernetes")) {
			t.Errorf("heal must close the same 52 holes as the Python engine: %s", s.Summary)
		}
	}
	after, _ := os.ReadFile(src)
	if !bytes.Equal(before, after) {
		t.Fatal("originals must not change without a passed mirror")
	}
	// the healed copy really has fewer holes, and no auto-fixable one is left
	healed := rules.Scan(k8s.Load([]string{filepath.Join(out, "kubernetes")}, io.Discard), nil)
	orig := rules.Scan(k8s.Load([]string{"../../examples/vulnerable"}, io.Discard), nil)
	if len(healed) >= len(orig) {
		t.Fatalf("healed copy %d holes, original %d", len(healed), len(orig))
	}
	for _, f := range healed {
		if f.Fixable {
			t.Errorf("auto-fixable hole left in the healed copy: %s %s", f.RuleID, f.Resource)
		}
	}
	var lock struct {
		Locked []string `json:"locked_rules"`
	}
	raw, _ := os.ReadFile(filepath.Join(out, ".securenetes-lock.json"))
	_ = json.Unmarshal(raw, &lock)
	if len(lock.Locked) == 0 {
		t.Fatal("closed rules must be locked")
	}
}

func TestPacksAutoSelect(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, ".github", "workflows"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".github", "workflows", "ci.yml"), []byte("on: push\njobs: {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`resource "aws_s3_bucket" "b" {}`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{}`), 0o644)
	r := runOn(t, "--out", t.TempDir(), dir)
	for _, want := range []string{"cicd", "cloud", "deps"} {
		if r.Packs[want] == nil {
			t.Errorf("pack %s should be selected", want)
		}
	}
	if r.Packs["kubernetes"] != nil {
		t.Error("kubernetes must not be selected without manifests")
	}
	if r.Packs["cloud"]["collector"] == nil {
		t.Error("cloud must say which collector it needs")
	}
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Real mirror (API-server twin + Docker attack/heal) passes, then --apply heals the real files.
// Runs when SN_MIRROR_CONTEXT and SN_DOCKER_MIRROR=1 are set (CI job `mirror`).
func TestRealMirrorThenApplyHealsTheRealFiles(t *testing.T) {
	ctx := os.Getenv("SN_MIRROR_CONTEXT")
	if ctx == "" || os.Getenv("SN_DOCKER_MIRROR") != "1" {
		t.Skip("set SN_MIRROR_CONTEXT and SN_DOCKER_MIRROR=1")
	}
	tok := businessLicence(t)
	company := filepath.Join(t.TempDir(), "company")
	copyTree(t, "../../examples/vulnerable", filepath.Join(company, "k8s"))
	copyTree(t, "../../examples/cicd/vulnerable", company)
	copyTree(t, "../../examples/deps/web", filepath.Join(company, "web"))
	before := len(rules.Scan(k8s.Load([]string{company}, io.Discard), nil))
	r := runOn(t, "--license", tok, "--out", t.TempDir(), "--twin-context", ctx, "--apply", company)
	var mirror stage
	for _, s := range r.Stages {
		if s.Name == "mirror" {
			mirror = s
		}
	}
	if r.MirrorPassed == nil || !*r.MirrorPassed {
		t.Fatalf("mirror must pass: %+v", mirror)
	}
	proven := false
	for _, d := range mirror.Detail {
		proven = proven || strings.HasPrefix(d, "PROVEN")
	}
	if !proven || !r.Applied {
		t.Fatalf("want a proven heal applied: %+v", r.Stages)
	}
	if after := len(rules.Scan(k8s.Load([]string{company}, io.Discard), nil)); after >= before {
		t.Fatalf("real files must have fewer holes: %d -> %d", before, after)
	}
}

func TestHostsPackHealsWithAScriptAndKeepsTheHost(t *testing.T) {
	tok := businessLicence(t)
	out := t.TempDir()
	src := "../../examples/hosts/web-01.snhost.json"
	before, _ := os.ReadFile(src)
	// no Docker here on purpose: the mirror stage must say so, never pass
	r := runOn(t, "--license", tok, "--out", out, "--docker", "/nonexistent/docker", "../../examples/hosts")
	st := status(r)
	if r.Packs["hosts"]["status"] != "on" || st["scan"] != "done" || st["heal"] != "done" || st["mirror"] != "skipped" {
		t.Fatalf("got %+v %+v", r.Packs, r.Stages)
	}
	var scan, heal string
	for _, s := range r.Stages {
		switch s.Name {
		case "scan":
			scan = s.Summary
		case "heal":
			heal = s.Summary
		}
	}
	if !strings.Contains(scan, "5 Linux host holes") || !strings.Contains(heal, "5 Linux host holes healed by a script") {
		t.Fatalf("scan %q heal %q", scan, heal)
	}
	script, err := os.ReadFile(filepath.Join(out, "hosts", "heal-web-01.sh"))
	if err != nil || !strings.Contains(string(script), "PermitRootLogin prohibit-password") {
		t.Fatalf("heal script: %v", err)
	}
	r = runOn(t, "--license", tok, "--out", out, "--docker", "/nonexistent/docker", "--apply", "../../examples/hosts")
	if status(r)["apply"] != "failed" {
		t.Fatal("without a passed mirror nothing may be applied")
	}
	after, _ := os.ReadFile(src)
	if !bytes.Equal(before, after) {
		t.Fatal("the snapshot is evidence: it never changes")
	}
}

func TestAWSPackHealsWithAScriptAndKeepsTheSnapshot(t *testing.T) {
	tok := businessLicence(t)
	out := t.TempDir()
	src := "../../examples/aws/vulnerable/acme-shop.snaws.json"
	before, _ := os.ReadFile(src)
	// no Docker here on purpose: the twin cannot run, so the mirror stage must say so, never pass
	r := runOn(t, "--license", tok, "--out", out, "--docker", "/nonexistent/docker", "../../examples/aws/vulnerable")
	st := status(r)
	if r.Packs["cloud"]["status"] != "on" || st["scan"] != "done" || st["heal"] != "done" || st["mirror"] != "skipped" {
		t.Fatalf("got %+v %+v", r.Packs, r.Stages)
	}
	var scan, heal string
	for _, s := range r.Stages {
		switch s.Name {
		case "scan":
			scan = s.Summary
		case "heal":
			heal = s.Summary
		}
	}
	if !strings.Contains(scan, "AWS holes") || !strings.Contains(heal, "healed by a script a person runs with the account's credentials") {
		t.Fatalf("scan %q heal %q", scan, heal)
	}
	script, err := os.ReadFile(filepath.Join(out, "cloud", "heal-aws-123456789012.sh"))
	if err != nil || !strings.Contains(string(script), "aws ec2 modify-instance-metadata-options") {
		t.Fatalf("heal script: %v", err)
	}
	r = runOn(t, "--license", tok, "--out", out, "--docker", "/nonexistent/docker", "--apply", "../../examples/aws/vulnerable")
	if status(r)["apply"] != "failed" {
		t.Fatal("without a passed twin nothing may be applied")
	}
	after, _ := os.ReadFile(src)
	if !bytes.Equal(before, after) {
		t.Fatal("the snapshot is evidence: it never changes")
	}
}

// The whole loop on a real AWS twin: scan, heal, twin (LocalStack in Docker) passes, then --apply hands the
// proven script to a person (the account itself never changes here). Runs when SN_DOCKER_MIRROR=1.
func TestAWSOnWithRealTwin(t *testing.T) {
	if os.Getenv("SN_DOCKER_MIRROR") != "1" {
		t.Skip("set SN_DOCKER_MIRROR=1")
	}
	tok := businessLicence(t)
	out := t.TempDir()
	r := runOn(t, "--license", tok, "--out", out, "--apply", "../../examples/aws/vulnerable")
	if r.MirrorPassed == nil || !*r.MirrorPassed {
		t.Fatalf("the twin must pass: %+v", r.Stages)
	}
	var apply stage
	for _, s := range r.Stages {
		if s.Name == "apply" {
			apply = s
		}
	}
	if apply.Status != "done" || !strings.Contains(strings.Join(apply.Detail, "\n"), "run with the account's credentials") {
		t.Fatalf("apply must hand the proven AWS heal to a person: %+v", apply)
	}
}

func TestIaCWithoutAWSSnapshotWaitsForTheCollector(t *testing.T) {
	tok := businessLicence(t)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`resource "aws_s3_bucket" "b" {}`), 0o644)
	r := runOn(t, "--license", tok, "--out", t.TempDir(), dir)
	if r.Packs["cloud"]["status"] != "collector needed" || !strings.Contains(r.Packs["cloud"]["collector"].(string), "collect aws") {
		t.Fatalf("Terraform alone is not a read account: %+v", r.Packs["cloud"])
	}
}

func TestHostEvidenceWithoutSnapshotWaitsForTheCollector(t *testing.T) {
	tok := businessLicence(t)
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "ssh"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "ssh", "sshd_config"), []byte("PermitRootLogin yes\n"), 0o644)
	r := runOn(t, "--license", tok, "--out", t.TempDir(), dir)
	if r.Packs["hosts"]["status"] != "collector needed" {
		t.Fatalf("a config file alone is not a read host: %+v", r.Packs["hosts"])
	}
}

func TestHuntWithoutAModelKeySaysHow(t *testing.T) {
	tok := businessLicence(t)
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("AWS_BEARER_TOKEN_BEDROCK", "")
	t.Setenv("SECURENETES_API_KEY", "")
	for _, k := range []string{"OPENAI_API_KEY", "GEMINI_API_KEY", "DEEPSEEK_API_KEY"} {
		t.Setenv(k, "")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir()) // no company key or model connected on this machine
	var out, errb bytes.Buffer
	code := run([]string{"hunt", "--license", tok, "../../examples/hosts"}, &out, &errb)
	if code == 0 || !strings.Contains(errb.String(), "securenetes ai connect claude") || !strings.Contains(errb.String(), "license login") {
		t.Fatalf("code %d: %s", code, errb.String())
	}
}

func TestNetworkOfSnapshotsHealsBetweenSegments(t *testing.T) {
	tok := businessLicence(t)
	out := t.TempDir()
	// no Docker here on purpose: the mirror stage must say so, never pass
	r := runOn(t, "--license", tok, "--out", out, "--docker", "/nonexistent/docker", "../../examples/network")
	st := status(r)
	if r.Packs["hosts"]["status"] != "on" || st["heal"] != "done" || st["mirror"] != "skipped" {
		t.Fatalf("got %+v %+v", r.Packs, r.Stages)
	}
	for _, s := range r.Stages {
		if s.Name == "scan" && !strings.Contains(s.Summary, "5 Linux host holes") {
			t.Fatalf("scan: %s (4 between segments + 1 open by default)", s.Summary)
		}
	}
	db, err := os.ReadFile(filepath.Join(out, "hosts", "heal-net-db.sh"))
	if err != nil || !strings.Contains(string(db), "tcp dport 5432 ip saddr { 10.77.1.10, 10.77.2.0/24 } accept") {
		t.Fatalf("network heal for db: %v\n%s", err, db)
	}
	if _, err := os.Stat(filepath.Join(out, "hosts", "heal-net-web.sh")); err != nil {
		t.Fatal("web's SSH answers other segments: it gets a network heal too")
	}
}

// `securenetes normal|deep|ultra PATH` is the whole loop with a check of that length: the same as `on --mode`.
func TestThreeChecksAreThreeCommands(t *testing.T) {
	t.Setenv("SECURENETES_LICENSE", "")
	t.Setenv("SECURENETES_LICENSE_FILE", "/nonexistent/sn")
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	for _, m := range []string{"normal", "deep", "ultra"} {
		var out bytes.Buffer
		run([]string{m, "--json", "--out", t.TempDir(), "--docker", "/nonexistent/docker", "../../examples/vulnerable"}, &out, io.Discard)
		var r onResult
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatalf("%s: %v: %s", m, err, out.String())
		}
		st := status(r)
		if st["scan"] != "done" || st["heal"] != "done" || st["sweep"] != "failed" {
			t.Fatalf("%s: %+v", m, r.Stages)
		}
		for _, s := range r.Stages {
			if s.Name == "sweep" && !strings.Contains(s.Summary, "Docker") {
				t.Fatalf("%s: the check names what it needs: %+v", m, s)
			}
		}
	}
	var errb bytes.Buffer
	if code := run([]string{"deep", ".", "--mode", "ultra"}, io.Discard, &errb); code == 0 || !strings.Contains(errb.String(), "already sets") {
		t.Fatalf("deep --mode ultra: %d %s", code, errb.String())
	}
}
