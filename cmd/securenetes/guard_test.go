package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/guard"
	"github.com/mzpworkspace/securenetes/internal/heal"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// copyTree copies the example infra into a fresh repo (with .git and .github), so the guard writes into a copy.
func guardRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	err := filepath.WalkDir("../../examples/vulnerable", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel("../../examples/vulnerable", p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(repo, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(repo, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{".git", ".github"} {
		if err := os.MkdirAll(filepath.Join(repo, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return repo
}

func noMirror(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	t.Setenv("SECURENETES_BILLING_URL", "")
}

func runGuard(t *testing.T, args ...string) (onResult, int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(append([]string{"guard"}, args...), &out, &errb)
	var r onResult
	if strings.Contains(strings.Join(args, " "), "--json") && code != exitNotEntitled && out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatalf("%v: %s %s", err, out.String(), errb.String())
		}
	}
	return r, code, out.String() + errb.String()
}

// Free never switches the guard on; the refusal names the plan, where to buy it and the one command after.
func TestGuardNeedsAPlanAndSaysWhereToBuyIt(t *testing.T) {
	t.Setenv("SECURENETES_LICENSE", "")
	t.Setenv("SECURENETES_LICENSE_FILE", "/nonexistent/sn")
	noMirror(t)
	repo := guardRepo(t)
	_, code, out := runGuard(t, "on", repo)
	if code != exitNotEntitled || !strings.HasPrefix(out, "SOLUTION: buy Starter or higher at "+plans.PayPage) ||
		!strings.Contains(out, "securenetes guard on PATH") {
		t.Fatalf("free: %d %s", code, out)
	}
	if exists(filepath.Join(repo, guard.Script)) {
		t.Fatal("free wrote the guard")
	}
	// a locked stage of the Free loop says where to buy, too
	var b bytes.Buffer
	run([]string{"on", "--out", t.TempDir(), "--docker", "/nonexistent/docker", repo}, &b, io.Discard)
	if !strings.Contains(b.String(), "plan and up, at "+plans.PayPage) || !strings.Contains(b.String(), "guard on "+repo) {
		t.Fatalf("free loop: %s", b.String())
	}
	// the company's own billing server, when set, is the pay page
	t.Setenv("SECURENETES_BILLING_URL", "https://billing.example.com/")
	if plans.PayURL() != "https://billing.example.com/pay" {
		t.Fatal(plans.PayURL())
	}
	t.Setenv("SECURENETES_BILLING_URL", "http://billing.example.com")
	if plans.PayURL() != plans.PayPage {
		t.Fatal("plain http billing URL used as the pay page")
	}
}

// One command after buying: the loop runs, the check every change goes through is written for this repo's CI,
// and live defence waits for --apply --context. Run twice, it reads only the company's files, never its own output.
func TestGuardOnSwitchesTheGuardOnToFitThisRepo(t *testing.T) {
	t.Setenv("SECURENETES_LICENSE", businessLicence(t))
	noMirror(t)
	repo := guardRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "Jenkinsfile"), []byte("pipeline { agent any }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, code, out := runGuard(t, "on", "--json", "--docker", "/nonexistent/docker", repo)
	st := status(r)
	if code != exitOK || st["watch"] != "done" || st["lock"] != "done" || st["fight"] != "skipped" || st["gate"] != "skipped" {
		t.Fatalf("guard on: %d %+v %s", code, r.Stages, out)
	}
	if !strings.HasPrefix(r.Headline, "Securenetes is on guard: the check on every change") ||
		!strings.Contains(r.Headline, "--apply --context CTX") {
		t.Fatalf("headline: %q", r.Headline)
	}
	for _, f := range []string{guard.Script, guard.Ignore, guard.Workflow} {
		if !guard.Ours(filepath.Join(repo, f)) {
			t.Fatalf("%s not written", f)
		}
	}
	if !exists(filepath.Join(repo, guard.Dir, guard.Out, "runtime", "auto.yaml")) {
		t.Fatal("live defence not prepared")
	}
	// not applied: the old holes are still in the real files, so nothing is locked in the repo yet
	if exists(filepath.Join(repo, heal.LockFile)) {
		t.Fatal("locked holes that are still in the real files")
	}
	var watch stage
	for _, s := range r.Stages {
		if s.Name == "watch" {
			watch = s
		}
	}
	d := strings.Join(watch.Detail, "\n")
	if !strings.Contains(d, "Jenkinsfile: add one step") || !strings.Contains(d, "SECURENETES_API_KEY") ||
		!strings.Contains(d, "--apply") {
		t.Fatalf("watch detail: %s", d)
	}
	script, _ := os.ReadFile(filepath.Join(repo, guard.Script))
	if !strings.Contains(string(script), "report --k8s '.'") {
		t.Fatalf("check reads the wrong paths: %s", script)
	}

	// again: same holes (its own output in .securenetes is never read as the company's infra), files updated
	r2, code, out := runGuard(t, "on", "--json", "--docker", "/nonexistent/docker", repo)
	if code != exitOK || scanSummary(r2) != scanSummary(r) {
		t.Fatalf("second run read its own output: %q vs %q %s", scanSummary(r2), scanSummary(r), out)
	}

	// status sees it
	var sb bytes.Buffer
	if c := run([]string{"guard", "status", repo}, &sb, io.Discard); c != exitOK ||
		!strings.Contains(sb.String(), "the guard is on in this repo") {
		t.Fatalf("status: %d %s", c, sb.String())
	}
}

func scanSummary(r onResult) string {
	for _, s := range r.Stages {
		if s.Name == "scan" {
			return s.Summary
		}
	}
	return ""
}

// The guard never overwrites a file the company wrote, never guesses the cluster, and never changes the real
// cluster before the mirror passed.
func TestGuardFailsClosed(t *testing.T) {
	t.Setenv("SECURENETES_LICENSE", businessLicence(t))
	noMirror(t)
	repo := guardRepo(t)
	theirs := filepath.Join(repo, guard.Workflow)
	if err := os.MkdirAll(filepath.Dir(theirs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(theirs, []byte("name: theirs\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, code, _ := runGuard(t, "on", "--json", "--docker", "/nonexistent/docker", repo)
	if st := status(r); code != exitFail || st["watch"] != "failed" {
		t.Fatalf("overwrote their workflow? %d %+v", code, r.Stages)
	}
	if b, _ := os.ReadFile(theirs); string(b) != "name: theirs\n" {
		t.Fatal("their workflow changed")
	}
	if _, code, out := runGuard(t, "on", "--apply", repo); code != exitNotEntitled || !strings.Contains(out, "--context") {
		t.Fatalf("--apply without a cluster: %d %s", code, out)
	}
	if _, code, _ := runGuard(t, "on", "--apply", "--context", "--kubeconfig=/x", repo); code == exitOK {
		t.Fatal("option smuggled in as a context")
	}
	os.Remove(theirs)
	r, code, _ = runGuard(t, "on", "--json", "--apply", "--context", "kind-real", "--docker", "/nonexistent/docker", repo)
	if st := status(r); code != exitFail || st["apply"] != "failed" || st["guard"] != "failed" || st["fight"] != "" {
		t.Fatalf("changed the real cluster without the mirror: %d %+v", code, r.Stages)
	}
}

// fakeKubectl stands in for kubectl: it records every call (arguments and stdin) and fails the commands listed.
func fakeKubectl(t *testing.T, fail string) string {
	t.Helper()
	bin, log := t.TempDir(), filepath.Join(t.TempDir(), "calls")
	stub := "#!/bin/sh\nprintf 'ARGS %s\\n' \"$*\" >> " + log + "\nif [ \"$5\" = '-' ]; then cat >> " + log +
		"; echo >> " + log + "; fi\ncase \"$*\" in *" + fail + "*) echo refused; exit 1;; esac\necho applied\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

// After the mirror passed: block-only defence goes on, the gate goes on with the licence handed over on stdin
// (never an argument a process list shows), approval-only defence waits for a person.
func TestGuardPutsDefenceAndGateOnTheClusterAfterTheMirror(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	lic := businessLicence(t)
	t.Setenv("SECURENETES_LICENSE", lic)
	out := t.TempDir()
	rt := filepath.Join(out, "runtime")
	_ = os.MkdirAll(rt, 0o755)
	_ = os.WriteFile(filepath.Join(rt, "auto.yaml"), []byte("kind: TracingPolicy\n"), 0o644)
	_ = os.WriteFile(filepath.Join(rt, "approval.yaml"), []byte("kind: NetworkPolicy\n"), 0o644)
	o, err := parse(spec{bools: []string{"apply"}, strs: map[string]string{"out": "", "context": "", "image": ""}},
		[]string{"--apply", "--context", "kind-real", "--out", out, "--image", "registry.example.com/securenetes:v1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	passed := true
	c := &ctx{lic: ""}

	log := fakeKubectl(t, "certificates.cert-manager.io")
	r := onResult{MirrorPassed: &passed}
	guardFight(o, &r)
	guardGate(c, o, &r)
	if st := status(r); st["fight"] != "done" || st["gate"] != "failed" || !strings.Contains(r.Stages[1].Summary, "cert-manager") {
		t.Fatalf("without cert-manager: %+v", r.Stages)
	}
	calls, _ := os.ReadFile(log)
	if !strings.Contains(string(calls), "ARGS --context kind-real apply -f "+filepath.Join(rt, "auto.yaml")) ||
		strings.Contains(string(calls), "approval.yaml") {
		t.Fatalf("calls: %s", calls)
	}

	log = fakeKubectl(t, "nothing-fails")
	r = onResult{MirrorPassed: &passed}
	guardGate(c, o, &r)
	if st := status(r); st["gate"] != "done" {
		t.Fatalf("gate: %+v", r.Stages)
	}
	calls, _ = os.ReadFile(log)
	s := string(calls)
	if strings.Contains(s, "ARGS") && strings.Contains(strings.Join(argLines(s), "\n"), strings.TrimSpace(lic)) {
		t.Fatal("licence passed as an argument")
	}
	if !strings.Contains(s, base64.StdEncoding.EncodeToString([]byte(strings.TrimSpace(lic)))) ||
		!strings.Contains(s, `"namespace":"securenetes"`) {
		t.Fatalf("licence secret not applied on stdin: %s", s)
	}
	gate, _ := os.ReadFile(filepath.Join(out, "guard", "gate.yaml"))
	if !strings.Contains(string(gate), "image: registry.example.com/securenetes:v1") {
		t.Fatal("gate image not set")
	}

	// the mirror did not pass: nothing goes on the real cluster
	log = fakeKubectl(t, "nothing-fails")
	failed := false
	r = onResult{MirrorPassed: &failed}
	guardFight(o, &r)
	guardGate(c, o, &r)
	if st := status(r); st["fight"] != "failed" || st["gate"] != "failed" {
		t.Fatalf("mirror failed: %+v", r.Stages)
	}
	if b, _ := os.ReadFile(log); len(b) != 0 {
		t.Fatalf("kubectl called before the mirror passed: %s", b)
	}
}

func argLines(s string) []string {
	var l []string
	for _, x := range strings.Split(s, "\n") {
		if strings.HasPrefix(x, "ARGS ") {
			l = append(l, x)
		}
	}
	return l
}
