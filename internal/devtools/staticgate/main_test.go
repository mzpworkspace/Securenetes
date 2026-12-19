package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f.txt")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func gate(args ...string) (int, string) {
	var out, errw bytes.Buffer
	rc := run(args, &out, &errw)
	return rc, out.String() + errw.String()
}

const baseline = "# header\ncmd/a.go: func x is unused (U1000)\ninternal/b.go: old thing (S1000)\n"

func TestNewFindingFails(t *testing.T) {
	b := write(t, baseline)
	f := write(t, "go: downloading x\ncmd/a.go:3:4: func x is unused (U1000)\ncmd/a.go:9:1: func x is unused (U1000)\n"+
		"internal/c.go:1:2: new one (SA1)\nexit status 1\n")
	rc, out := gate(b, f)
	if rc != 1 || !strings.Contains(out, "NEW FINDING (not in "+b+"): internal/c.go: new one (SA1)") {
		t.Fatalf("rc=%d %s", rc, out)
	}
	if !strings.Contains(out, "WARN baseline entry no longer reported (remove it): internal/b.go: old thing (S1000)") {
		t.Fatalf("stale baseline entries warn: %s", out)
	}
}

func TestBaselinedFindingsPass(t *testing.T) {
	b := write(t, baseline)
	f := write(t, "cmd/a.go:3:4: func x is unused (U1000)\ncmd/a.go:77:1: func x is unused (U1000)\n")
	rc, out := gate(b, f)
	if rc != 0 || !strings.Contains(out, "PASS: 1 staticcheck findings, all in baseline (2 entries)") {
		t.Fatalf("line and column changes and duplicates never churn the gate: rc=%d %s", rc, out)
	}
}

func TestUsageAndReadErrors(t *testing.T) {
	if rc, _ := gate("only-one"); rc != 2 {
		t.Fatalf("rc=%d", rc)
	}
	if rc, out := gate(filepath.Join(t.TempDir(), "nope"), "x"); rc != 2 || !strings.Contains(out, "staticgate:") {
		t.Fatalf("rc=%d %s", rc, out)
	}
}
