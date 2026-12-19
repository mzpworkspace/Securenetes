package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/guard"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

func openRelease(t *testing.T) {
	t.Helper()
	plans.OpenAccess = true
	t.Cleanup(func() { plans.OpenAccess = false })
	t.Setenv("SECURENETES_LICENSE", "")
	t.Setenv("SECURENETES_LICENSE_FILE", "/nonexistent/sn")
}

// In the free release nothing in the loop is locked behind a plan, and nothing asks anyone to buy.
func TestOpenReleaseRunsTheWholeLoopWithoutAPlan(t *testing.T) {
	openRelease(t)
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none")) // no mirror API server on this machine
	r := runOn(t, "--out", t.TempDir(), "--docker", "/nonexistent/docker", "../../examples/vulnerable")
	st := status(r)
	if r.Plan != "free" || st["scan"] != "done" || st["heal"] != "done" || st["lock"] != "done" {
		t.Fatalf("free release: %+v", r.Stages)
	}
	for _, s := range r.Stages {
		if s.Status == "locked" || strings.Contains(s.Summary, "plan and up") {
			t.Errorf("nothing is locked behind a plan in the free release: %s %q", s.Name, s.Summary)
		}
	}
}

// The guard switches on without a plan in the free release.
func TestOpenReleaseGuardNeedsNoPlan(t *testing.T) {
	openRelease(t)
	noMirror(t)
	repo := guardRepo(t)
	_, code, out := runGuard(t, "on", repo)
	if code != exitOK || strings.Contains(out, "buy") {
		t.Fatalf("free release guard: %d %s", code, out)
	}
	if !exists(filepath.Join(repo, guard.Script)) {
		t.Fatal("the guard's check script was not written")
	}
}

// MCP stays the open door, Free and limited, even in the free release: the guard is never reachable through it.
func TestOpenReleaseMCPStaysLimited(t *testing.T) {
	openRelease(t)
	repo := guardRepo(t)
	var b bytes.Buffer
	if code := runFree([]string{"guard", "on", repo}, &b, &b); code == exitOK {
		t.Fatalf("MCP's runner switched the guard on: %s", b.String())
	}
	if code := run([]string{"license", "status"}, io.Discard, io.Discard); code != exitOK {
		t.Fatal("license status")
	}
}

// The guard's CI script runs `license pull`; on Free in the free release it must pass, not fail the build.
func TestOpenReleaseLicensePullOnFreeSucceeds(t *testing.T) {
	openRelease(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = io.WriteString(w, `{"error":"no licence on Free"}`)
	}))
	t.Cleanup(srv.Close)
	key := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(key, []byte("snk_"+strings.Repeat("a", 43)), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code := run([]string{"license", "pull", "--server", srv.URL, "--api-key-file", key}, &out, &out)
	if code != exitOK || !strings.Contains(out.String(), "free for everyone") {
		t.Fatalf("license pull on Free: %d %s", code, out.String())
	}
}
