package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/pkg/dash"
	"github.com/mzpworkspace/securenetes/pkg/license"
)

// `report --push` sends the check to the company's dashboard (a stand-in key server here); without a key or with
// a failing server it says so and the check's own result stays the same.
func TestReportPushFillsTheDashboard(t *testing.T) {
	ks := newKeyServer(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("SECURENETES_BILLING_URL", ks.URL)
	t.Setenv("SECURENETES_API_KEY", "")
	t.Setenv("SECURENETES_LICENSE", "")
	t.Setenv("GITHUB_REPOSITORY", "acme/shop")
	t.Setenv("GITHUB_SHA", "1a2b3c4d5e6f")

	args := []string{"report", "--k8s", "../../examples/vulnerable", "--fail-on", "high", "-o", t.TempDir() + "/r.md"}
	var out, errb bytes.Buffer
	base := run(args, &out, &errb)

	out.Reset()
	errb.Reset()
	if code := run(append(args, "--push"), &out, &errb); code != base || !strings.Contains(errb.String(), "license login") {
		t.Fatalf("push with no key changed the result or said nothing: %d vs %d %s", code, base, errb.String())
	}

	key, _ := ks.signup(t)
	if _, err := license.SaveKey(key); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if code := run(append(args, "--push"), &out, &errb); code != base || !strings.Contains(errb.String(), "dashboard updated") {
		t.Fatalf("push: %d %s", code, errb.String())
	}
	sent := ks.reports(key)
	if len(sent) != 1 {
		t.Fatalf("reports received: %d", len(sent))
	}
	body := sent[0]
	r, err := dash.Parse(body)
	if err != nil || r.Source != "acme/shop" || r.Commit != "1a2b3c4d5e6f" || r.Graph == nil || len(r.Graph.Paths) == 0 ||
		len(r.Graph.Choke) == 0 {
		t.Fatalf("report did not arrive whole: %+v %v", r, err)
	}
	critical := 0
	for _, f := range r.Findings {
		if f.Severity == "critical" {
			critical++
		}
	}
	if critical == 0 {
		t.Fatal("no critical finding arrived")
	}
	if strings.Contains(string(body), "hunter2") { // the fake password inside the example manifests
		t.Fatal("a value from the files travelled to the dashboard")
	}

	// a dry run shows exactly what would be sent and sends nothing
	errb.Reset()
	run(append(args, "--push-dry-run"), &out, &errb)
	if _, err := dash.Parse([]byte(errb.String())); err != nil {
		t.Fatalf("dry run is not the report: %v", err)
	}
	if len(ks.reports(key)) != 1 {
		t.Fatal("the dry run was sent")
	}
}

// Hosts, the network between them and AWS accounts reach the dashboard too, each under its own area, and the
// server takes them: every bug a check found is on the dashboard, not only the file ones.
func TestReportPushCarriesHostsNetworkAndAWS(t *testing.T) {
	ks := newKeyServer(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("SECURENETES_BILLING_URL", ks.URL)
	t.Setenv("SECURENETES_API_KEY", "")
	t.Setenv("SECURENETES_LICENSE", "")
	key, _ := ks.signup(t)
	if _, err := license.SaveKey(key); err != nil {
		t.Fatal(err)
	}
	args := []string{"report", "--hosts", "../../examples/network", "--aws", "../../examples/aws/vulnerable",
		"--source", "infra", "-o", t.TempDir() + "/r.md"}
	var out, errb bytes.Buffer
	run(append(args, "--push"), &out, &errb)
	if !strings.Contains(errb.String(), "dashboard updated") {
		t.Fatalf("push: %s", errb.String())
	}
	sent := ks.reports(key)
	if len(sent) != 1 {
		t.Fatalf("reports received: %d", len(sent))
	}
	r, err := dash.Parse(sent[0])
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range r.Findings {
		seen[f.Domain] = true
	}
	if !seen["network"] || !seen["aws"] {
		t.Fatalf("areas on the dashboard: %v", seen)
	}
	md, _ := os.ReadFile(args[len(args)-1])
	if !strings.Contains(string(md), "### AWS (") || !strings.Contains(string(md), "### Linux hosts and their network (") {
		t.Fatalf("the report left an area out:\n%s", md)
	}
}

func TestDomainOfNamesEveryArea(t *testing.T) {
	for rule, want := range map[string]string{"K8S001": "kubernetes", "CI001": "cicd", "DEP001": "deps",
		"HOST001": "host", "NET001": "network", "AWS001": "aws"} {
		if got := domainOf(rule); got != want || !dash.KnownDomain(got) {
			t.Errorf("%s: %s (known %v), want %s", rule, got, dash.KnownDomain(got), want)
		}
	}
}
