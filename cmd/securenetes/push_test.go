package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/pkg/dash"
	"github.com/mzpworkspace/securenetes/pkg/license"
)

// `report --push` sends the check to the company's dashboard (a real billing server here); without a key or with
// a failing server it says so and the check's own result stays the same.
func TestReportPushFillsTheDashboard(t *testing.T) {
	svc, url := billingServer(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("SECURENETES_BILLING_URL", url)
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

	kt := strings.Split(signup(t, url, "dev@shop.example"), "|")
	if _, err := license.SaveKey(kt[0]); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if code := run(append(args, "--push"), &out, &errb); code != base || !strings.Contains(errb.String(), "dashboard updated") {
		t.Fatalf("push: %d %s", code, errb.String())
	}
	o, err := svc.Overview(kt[1])
	if err != nil || len(o) != 1 || o[0].Source != "acme/shop" || o[0].Commit != "1a2b3c4d5e6f" || o[0].Counts["critical"] == 0 {
		t.Fatalf("dashboard: %+v %v", o, err)
	}
	body, _ := svc.ReportBody(kt[1], o[0].ReportID)
	r, err := dash.Parse(body)
	if err != nil || r.Graph == nil || len(r.Graph.Paths) == 0 || len(r.Graph.Choke) == 0 {
		t.Fatalf("graph did not arrive: %v", err)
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
	if o, _ := svc.Overview(kt[1]); len(o[0].Trend) != 1 {
		t.Fatal("the dry run was sent")
	}
}

// Hosts, the network between them and AWS accounts reach the dashboard too, each under its own area, and the
// server takes them: every bug a check found is on the dashboard, not only the file ones.
func TestReportPushCarriesHostsNetworkAndAWS(t *testing.T) {
	svc, url := billingServer(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("SECURENETES_BILLING_URL", url)
	t.Setenv("SECURENETES_API_KEY", "")
	t.Setenv("SECURENETES_LICENSE", "")
	kt := strings.Split(signup(t, url, "ops@shop.example"), "|")
	if _, err := license.SaveKey(kt[0]); err != nil {
		t.Fatal(err)
	}
	args := []string{"report", "--hosts", "../../examples/network", "--aws", "../../examples/aws/vulnerable",
		"--source", "infra", "-o", t.TempDir() + "/r.md"}
	var out, errb bytes.Buffer
	run(append(args, "--push"), &out, &errb)
	if !strings.Contains(errb.String(), "dashboard updated") {
		t.Fatalf("push: %s", errb.String())
	}
	o, err := svc.Overview(kt[1])
	if err != nil || len(o) != 1 {
		t.Fatalf("dashboard: %+v %v", o, err)
	}
	body, _ := svc.ReportBody(kt[1], o[0].ReportID)
	r, err := dash.Parse(body)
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
