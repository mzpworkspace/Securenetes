package scanners

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func hostScanner() *Scanner {
	s := good()
	s.Name, s.Target, s.Network, s.Args, s.Rule, s.Domain = "hostscan", Host, "", []string{"rootfs", "{in}"}, "SCN950", "host"
	return s
}

func cloudScanner() *Scanner {
	s := good()
	s.Name, s.Target, s.Network, s.Args, s.Rule, s.Domain = "cloudscan", Cloud, "", []string{"--config", "{in}"}, "SCN951", "cloud"
	s.Egress = []string{"sts.amazonaws.com:443", "iam.amazonaws.com:443"}
	return s
}

func netScanner() *Scanner {
	s := good()
	s.Name, s.Target, s.Network, s.Args, s.Rule, s.Domain = "netscan", Network, "", []string{"-host", "{host}"}, "SCN952", "network"
	return s
}

func TestNewTargetsLoad(t *testing.T) {
	if _, err := build([]*Scanner{hostScanner(), cloudScanner(), netScanner()}); err != nil {
		t.Fatal(err)
	}
	for _, tg := range []string{Cloud, Cluster, Host, Events, Identity, SaaS, Package} {
		if !InputTarget(tg) || EndpointTarget(tg) {
			t.Errorf("%s should be an input target", tg)
		}
	}
	for _, tg := range []string{Web, Network, Datastore, AI} {
		if !EndpointTarget(tg) || InputTarget(tg) {
			t.Errorf("%s should be an endpoint target", tg)
		}
	}
}

func TestCatalogGateRefusesUnsafeNewEntries(t *testing.T) {
	for name, mk := range map[string]func() *Scanner{
		"unknown target":             func() *Scanner { s := good(); s.Target = "mainframe"; return s },
		"unknown licence":            func() *Scanner { s := good(); s.Licence = "Proprietary EULA"; return s },
		"licence with a fake prefix": func() *Scanner { s := good(); s.Licence = "MITish (trust me)"; return s },
		"no outcome":                 func() *Scanner { s := good(); s.Outcome = ""; return s },
		"bad outcome":                func() *Scanner { s := good(); s.Outcome = "ignore"; return s },
		"cloud without egress":       func() *Scanner { s := cloudScanner(); s.Egress = nil; return s },
		"egress on a host scanner":   func() *Scanner { s := hostScanner(); s.Egress = []string{"x.example:443"}; return s },
		"egress not host:port":       func() *Scanner { s := cloudScanner(); s.Egress = []string{"https://sts.amazonaws.com"}; return s },
		"egress with a wildcard":     func() *Scanner { s := cloudScanner(); s.Egress = []string{"*.amazonaws.com:443"}; return s },
		"network on a host scanner":  func() *Scanner { s := hostScanner(); s.Network = "internet"; return s },
		"repo placeholder on host":   func() *Scanner { s := hostScanner(); s.Args = []string{"{src}"}; return s },
		"input placeholder on net":   func() *Scanner { s := netScanner(); s.Args = []string{"{in}"}; return s },
		"web-only placeholder on ai": func() *Scanner {
			s := netScanner()
			s.Target, s.Args, s.Domain, s.Rule = AI, []string{"{targets}"}, "ai", "SCN953"
			return s
		},
		"crawler with an outcome": func() *Scanner { s := crawler(); s.Outcome = OutcomePlan; return s },
		"host field map without file": func() *Scanner {
			s := hostScanner()
			s.Format, s.Output, s.Fields = JSON, "-", &FieldMap{ID: "id", URL: "u", Default: "high"}
			return s
		},
		"network field map without url": func() *Scanner {
			s := netScanner()
			s.Format, s.Output, s.Fields = JSON, "-", &FieldMap{ID: "id", File: "f", Default: "high"}
			return s
		},
	} {
		if _, err := build([]*Scanner{mk()}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEveryCatalogLicenceIsOnTheAllowList(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range c.Scanners {
		if !licences[LicenceID(s.Licence)] {
			t.Errorf("%s: licence %q (id %q) not on the allow-list", s.Name, s.Licence, LicenceID(s.Licence))
		}
		if !s.Crawler() && !outcomes[s.Outcome] {
			t.Errorf("%s: no outcome", s.Name)
		}
	}
	for in, want := range map[string]string{
		"AGPL-3.0 (run unmodified in its own container)":        "AGPL-3.0",
		"LGPL-2.1 (engine) / rules under their own terms":       "LGPL-2.1",
		"Nmap Public Source License (run as its own container)": "Nmap Public Source License",
		"MIT": "MIT",
	} {
		if got := LicenceID(in); got != want {
			t.Errorf("LicenceID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestInputsAreCheckedBeforeAnythingRuns(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "snap")
	if err := os.Mkdir(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	c, err := build([]*Scanner{hostScanner()})
	if err != nil {
		t.Fatal(err)
	}
	docker := fakeDocker(t, dir)
	for name, in := range map[string]Input{
		"repo is not an input":   {Target: Repo, Name: "x", Path: snap},
		"unknown target":         {Target: "mainframe", Name: "x", Path: snap},
		"no name":                {Target: Host, Path: snap},
		"host input with a url":  {Target: Host, Name: "x", URL: "http://a"},
		"missing path":           {Target: Host, Name: "x", Path: filepath.Join(dir, "nope")},
		"network without mirror": {Target: Network, Name: "x", URL: "10.0.0.5"},
		"allow on a host input":  {Target: Host, Name: "x", Path: snap, Allow: []string{"a.example:443"}},
		"allow not host:port":    {Target: Cluster, Name: "x", Path: snap, Allow: []string{"https://k8s:6443"}},
	} {
		p := Plan{Mode: Normal, Docker: docker, Work: t.TempDir(), Cache: t.TempDir(), Inputs: []Input{in}}
		if _, err := c.Execute(context.Background(), p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "calls")); len(b) > 0 {
		t.Fatalf("docker ran for a refused input:\n%s", b)
	}
}

// egressDocker fakes docker for the network commands, the egress proxy and a scanner that writes the SARIF fixture.
func egressDocker(t *testing.T, dir string) []string {
	t.Helper()
	fakeDocker(t, dir) // writes fixture.sarif
	script := filepath.Join(dir, "docker-egress")
	body := `#!/bin/sh
echo "$@" >> "` + filepath.Join(dir, "calls") + `"
case "$1" in
  network|rm|image) exit 0;;
  exec) case "$*" in *proc/net*) echo 1;; *access.log*) echo "1 1 1 TCP_TUNNEL/200 1 CONNECT sts.amazonaws.com:443 - x -";; esac; exit 0;;
  run) case "$*" in *" -d "*) echo cid; exit 0;; esac
    out=""; prev=""
    for a in "$@"; do case "$prev" in -v) case "$a" in *:/out:rw) out="${a%%:/out:rw}";; esac;; esac; prev="$a"; done
    cp "` + filepath.Join(dir, "fixture.sarif") + `" "$out/o.sarif"; exit 0;;
esac
exit 0
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{script}
}

func TestInputTargetsRunReadOnlyAndOffline(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "web-1 snapshot")
	if err := os.Mkdir(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	c, err := build([]*Scanner{hostScanner()})
	if err != nil {
		t.Fatal(err)
	}
	p := Plan{Mode: Normal, Docker: egressDocker(t, dir), Work: t.TempDir(), Cache: t.TempDir(),
		Inputs: []Input{{Target: Host, Name: "web-1", Path: snap}}}
	res, err := c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Runs) != 1 || res.Runs[0].Status != "done" || res.Runs[0].Target != "web-1" || len(res.Findings) != 1 {
		t.Fatalf("result: %+v %+v", res.Runs, res.Findings)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "calls"))
	calls := string(b)
	abs, _ := filepath.Abs(snap)
	for _, want := range []string{"-v " + abs + ":/in:ro", "--network none", "rootfs /in"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in:\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "network create") {
		t.Fatalf("a scanner with no egress got a network:\n%s", calls)
	}
}

func TestProviderTargetsReachOnlyTheirAllowedHosts(t *testing.T) {
	dir := t.TempDir()
	creds := filepath.Join(dir, "aws")
	if err := os.Mkdir(creds, 0o700); err != nil {
		t.Fatal(err)
	}
	c, err := build([]*Scanner{cloudScanner()})
	if err != nil {
		t.Fatal(err)
	}
	p := Plan{Mode: Normal, Docker: egressDocker(t, dir), Work: t.TempDir(), Cache: t.TempDir(),
		Inputs: []Input{{Target: Cloud, Name: "aws-prod-readonly", Path: creds, Allow: []string{"ec2.ap-south-1.amazonaws.com:443"}}}}
	res, err := c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	r := res.Runs[0]
	if r.Status != "done" || r.Egress != "reached only sts.amazonaws.com:443 (1)" {
		t.Fatalf("run: %+v", r)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "calls"))
	calls := string(b)
	m := regexp.MustCompile(`network create --internal --label securenetes.io/scan=1 (sn-egress-net-\S+)`).FindStringSubmatch(calls)
	if m == nil {
		t.Fatalf("no internal network was made:\n%s", calls)
	}
	net := m[1]
	for _, want := range []string{
		"network connect --alias sn-egress-",  // the proxy joins the scanner's network
		"--network " + net,                    // the scanner sits only on it
		"-e HTTPS_PROXY=http://sn-egress-",    // and goes out only through the proxy
		"-v " + mustAbs(t, creds) + ":/in:ro", // the credentials are read-only
		"network rm " + net,                   // and the network is gone after
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in:\n%s", want, calls)
		}
	}
	conf, err := filepath.Glob(filepath.Join(p.Work, "*", "squid.conf"))
	if err == nil && len(conf) > 0 {
		t.Fatalf("the proxy config outlived the run: %v", conf)
	}
	run := calls[strings.Index(calls, "run --rm"):]
	if !strings.Contains(run, "network rm "+net) || strings.Index(calls, "network create") > strings.Index(calls, "run --rm") {
		t.Fatalf("network must exist before the scanner and go after it:\n%s", calls)
	}
}

func TestSquidAllowsExactlyTheProviderHosts(t *testing.T) {
	conf := squidConf([]string{"sts.amazonaws.com:443", "iam.amazonaws.com:443"}, "")
	for _, want := range []string{"dstdomain iam.amazonaws.com", "dstdomain sts.amazonaws.com", "http_access deny all"} {
		if !strings.Contains(conf, want) {
			t.Errorf("squid.conf misses %q:\n%s", want, conf)
		}
	}
	if strings.Count(conf, "http_access allow") != 2 {
		t.Fatalf("squid.conf allows more than the two hosts:\n%s", conf)
	}
}

func TestEndpointTargetsRunOnTheMirror(t *testing.T) {
	dir := t.TempDir()
	c, err := build([]*Scanner{netScanner()})
	if err != nil {
		t.Fatal(err)
	}
	p := Plan{Mode: Normal, Docker: egressDocker(t, dir), Work: t.TempDir(), Cache: t.TempDir(), Net: "sn-mirror",
		Inputs: []Input{{Target: Network, Name: "db segment", URL: "10.20.0.5:5432"}}}
	res, err := c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if res.Runs[0].Status != "done" {
		t.Fatalf("run: %+v", res.Runs[0])
	}
	b, _ := os.ReadFile(filepath.Join(dir, "calls"))
	calls := string(b)
	if !strings.Contains(calls, "--network sn-mirror") || !strings.Contains(calls, "-host 10.20.0.5") {
		t.Fatalf("endpoint scanner not on the mirror with its host:\n%s", calls)
	}
}

func mustAbs(t *testing.T, p string) string {
	t.Helper()
	a, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// A JSON-lines tool that exits 0 after a fatal error (projectdiscovery tools print FTL) failed; it did not find
// "nothing".
func TestJSONLinesFatalIsAFailureNotNothing(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "docker")
	body := "#!/bin/sh\ncase \"$1\" in rm) exit 0;; esac\necho '[FTL] Could not run enumeration: no valid ipv4 or ipv6 targets were found' >&2\nexit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	s := netScanner()
	s.Format, s.Output, s.Fields = JSON, "-", &FieldMap{ID: "port", URL: "host", Default: "info"}
	c, err := build([]*Scanner{s})
	if err != nil {
		t.Fatal(err)
	}
	p := Plan{Mode: Normal, Docker: []string{script}, Work: t.TempDir(), Cache: t.TempDir(), Net: "sn-mirror",
		Inputs: []Input{{Target: Network, Name: "web", URL: "web-1"}}}
	res, err := c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if r := res.Runs[0]; r.Status != "failed" || !strings.Contains(r.Note, "FTL") {
		t.Fatalf("a fatal exit 0 was read as nothing found: %+v", r)
	}
}

// With Docker (SN_DOCKER_MIRROR=1, as the CI mirror job sets): the shipped naabu entry runs for real through the
// engine against a container on an internal network, finds its open port, and nothing on a quiet one.
func TestRealNaabuOnTheMirror(t *testing.T) {
	if os.Getenv("SN_DOCKER_MIRROR") != "1" {
		t.Skip("NOT RUN: set SN_DOCKER_MIRROR=1 with Docker to run naabu for real")
	}
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	net := "sn-a1-" + randName()[len("sn-"):]
	sh := func(args ...string) string {
		out, err := exec.Command("docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	sh("network", "create", "--internal", net)
	t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", net).Run() })
	web, quiet := net+"-web", net+"-quiet"
	sh("run", "-d", "--rm", "--name", web, "--network", net, "busybox:1.36", "sh", "-c", "mkdir -p /w && echo ok > /w/i && httpd -f -p 8080 -h /w")
	sh("run", "-d", "--rm", "--name", quiet, "--network", net, "busybox:1.36", "sleep", "300")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", web, quiet).Run() })
	p := Plan{Mode: Normal, Docker: []string{"docker"}, Work: t.TempDir(), Cache: t.TempDir(), Net: net, Only: []string{"naabu"},
		Inputs: []Input{{Target: Network, Name: "web", URL: web}, {Target: Network, Name: "quiet", URL: quiet}}}
	res, err := c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Runs) != 2 || res.Runs[0].Status != "done" || res.Runs[1].Status != "done" {
		t.Fatalf("runs: %+v", res.Runs)
	}
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "8080") || res.Findings[0].RuleID != "SCN301" {
		t.Fatalf("findings: %+v", res.Findings)
	}
}
