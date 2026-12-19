package scanners

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func agentScanner() *Scanner {
	return &Scanner{Name: "swarm", Mode: "deep", Target: Web,
		Build: &Build{Git: "https://github.com/x/y", Commit: strings.Repeat("a", 40)},
		Args:  []string{"scan", "{url}", "{model}"}, Output: "*.json", Format: SwarmJSON, Estimate: "1m", Timeout: "2m",
		Rule: "SCN931", Domain: "web", Techniques: []string{"T1190"}, Solution: "fix", Licence: "AGPL-3.0", URL: "https://x", Outcome: OutcomeHeal,
		Model: []ModelOption{
			{When: "SN_TEST_KEY_A", Env: map[string]string{"AGENT_KEY": "SN_TEST_KEY_A"}, Set: map[string]string{"AGENT_PROVIDER": "claude"},
				Args: []string{"--provider", "claude"}, Egress: []string{"api.anthropic.com:443"}},
			{When: "SN_TEST_LOCAL", Env: map[string]string{"AGENT_MODEL": "SN_TEST_LOCAL"}, Egress: []string{"host.docker.internal:11434"}},
		}}
}

// An agent entry may reach its model and nothing else, carries no secret, and is built only from a full commit.
func TestCatalogAgentEntries(t *testing.T) {
	if _, err := build([]*Scanner{agentScanner()}); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Scanner){
		"a key in the catalog":     func(s *Scanner) { s.Model[0].Set["AGENT_API_KEY"] = "sk-live" },
		"a token in the catalog":   func(s *Scanner) { s.Model[0].Set["GH_TOKEN"] = "x" },
		"egress anywhere":          func(s *Scanner) { s.Model[0].Egress = nil },
		"egress without a port":    func(s *Scanner) { s.Model[0].Egress = []string{"api.anthropic.com"} },
		"egress to a wildcard":     func(s *Scanner) { s.Model[0].Egress = []string{"*.example.com:443"} },
		"a tag, not a commit":      func(s *Scanner) { s.Build.Commit = "v1.2.3" },
		"a Dockerfile outside":     func(s *Scanner) { s.Build.Dockerfile = "../../Dockerfile" },
		"built and pulled":         func(s *Scanner) { s.Image = "a/b:1@sha256:" + strings.Repeat("a", 64) },
		"an agent on the repo":     func(s *Scanner) { s.Target = Repo; s.Network = "none"; s.Args = []string{"{src}", "{model}"} },
		"model args with no place": func(s *Scanner) { s.Args = []string{"scan", "{url}"} },
		"a placeholder in args":    func(s *Scanner) { s.Model[0].Args = []string{"{url}"} },
		"unnamed variable":         func(s *Scanner) { s.Model[0].When = "lower case" },
		"a secret in a file":       func(s *Scanner) { s.Model[0].Files = map[string]string{"/etc/c.yaml": "api_key: x"} },
		"a file outside":           func(s *Scanner) { s.Model[0].Files = map[string]string{"../c.yaml": "x"} },
	} {
		s := agentScanner()
		mut(s)
		if _, err := build([]*Scanner{s}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// the real catalog: every agent pinned to a commit, every way to a model named
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	agents := 0
	for _, s := range c.Scanners {
		if s.Agent() {
			agents++
			if s.Build == nil && s.Image == "" {
				t.Errorf("%s: no image", s.Name)
			}
		}
	}
	if agents == 0 {
		t.Fatal("no AI agent in the catalog")
	}
}

func TestPickModelAndArgs(t *testing.T) {
	s := agentScanner()
	t.Setenv("SN_TEST_KEY_A", "")
	t.Setenv("SN_TEST_LOCAL", "")
	_, err := s.pickModel()
	if _, ok := err.(errSkip); !ok || !strings.Contains(err.Error(), "SN_TEST_KEY_A, SN_TEST_LOCAL") {
		t.Fatalf("no key: %v", err)
	}
	t.Setenv("SN_TEST_LOCAL", "qwen")
	m, err := s.pickModel()
	if err != nil || m.When != "SN_TEST_LOCAL" {
		t.Fatalf("local: %+v %v", m, err)
	}
	t.Setenv("SN_TEST_KEY_A", "sk-secret-value")
	if m, _ = s.pickModel(); m.When != "SN_TEST_KEY_A" {
		t.Fatalf("the first option with a key wins: %+v", m)
	}
	m.Files = map[string]string{"/etc/agent/config.yaml": "endpoint: http://host.docker.internal:1234\n"}
	args, env, err := agentArgs(m, "http://sn-egress-x:3128", []App{{URL: "http://app-1:80"}}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(args, " "), ":/etc/agent/config.yaml:ro") {
		t.Fatalf("config file not mounted: %v", args)
	}
	line := strings.Join(args, " ")
	if strings.Contains(line, "sk-secret-value") {
		t.Fatalf("the key is on the command line: %s", line)
	}
	for _, want := range []string{"-e AGENT_KEY", "-e AGENT_PROVIDER=claude", "-e HTTPS_PROXY=http://sn-egress-x:3128",
		"-e NO_PROXY=localhost,127.0.0.1,app-1"} {
		if !strings.Contains(line, want) {
			t.Errorf("missing %q in %s", want, line)
		}
	}
	if len(env) != 1 || env[0] != "AGENT_KEY=sk-secret-value" {
		t.Fatalf("env: %v", env)
	}
}

func TestEgressAllowsOnlyTheModel(t *testing.T) {
	conf := squidConf([]string{"api.anthropic.com:443", "host.docker.internal:11434"}, "")
	for _, want := range []string{"acl sn_dst_0 dstdomain api.anthropic.com\nacl sn_port_0 port 443\nhttp_access allow sn_dst_0 sn_port_0",
		"acl sn_dst_1 dstdomain host.docker.internal\nacl sn_port_1 port 11434", "http_access deny all\n", "forwarded_for delete"} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in:\n%s", want, conf)
		}
	}
	if strings.Index(conf, "http_access deny all") < strings.LastIndex(conf, "http_access allow") || strings.Contains(conf, "cache_peer") {
		t.Fatalf("deny must come last, and no parent unless asked:\n%s", conf)
	}
	if c := squidConf([]string{"api.anthropic.com:443"}, "proxy.corp:3128"); !strings.Contains(c, "cache_peer proxy.corp parent 3128") ||
		!strings.Contains(c, "never_direct allow all") {
		t.Fatalf("parent:\n%s", c)
	}
	log := strings.Join([]string{
		"1796962889.699 12 172.22.0.3 TCP_TUNNEL/200 5120 CONNECT api.anthropic.com:443 - HIER_DIRECT/1.2.3.4 -",
		"1796962889.799 12 172.22.0.3 TCP_TUNNEL/200 5120 CONNECT api.anthropic.com:443 - HIER_DIRECT/1.2.3.4 -",
		"1796962889.906 0 172.22.0.3 TCP_DENIED/403 3394 CONNECT evil.example:443 - HIER_NONE/- text/html",
		"1796962889.906 0 172.22.0.3 TCP_DENIED/403 3394 GET http://169.254.169.254/latest/meta-data - HIER_NONE/- text/html",
	}, "\n")
	if got := egressSummary(log); got != "reached only api.anthropic.com:443 (2); refused: 169.254.169.254 (1), evil.example:443 (1)" {
		t.Fatalf("summary: %q", got)
	}
	if got := egressSummary(""); got != "reached nothing outside the mirror" {
		t.Fatalf("empty: %q", got)
	}
}

func TestSwarmClaimsAreLeadsTheMirrorCanReplay(t *testing.T) {
	raw := `{"findings":[
	 {"title":"SQL Injection in item lookup","severity":"critical","cwe":"CWE-89","affected_components":["http://app-1:80/item?id=1"],
	  "remediation":"Use parameterised queries.","references":["https://cwe.mitre.org/data/definitions/89.html"],
	  "reproduce":{"http_request":"GET /item?id=1%27%20OR%20%271%27=%271 HTTP/1.1\r\nHost: app-1\r\n\r\n"}},
	 {"title":"Reflected Cross-Site Scripting in note form","severity":"high","affected_components":["http://app-1:80/note"],
	  "reproduce":{"http_request":"POST /note HTTP/1.1\r\nHost: app-1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nmsg=%3Cscript%3E"}},
	 {"title":"Missing security headers","severity":"low","affected_components":["http://app-1:80/"]},
	 {"title":"SQL injection with two fields","severity":"high","cwe":"CWE-89","affected_components":["http://app-1:80/s?a=1&b=2"]}
	]}`
	leads, err := Parse(SwarmJSON, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 4 {
		t.Fatalf("leads: %+v", leads)
	}
	if l := leads[0]; l.Kind != "sql" || l.Method != "GET" || l.Path != "/item" || l.Param != "id" || l.Severity != "critical" ||
		l.Fix != "Use parameterised queries." || !strings.HasPrefix(l.Ref, "https://cwe.mitre.org") {
		t.Fatalf("sql: %+v", l)
	}
	if l := leads[1]; l.Kind != "xss" || l.Method != "POST" || l.Path != "/note" || l.Param != "msg" {
		t.Fatalf("form xss (kind from the title): %+v", l)
	}
	if l := leads[2]; l.Kind != "" || l.Param != "" {
		t.Fatalf("headers are a lead, not replayed: %+v", l)
	}
	if l := leads[3]; l.Kind != "" { // two fields: it cannot tell which, so it does not guess
		t.Fatalf("two fields: %+v", l)
	}
	if _, err := Parse(SwarmJSON, []byte("not json")); err == nil {
		t.Fatal("garbage parsed")
	}
}

// A run of an agent with a fake docker: the egress proxy starts on the mirror's network before the agent and is
// gone after it; the agent gets the proxy and the model's variable names, never the key's value; with no key it is
// skipped, not failed.
func TestAgentRunsBehindTheEgressProxy(t *testing.T) {
	dir := t.TempDir()
	logf := filepath.Join(dir, "calls")
	script := filepath.Join(dir, "docker")
	body := `#!/bin/sh
echo "$* || AGENT_KEY=$AGENT_KEY" >> ` + logf + `
case "$1" in
  image) exit 0;;
  exec) case "$*" in *proc/net*) echo 1;; *access.log*) echo "1 1 1 TCP_TUNNEL/200 1 CONNECT api.anthropic.com:443 - x -";; esac; exit 0;;
  run) case "$*" in *" -d "*) echo cid; exit 0;; esac
    out=""; prev=""
    for a in "$@"; do [ "$prev" = -v ] && case "$a" in *:/out:rw) out="${a%%:/out:rw}";; esac; prev="$a"; done
    echo '{"findings":[{"title":"Reflected XSS","severity":"high","cwe":"CWE-79","affected_components":["http://app-1:80/search?q=a"]}]}' > "$out/r.json"
    exit 0;;
esac
exit 0
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	s := agentScanner()
	s.Output = "*.json"
	c, err := build([]*Scanner{s})
	if err != nil {
		t.Fatal(err)
	}
	p := Plan{Mode: Deep, Docker: []string{script}, Work: t.TempDir(), Cache: t.TempDir(), Net: "sn-mirror",
		Apps: []App{{Name: "shop", URL: "http://app-1:80"}}}
	t.Setenv("SN_TEST_LOCAL", "")
	t.Setenv("SN_TEST_KEY_A", "")
	res, err := c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if r := res.Runs[0]; r.Status != "skipped" || !strings.Contains(r.Note, "needs a model") {
		t.Fatalf("no key: %+v", r)
	}
	t.Setenv("SN_TEST_KEY_A", "sk-secret-value")
	if res, err = c.Execute(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	r := res.Runs[0]
	if r.Status != "done" || r.Leads != 1 || r.Egress != "reached only api.anthropic.com:443 (1)" {
		t.Fatalf("run: %+v", r)
	}
	b, _ := os.ReadFile(logf)
	calls := string(b)
	for _, want := range []string{"network connect --alias sn-egress-", "-e HTTPS_PROXY=http://sn-egress-", "-e AGENT_KEY ",
		"--network sn-mirror", "--provider claude", "securenetes-build/swarm:aaaaaaaaaaaa"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in:\n%s", want, calls)
		}
	}
	for _, ln := range strings.Split(calls, "\n") {
		line, envPart, _ := strings.Cut(ln, " || ")
		if strings.Contains(line, "sk-secret-value") {
			t.Fatalf("the key is on a docker command line: %s", line)
		}
		if strings.HasPrefix(line, "run --rm") && !strings.Contains(envPart, "sk-secret-value") {
			t.Fatalf("the agent's docker did not get the key in its environment: %s", ln)
		}
	}
	if strings.Index(calls, "network connect") > strings.Index(calls, "run --rm") ||
		!strings.Contains(calls[strings.Index(calls, "run --rm"):], "rm -f sn-") {
		t.Fatalf("the proxy must start before the agent and go after it:\n%s", calls)
	}
}

// The catalog's model is the default; this machine's SN_AGENT_MODEL, when set, names another.
func TestAgentModelDefaultAndOverride(t *testing.T) {
	m := &ModelOption{When: "SN_TEST_KEY_A", Env: map[string]string{"AGENT_KEY": "SN_TEST_KEY_A", "AGENT_MODEL": "SN_TEST_MODEL"},
		Set: map[string]string{"AGENT_MODEL": "claude-opus-5-5"}, Egress: []string{"api.anthropic.com:443"}}
	t.Setenv("SN_TEST_KEY_A", "sk-x")
	t.Setenv("SN_TEST_MODEL", "")
	args, env, err := agentArgs(m, "http://p:3128", nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if line := strings.Join(args, " "); !strings.Contains(line, "-e AGENT_MODEL=claude-opus-5-5") || strings.Contains(line, "-e AGENT_MODEL ") ||
		len(env) != 1 {
		t.Fatalf("default: %s %v", line, env)
	}
	t.Setenv("SN_TEST_MODEL", "claude-sonnet-5-5")
	args, env, _ = agentArgs(m, "http://p:3128", nil, t.TempDir())
	if line := strings.Join(args, " "); strings.Contains(line, "AGENT_MODEL=claude-opus-5-5") || !strings.Contains(line, "-e AGENT_MODEL") ||
		!strings.Contains(strings.Join(env, " "), "AGENT_MODEL=claude-sonnet-5-5") {
		t.Fatalf("override: %s %v", line, env)
	}
}
