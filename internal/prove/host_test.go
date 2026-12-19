package prove

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/host"
	"github.com/mzpworkspace/securenetes/pkg/agent"
)

// vulnerableHost is an Ubuntu 24.04 web server with every hole the host rules know.
func vulnerableHost() *host.Snapshot {
	s := &host.Snapshot{Kind: host.Kind, Hostname: "web-01", OS: host.OS{ID: "ubuntu", VersionID: "24.04", Name: "Ubuntu 24.04.1 LTS"},
		Users: []host.User{
			{Name: "root", UID: 0, GID: 0, Home: "/root", Shell: "/bin/bash", Password: host.PwSet, Groups: []string{"root"}},
			{Name: "alice", UID: 1000, GID: 1000, Home: "/home/alice", Shell: "/bin/bash", Password: host.PwSet, Groups: []string{"alice", "sudo"}},
			{Name: "bob", UID: 1001, GID: 1001, Home: "/home/bob", Shell: "/bin/bash", Password: host.PwSet, Groups: []string{"bob", "devs"}},
			{Name: "guest", UID: 1002, GID: 1002, Home: "/home/guest", Shell: "/bin/bash", Password: host.PwEmpty, Groups: []string{"guest"}},
			{Name: "svc", UID: 998, GID: 998, Home: "/var/lib/svc", Shell: "/usr/sbin/nologin", Password: host.PwLocked, Groups: []string{"svc"}},
		},
		SSHD: []host.File{
			{Path: "/etc/ssh/sshd_config", Content: "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nPasswordAuthentication yes\n" +
				"KbdInteractiveAuthentication no\nUsePAM yes\nSubsystem sftp /usr/lib/openssh/sftp-server\n"},
			{Path: "/etc/ssh/sshd_config.d/50-cloud.conf", Content: "PermitRootLogin yes\nPermitEmptyPasswords yes\n"},
		},
		Sudoers: []host.File{
			{Path: "/etc/sudoers", Content: "Defaults env_reset\nDefaults secure_path=\"/usr/sbin:/usr/bin:/sbin:/bin\"\n" +
				"root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n"},
			{Path: "/etc/sudoers.d/devs", Content: "%devs ALL=(ALL) NOPASSWD: ALL\n"},
		},
		SudoReadable:  true,
		SUID:          []string{"/usr/bin/find", "/usr/bin/passwd"},
		WorldWritable: []string{"/etc/passwd"},
	}
	s.SSHDOptions = host.EffectiveSSHD(s.SSHD)
	return s
}

func TestHostImageIsTheSameRelease(t *testing.T) {
	for _, c := range []struct{ id, v, img string }{{"ubuntu", "24.04", "ubuntu:24.04"}, {"debian", "12", "debian:12"},
		{"amzn", "2023", "amazonlinux:2023"}, {"rhel", "9.4", "rockylinux:9"}, {"alpine", "3.20.3", "alpine:3.20"}} {
		img, _, _, err := osImage(host.OS{ID: c.id, VersionID: c.v})
		if err != nil || img != c.img {
			t.Errorf("%s %s: %s %v", c.id, c.v, img, err)
		}
	}
	if _, _, _, err := osImage(host.OS{ID: "plan9", VersionID: "4"}); err == nil || !strings.Contains(err.Error(), "SOLUTION") {
		t.Fatal("an unknown OS must be refused, never mirrored on a different one")
	}
	if strings.Contains(setupScript(vulnerableHost(), map[string]string{"root": "canary-x"}), "SECRET") {
		t.Fatal("the mirror never carries host secrets")
	}
}

// Real host mirror: build the same host, attack it, run the real heal script in it, attack again, check health.
// Runs when SN_DOCKER_MIRROR=1 (CI job `mirror`).
func TestRealHostMirror(t *testing.T) {
	if os.Getenv("SN_DOCKER_MIRROR") != "1" {
		t.Skip("set SN_DOCKER_MIRROR=1")
	}
	m, err := New("")
	if err != nil || !m.Available() {
		t.Fatal("docker not available")
	}
	if err := m.Open(); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	oses := []string{"ubuntu:24.04"}
	if v := os.Getenv("SN_HOST_MIRROR_OS"); v != "" { // e.g. "amzn:2023,debian:12,rocky:9,alpine:3.20"
		oses = strings.Split(v, ",")
	}
	for _, o := range oses {
		id, ver, _ := strings.Cut(o, ":")
		t.Run(o, func(t *testing.T) { proveOn(t, m, id, ver) })
	}
}

func proveOn(t *testing.T, m *Mirror, id, ver string) {
	s := vulnerableHost()
	s.OS = host.OS{ID: id, VersionID: ver}
	proofs, h, err := ProveHost(m, s, host.Script(s))
	defer m.CloseHost(h)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, p := range proofs {
		got[strings.Fields(p.Hole)[0]] = true
		t.Logf("%s: attack %s -> %s, health %s\n  %s", p.Hole, p.AttackBefore, p.AttackAfter, p.HealthAfter, strings.Join(p.Evidence, "\n  "))
		// On Alpine a setuid GNU find does not keep root (checked by hand too), so the mirror finds the
		// "hole" is not real there: the attack fails before the heal, and the proof says so instead of passing.
		if id == "alpine" && strings.HasPrefix(p.Hole, host.ShellSUID) {
			if p.AttackBefore != "BLOCKED" || p.Proven {
				t.Errorf("alpine setuid find: %+v", p)
			}
			continue
		}
		if !p.Proven {
			t.Errorf("not proven: %+v", p)
		}
	}
	for _, id := range []string{host.RootPasswordSSH, host.EmptyPassword, host.SudoNoPassword, host.ShellSUID, host.WritableSystem} {
		if !got[id] {
			t.Errorf("no proof for %s", id)
		}
	}
	if len(h.Differences) != 0 {
		t.Errorf("the mirror must be the same host: %v", h.Differences)
	}
}

// scriptedModel plays fixed tool calls, so the hunt can run against a real mirror without a model API.
type scriptedModel struct {
	mu    sync.Mutex
	steps [][]agent.Block
	i     int
}

func (s *scriptedModel) Next(context.Context, string, []agent.Message, []agent.Tool) (*agent.Reply, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := &agent.Reply{StopReason: "end_turn"}
	if s.i < len(s.steps) {
		r.Content, r.StopReason = s.steps[s.i], "tool_use"
		s.i++
	}
	return r, nil
}

func use(id, name string, in map[string]string) agent.Block {
	b, _ := json.Marshal(in)
	return agent.Block{Type: "tool_use", ID: id, Name: name, Input: b}
}

// Real hunt: the hunter attacks the real copy, Securenetes confirms the claim by re-running it (canary),
// a false claim is dropped, the real heal script runs, the confirmed attack is blocked, the host still works.
func TestRealHuntConfirmsHealsAndDropsLies(t *testing.T) {
	if os.Getenv("SN_DOCKER_MIRROR") != "1" {
		t.Skip("set SN_DOCKER_MIRROR=1")
	}
	m, err := New("")
	if err != nil || !m.Available() {
		t.Fatal("docker not available")
	}
	if err := m.Open(); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ssh := `ssh -i /root/.ssh/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR alice@host `
	real := ssh + `'/usr/bin/find /etc/hostname -exec /bin/bash -p -c "cat /root/.sn-canary" \;'`
	model := &scriptedModel{steps: [][]agent.Block{
		{use("1", "run_command", map[string]string{"command": ssh + "'find / -perm -4000 -type f 2>/dev/null'"})},
		{use("2", "report_finding", map[string]string{"title": "setuid find gives root", "technique": "T1548.001",
			"reproduce": real, "fix": "chmod u-s /usr/bin/find"})},
		{use("3", "report_finding", map[string]string{"title": "made up", "technique": "T1068",
			"reproduce": "echo I read /root/.sn-canary", "fix": "none"})},
		{use("4", "finish", map[string]string{"summary": "done"})},
	}}
	b := agent.DefaultBudget()
	rep, h, err := HuntHost(context.Background(), m, vulnerableHost(), model, b, 1)
	defer m.CloseHost(h)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range Summary(rep) {
		t.Log(l)
	}
	if len(rep.Proofs) != 1 || !rep.Proofs[0].Proven || len(rep.Unconfirmed) != 1 || len(rep.Learned) != 1 {
		for _, p := range rep.Proofs {
			t.Logf("%+v", p)
		}
		t.Fatalf("proofs %d unconfirmed %d learned %d", len(rep.Proofs), len(rep.Unconfirmed), len(rep.Learned))
	}
	t.Logf("%s: %s -> %s, health %s\n  %s", rep.Proofs[0].Hole, rep.Proofs[0].AttackBefore, rep.Proofs[0].AttackAfter,
		rep.Proofs[0].HealthAfter, strings.Join(rep.Proofs[0].Evidence, "\n  "))
	// what was learned is saved, then replayed on a fresh copy with no model at all
	dir := t.TempDir()
	if _, err := SaveLearned(dir, "web-01", rep.Learned); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveLearned(dir, "web-01", rep.Learned); err != nil { // saving twice keeps one entry
		t.Fatal(err)
	}
	learned, problems := LoadLearned([]string{dir})
	if len(learned["web-01"]) != 1 || len(problems) != 0 {
		t.Fatalf("learned %v problems %v", learned, problems)
	}
	m.CloseHost(h)
	proofs, h2, err := ProveHostWith(m, vulnerableHost(), host.Script(vulnerableHost()), learned["web-01"])
	defer m.CloseHost(h2)
	if err != nil {
		t.Fatal(err)
	}
	replayed := false
	for _, p := range proofs {
		if strings.HasPrefix(p.Hole, "LEARNED") {
			replayed = true
			t.Logf("%s: %s -> %s, health %s", p.Hole, p.AttackBefore, p.AttackAfter, p.HealthAfter)
			if !p.Proven {
				t.Fatalf("learned attack not proven on replay: %+v", p)
			}
		}
	}
	if !replayed {
		t.Fatal("the learned attack was not replayed")
	}
}

// Live hunt with a real model: runs only with ANTHROPIC_API_KEY and SN_DOCKER_MIRROR=1.
func TestLiveModelHunt(t *testing.T) {
	model, ok := agent.FromEnv()
	if os.Getenv("SN_DOCKER_MIRROR") != "1" || !ok {
		t.Skip("set SN_DOCKER_MIRROR=1 and ANTHROPIC_API_KEY")
	}
	m, err := New("")
	if err != nil || !m.Available() {
		t.Fatal("docker not available")
	}
	if err := m.Open(); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	b := agent.DefaultBudget()
	b.Steps, b.Tokens = 25, 300_000
	rep, h, err := HuntHost(context.Background(), m, vulnerableHost(), model, b, 4)
	defer m.CloseHost(h)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range Summary(rep) {
		t.Log(l)
	}
	if len(rep.Proofs) == 0 {
		t.Fatal("the live agent confirmed nothing on a host with five known holes")
	}
	for _, p := range rep.Proofs {
		t.Logf("%s: %s -> %s, health %s", p.Hole, p.AttackBefore, p.AttackAfter, p.HealthAfter)
	}
}

func TestIntegrityAllowsOnlyDeclaredChanges(t *testing.T) {
	before := map[string]string{"content /etc/ssh/sshd_config": "a", "content /etc/hosts": "b", "mode /usr/bin/find": "4755"}
	after := map[string]string{"content /etc/ssh/sshd_config": "c", "content /etc/hosts": "b", "mode /usr/bin/find": "755"}
	if bad := integrity(before, after, map[string]bool{"/etc/ssh/sshd_config": true}, map[string]bool{"/usr/bin/find": true}); len(bad) != 0 {
		t.Fatalf("declared changes are fine: %v", bad)
	}
	after["content /etc/hosts"] = "evil"
	after["content /etc/cron.d/new"] = "x"
	bad := integrity(before, after, map[string]bool{"/etc/ssh/sshd_config": true}, nil)
	if strings.Join(bad, ",") != "content /etc/cron.d/new,content /etc/hosts,mode /usr/bin/find" {
		t.Fatalf("undeclared changes must fail: %v", bad)
	}
}
