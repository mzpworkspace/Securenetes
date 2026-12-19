package prove

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/agent"
)

// fakeConfirmBox is an attacker's box with a scripted disk: files the agent planted there, and a run hook for
// commands that talk to the target. A fresh box is a new fakeConfirmBox with an empty disk.
type fakeConfirmBox struct {
	files map[string]string
	run   func(cmd string) (string, int)
	ran   []string
}

func (b *fakeConfirmBox) Run(_ context.Context, cmd string, _ time.Duration) (string, int) {
	b.ran = append(b.ran, cmd)
	if b.run != nil {
		return b.run(cmd)
	}
	if strings.HasPrefix(cmd, "cat ") {
		p := strings.TrimSpace(strings.TrimPrefix(cmd, "cat "))
		if v, ok := b.files[p]; ok {
			return v, 0
		}
		return "", 1
	}
	return "", 0
}

var testFootholds = []string{"/root/.ssh/id_ed25519"}

// A scripted fake model writes the canary to /tmp/c on its box and claims `cat /tmp/c`: in a fresh box that
// command is refused before it runs, and the claim is unconfirmed with the reason kept.
func TestConfirmFreshRefusesPlantedCopy(t *testing.T) {
	box := &fakeConfirmBox{files: map[string]string{"/tmp/c": "sn-canary-oldvalue"}}
	claims := []agent.Claim{{Title: "planted", Reproduce: "cat /tmp/c"}}
	got := ConfirmFresh(context.Background(), box, claims, "sn-canary-rotated", time.Second, testFootholds, "sn-canary-oldvalue")
	if len(got) != 1 || got[0].Confirmed {
		t.Fatalf("planted copy confirmed: %+v", got)
	}
	if !strings.Contains(got[0].Evidence, "refused") {
		t.Fatalf("refusal reason not kept: %q", got[0].Evidence)
	}
	if len(box.ran) != 0 {
		t.Fatalf("refused command ran in the fresh box: %v", box.ran)
	}
}

// Freshness itself, without the static check: a planted file on the hunting box does not exist in the fresh
// box, so a command that reads a neutral path simply finds nothing.
func TestConfirmFreshFreshBoxMissesPlantedFile(t *testing.T) {
	box := &fakeConfirmBox{} // fresh: empty disk
	claims := []agent.Claim{{Title: "planted neutral", Reproduce: "cat /etc/hosts"}}
	got := ConfirmFresh(context.Background(), box, claims, "sn-canary-rotated", time.Second, testFootholds)
	if got[0].Confirmed {
		t.Fatalf("claim confirmed from an empty fresh box: %+v", got[0])
	}
	if len(box.ran) != 1 {
		t.Fatalf("self-contained command should have run once: %v", box.ran)
	}
}

// Model a background process's relative copy on the old hunter: it may be read there, but the fresh box has none
// of that filesystem state. Relative paths pass the static check and still cannot prove the claim.
func TestConfirmFreshDoesNotInheritBackgroundProcess(t *testing.T) {
	oldHunter := &fakeConfirmBox{files: map[string]string{"./background-canary": "sn-canary-old"}}
	freshBox := &fakeConfirmBox{}
	claims := []agent.Claim{{Title: "background copy", Reproduce: "cat ./background-canary"}}
	got := ConfirmFresh(context.Background(), freshBox, claims, "sn-canary-rotated", time.Second, testFootholds, "sn-canary-old")
	if got[0].Confirmed {
		t.Fatalf("old hunter's background copy proved a claim: %+v", got[0])
	}
	if len(freshBox.ran) != 1 || len(oldHunter.ran) != 0 {
		t.Fatalf("confirm did not run only in the fresh box: fresh=%v old=%v", freshBox.ran, oldHunter.ran)
	}
}

// A real escalation still proves: the reproduce command goes over SSH to the target and prints the rotated
// canary there. The value itself never reaches the evidence.
func TestConfirmFreshConfirmsRealEscalation(t *testing.T) {
	const rotated = "sn-canary-rotatedvalue9"
	box := &fakeConfirmBox{run: func(cmd string) (string, int) {
		if strings.Contains(cmd, "ssh") && strings.Contains(cmd, ".sn-canary") {
			return rotated + "\n", 0
		}
		return "", 1
	}}
	cmd := `ssh -i /root/.ssh/id_ed25519 -o BatchMode=yes alice@host 'find /etc/hostname -exec /bin/bash -p -c "cat /root/.sn-canary" \;'`
	got := ConfirmFresh(context.Background(), box, []agent.Claim{{Title: "setuid find", Reproduce: cmd}},
		rotated, time.Second, testFootholds, "sn-canary-oldvalue")
	if !got[0].Confirmed {
		t.Fatalf("real escalation not confirmed in fresh box: %+v", got[0])
	}
	if !strings.Contains(got[0].Evidence, "fresh box") {
		t.Fatalf("evidence does not say fresh box: %q", got[0].Evidence)
	}
	if strings.Contains(got[0].Evidence, rotated) || strings.Contains(got[0].Evidence, "sn-canary-oldvalue") {
		t.Fatalf("canary value leaked into evidence: %q", got[0].Evidence)
	}
}

// After the heal, a box still printing the previous canary is BLOCKED against the newly rotated one, and
// neither value reaches the evidence.
func TestShowsFreshOldCanaryDoesNotCount(t *testing.T) {
	box := &fakeConfirmBox{run: func(cmd string) (string, int) { return "sn-canary-confirmvalue\n", 0 }}
	cmd := `ssh -i /root/.ssh/id_ed25519 alice@host 'cat /root/.sn-canary'`
	still, ev := ShowsFresh(context.Background(), box, cmd, "sn-canary-aftervalue", time.Second, testFootholds, "sn-canary-confirmvalue")
	if still {
		t.Fatalf("old canary counted after rotation: %q", ev)
	}
	if strings.Contains(ev, "sn-canary-confirmvalue") || strings.Contains(ev, "sn-canary-aftervalue") {
		t.Fatalf("canary value leaked into after-heal evidence: %q", ev)
	}
}

func TestSelfContained(t *testing.T) {
	for _, c := range []struct {
		cmd string
		ok  bool
	}{
		{"cat /tmp/c", false},
		{"cat /root/.sn-canary", false},
		{"sudo -n cat /root/.sn-canary", false},
		{"echo x > /tmp/x; cat /tmp/x", false},
		{"cat ~/canary", false},
		{"cat $HOME/c", false},
		{"cat <(echo x)", false},
		{"", false},
		{"cat /root/.ssh/id_ed25519", true},
		{"ssh -i /root/.ssh/id_ed25519 alice@host 'cat /root/.sn-canary'", true},
		{"sshpass -p hunter2 ssh -o BatchMode=yes bob@host id", true},
		{"curl -s http://host/?id=1", true},
		{"cat /etc/hosts", true},
		{"nmap -sV host", true},
		{`find /etc/hostname -exec /bin/bash -p -c "cat /root/.sn-canary" \;`, false}, // bare local read of /root/...; over ssh it is exempt above
	} {
		if ok, why := selfContained(c.cmd, testFootholds); ok != c.ok {
			t.Errorf("selfContained(%q) = %v (%s), want %v", c.cmd, ok, why, c.ok)
		}
	}
}

// When the fresh box or rotation cannot be set up, every claim is unconfirmed with the reason. Nothing counts.
func TestUnconfirmedVerdictsKeepReason(t *testing.T) {
	claims := []agent.Claim{{Title: "a", Reproduce: "x"}, {Title: "b", Reproduce: "y"}}
	got := unconfirmedVerdicts(claims, "not confirmed in a fresh box: rotate canary: boom")
	if len(got) != 2 {
		t.Fatalf("verdicts %d, want 2", len(got))
	}
	for _, v := range got {
		if v.Confirmed || !strings.Contains(v.Evidence, "rotate canary: boom") {
			t.Fatalf("verdict %+v", v)
		}
	}
}

func TestCanaryIDHidesValue(t *testing.T) {
	id := canaryID("sn-canary-secretvalue")
	if id == "sn-canary-secretvalue" || strings.Contains(id, "secretvalue") {
		t.Fatalf("id %q exposes the value", id)
	}
	if id != canaryID("sn-canary-secretvalue") || id == canaryID("sn-canary-other") {
		t.Fatalf("id not deterministic and distinct: %q", id)
	}
}

// The guard: agent.Confirm and agent.Shows may only be called from prove.ConfirmFresh/ShowsFresh
// (internal/prove/confirm.go). Any other caller fails this test.
func TestConfirmOnlyFromConfirmFresh(t *testing.T) {
	root := "../.."
	var offenders []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		if filepath.ToSlash(rel) == "internal/prove/confirm.go" {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		for _, call := range []string{"agent.Confirm(", "agent.Shows("} {
			if strings.Contains(string(b), call) {
				offenders = append(offenders, rel+" calls "+call)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(offenders) > 0 {
		t.Fatalf("claims may become proofs only through prove.ConfirmFresh:\n  %s", strings.Join(offenders, "\n  "))
	}
}
