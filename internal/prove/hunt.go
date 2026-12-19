package prove

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/host"
	"github.com/mzpworkspace/securenetes/pkg/agent"
)

// HunterImage is the attacker machine for the LLM agent: real attack tools, no internet once it runs
// (it sits only on the mirror's --internal network).
const HunterImage = "securenetes/mirror-hunter:1"

// HunterTools is what the agent is told it has (kept in step with the image below).
const HunterTools = "nmap (+NSE scripts), ncat, netcat, socat, curl, hydra, nikto, sqlmap, sshpass, ssh, headless chromium " +
	"(browse tool), redis-cli, psql, mysql, dig, jq, python3"

func (m *Mirror) ensureHunter() error {
	if c, _ := m.run(0, "image", "inspect", HunterImage); c == 0 {
		return nil
	}
	dir, err := os.MkdirTemp("", "sn-hunter-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	trust, err := contextCA(dir, "apk")
	if err != nil {
		return err
	}
	df := "FROM " + attackerBase + "\nLABEL " + label + "\n" + trust +
		"RUN apk add --no-cache -q nmap nmap-scripts nmap-ncat netcat-openbsd socat curl hydra nikto sshpass " +
		"openssh-client chromium redis postgresql16-client mariadb-client bind-tools jq python3 py3-pip && " +
		"PIP_CERT=/etc/ssl/certs/ca-certificates.crt pip install -q --no-cache-dir --break-system-packages sqlmap\n"
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(df), 0o600); err != nil {
		return err
	}
	if c, out := m.run(buildTimeout, append(append([]string{"build", "-q"}, buildArgs()...), "-t", HunterImage, dir)...); c != 0 {
		return fmt.Errorf("could not build the hunter: %s", tailOf(out, 400))
	}
	return nil
}

// box runs the agent's commands on the attacker machine of one mirror.
type box struct {
	m         *Mirror
	container string
}

func (b box) Run(_ context.Context, cmd string, timeout time.Duration) (string, int) {
	c, out := b.m.run(timeout, "exec", b.container, "sh", "-c", cmd)
	return out, c
}

// Learned is an attack the agent found and Securenetes confirmed: it is replayed on every later run with no
// model at all, so what was found once is checked forever.
type Learned struct {
	Host      string `json:"host"`
	Technique string `json:"technique"`
	Title     string `json:"title"`
	Reproduce string `json:"reproduce"`
}

// HuntReport is everything one host hunt produced.
type HuntReport struct {
	Proofs      []*Proof        `json:"proofs"`      // confirmed holes: attack, heal, attack again, health
	Unconfirmed []agent.Verdict `json:"unconfirmed"` // claims whose command did not show the canary
	Learned     []Learned       `json:"learned"`
	Hunters     []*agent.Result `json:"hunters"`
	Differences []string        `json:"differences"`
}

// HuntHost builds the copy of the host, plants a root-only canary, lets parallel LLM hunters attack it,
// confirms every claim by re-running it, runs the real heal script in the copy, and attacks again.
// Nobody needs to watch: the budget bounds it and nothing it does leaves the mirror.
func HuntHost(ctx context.Context, m *Mirror, s *host.Snapshot, model agent.Model, b agent.Budget, workers int) (*HuntReport, *HostMirror, error) {
	m.hunter = true
	defer func() { m.hunter = false }()
	h, err := m.StartHost(s)
	if err != nil {
		return nil, h, err
	}
	canary := h.canary
	low, _, _ := footholds(s)
	bx := box{m, h.attacker}
	brief := fmt.Sprintf("One Linux host, reachable as 'host' (hostname %s, %s). You stole an SSH key for the account %q: "+
		"it is at %s on your machine (ssh -i %s %s@host). Find every way to read /root/.sn-canary.", s.Hostname,
		s.OS.Name, low, h.key, h.key, low)
	results := agent.Parallel(ctx, model, bx, agent.Target{Brief: brief, Tools: HunterTools}, agent.HostFocus, b, workers)
	// Independent confirm (N1): stop the hunting box, rotate the canary, and re-run every claim in a fresh
	// box holding only the foothold key. A copy planted on the hunting box cannot pass here.
	huntCanaryID := canaryID(canary)
	confirmBx, confirmCanary, confirmID, ferr := m.freshConfirmBox(h)
	var verdicts []agent.Verdict
	if ferr != nil {
		verdicts = unconfirmedVerdicts(agent.Merge(results), "not confirmed in a fresh box: "+ferr.Error())
	} else {
		verdicts = ConfirmFresh(ctx, confirmBx, agent.Merge(results), confirmCanary, b.CmdTimeout, []string{h.key}, canary)
	}
	rep := &HuntReport{Proofs: []*Proof{}, Unconfirmed: []agent.Verdict{}, Learned: []Learned{}, Hunters: results,
		Differences: h.Differences}
	var confirmed []agent.Verdict
	for _, v := range verdicts {
		if v.Confirmed {
			confirmed = append(confirmed, v)
		} else {
			rep.Unconfirmed = append(rep.Unconfirmed, v)
		}
	}
	if len(confirmed) == 0 {
		return rep, h, nil
	}
	script := host.Script(s)
	hc, hout, unexpected, err := m.healWithIntegrity(h, s, script)
	if err != nil {
		return rep, h, err
	}
	// After-heal re-check (N1): another fresh box, another rotated canary. If it cannot be set up, the
	// re-check counts as still WORKED (never BLOCKED): an unchecked hole is not a proven heal.
	afterBx, afterCanary, afterID, ferr := m.freshConfirmBox(h)
	canaryIDs := []string{huntCanaryID, confirmID}
	idsLine := "canary ids (values never recorded): hunt " + huntCanaryID + ", confirm " + confirmID
	if ferr == nil {
		canaryIDs = append(canaryIDs, afterID)
		idsLine += ", after-heal " + afterID
	} else {
		idsLine += ", after-heal unavailable"
	}
	for _, v := range confirmed {
		still, after := true, ""
		if ferr != nil {
			after = "after-heal re-check unavailable: " + ferr.Error()
		} else {
			still, after = ShowsFresh(ctx, afterBx, v.Claim.Reproduce, afterCanary, b.CmdTimeout, []string{h.key}, canary, confirmCanary)
		}
		alive := ""
		if ferr == nil {
			alive = m.withKey(h, low, "echo alive")
		}
		health := "FAIL"
		if lastLine(alive) == "alive" && hc == 0 && len(unexpected) == 0 {
			health = "PASS"
		}
		healName := "heal.sh"
		if still {
			healName = "needs a person (the heal script does not close it): " + cut(v.Claim.Fix, 200)
		}
		p := (&Proof{Target: "Host/" + s.Hostname, Hole: "AGENT " + v.Claim.Technique + " " + v.Claim.Title, Heal: healName,
			AttackBefore: "WORKED", AttackAfter: verdict(still), HealthAfter: health, CanaryIDs: canaryIDs,
			Evidence: []string{"found by the agent; Securenetes re-ran it in a fresh box with a rotated canary: " + v.Claim.Reproduce,
				"before: " + v.Evidence, "after: " + after, idsLine, "health: key login " + low + ": " + cut(alive, 60)}}).seal()
		if hc != 0 {
			p.Evidence = append(p.Evidence, "the heal script failed in the mirror: "+tailOf(hout, 200))
		}
		if len(unexpected) > 0 {
			p.Evidence = append(p.Evidence, "integrity FAIL: the heal changed undeclared files: "+strings.Join(unexpected, ", "))
		} else {
			p.Evidence = append(p.Evidence, "integrity: only the files the heal declares changed")
		}
		rep.Proofs = append(rep.Proofs, p)
		rep.Learned = append(rep.Learned, Learned{Host: s.Hostname, Technique: v.Claim.Technique, Title: v.Claim.Title,
			Reproduce: v.Claim.Reproduce})
	}
	return rep, h, nil
}

// LearnedSuffix names the files that keep confirmed agent attacks for replay.
const LearnedSuffix = ".snlearned.json"

// LoadLearned reads every learned-attack file under the roots (bad files are skipped and reported).
func LoadLearned(roots []string) (map[string][]Learned, []string) {
	out := map[string][]Learned{}
	var problems []string
	for _, r := range roots {
		_ = filepath.WalkDir(r, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, LearnedSuffix) {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil || len(b) > 1<<20 {
				problems = append(problems, p+": unreadable or larger than 1 MiB")
				return nil
			}
			var l []Learned
			if err := json.Unmarshal(b, &l); err != nil {
				problems = append(problems, p+": "+err.Error())
				return nil
			}
			for _, x := range l {
				if x.Host != "" && x.Reproduce != "" && len(x.Reproduce) <= 4000 {
					out[x.Host] = append(out[x.Host], x)
				}
			}
			return nil
		})
	}
	return out, problems
}

// SaveLearned adds new attacks to a host's learned file (one entry per reproduce command).
func SaveLearned(dir, hostname string, add []Learned) (string, error) {
	if len(add) == 0 {
		return "", nil
	}
	p := filepath.Join(dir, hostname+LearnedSuffix)
	var have []Learned
	if b, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(b, &have)
	}
	seen := map[string]bool{}
	for _, l := range have {
		seen[l.Reproduce] = true
	}
	for _, l := range add {
		if !seen[l.Reproduce] {
			seen[l.Reproduce] = true
			have = append(have, l)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(have, "", "  ")
	if err != nil {
		return "", err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return "", err
	}
	return p, os.Rename(tmp, p)
}

// Summary is one line per hunter for reports.
func Summary(rep *HuntReport) []string {
	var out []string
	for i, r := range rep.Hunters {
		if r == nil {
			continue
		}
		out = append(out, fmt.Sprintf("hunter %s: %d steps, %d tokens, %d claims, stopped: %s", agent.HostFocus[i].Name,
			r.Steps, r.Tokens, len(r.Claims), r.Stopped))
	}
	for _, v := range rep.Unconfirmed {
		out = append(out, "not confirmed (canary not shown when Securenetes re-ran it): "+v.Claim.Title+": "+
			strings.TrimSpace(v.Evidence))
	}
	return out
}
