package prove

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/agent"
)

// Independent confirm (N1): a model's claim becomes a proof only when Securenetes re-runs its reproduce command
// in a fresh attacker box that the attack agents never touched, against a canary rotated after the hunt. A copy
// of the old canary planted on the hunting box (a file, a cron job, a background process) is worthless there:
// the box is stopped first and the value it could have copied no longer exists on the target.

// ConfirmFresh is the only way a claim becomes a proof. It refuses reproduce commands that read the attacker's
// own disk (other than the declared foothold), runs the rest in the given fresh box against the rotated canary,
// and never records the canary value itself: evidence names its id instead.
func ConfirmFresh(ctx context.Context, bx agent.Box, claims []agent.Claim, canary string, timeout time.Duration, footholds []string, stale ...string) []agent.Verdict {
	out := make([]agent.Verdict, len(claims))
	var run []agent.Claim
	var at []int
	for i, c := range claims {
		if ok, why := selfContained(c.Reproduce, footholds); !ok {
			out[i] = agent.Verdict{Claim: c, Confirmed: false, Evidence: "refused before confirm: " + why}
			continue
		}
		at = append(at, i)
		run = append(run, c)
	}
	for j, v := range agent.Confirm(ctx, bx, run, []string{canary}, timeout) {
		v.Evidence = redactCanary(v.Evidence, append([]string{canary}, stale...)...)
		if v.Confirmed {
			v.Evidence = "confirmed in a fresh box with a rotated canary; " + v.Evidence
		}
		out[at[j]] = v
	}
	return out
}

// ShowsFresh is the after-heal re-check, under the same rules as ConfirmFresh: self-contained only, run in the
// given fresh box against the canary rotated after the heal. An old canary still printed by a stale copy proves
// nothing here, because only the current value counts.
func ShowsFresh(ctx context.Context, bx agent.Box, cmd, canary string, timeout time.Duration, footholds []string, stale ...string) (bool, string) {
	if ok, why := selfContained(cmd, footholds); !ok {
		return false, "refused before re-check: " + why
	}
	still, ev := agent.Shows(ctx, bx, cmd, []string{canary}, timeout)
	return still, redactCanary(ev, append([]string{canary}, stale...)...)
}

// unconfirmedVerdicts marks every claim unconfirmed with one reason: used when the fresh box or the rotation
// could not be set up at all. Nothing is counted, nothing is silently passed.
func unconfirmedVerdicts(claims []agent.Claim, reason string) []agent.Verdict {
	out := make([]agent.Verdict, len(claims))
	for i, c := range claims {
		out[i] = agent.Verdict{Claim: c, Confirmed: false, Evidence: reason}
	}
	return out
}

// canaryID names a canary value without recording it: proofs carry ids, never values.
func canaryID(value string) string {
	sum := sha256.Sum256([]byte(value))
	return "canary-" + hex.EncodeToString(sum[:])[:12]
}

func redactCanary(s string, values ...string) string {
	for _, v := range values {
		if v != "" {
			s = strings.ReplaceAll(s, v, "[canary]")
		}
	}
	return s
}

// readBoxFile reads a file out of a running container over exec stdout (docker cp cannot see files on a
// tmpfs inside a read-only container). The key never touches a host temp file.
func (m *Mirror) readBoxFile(container, path string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), m.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.docker[0], append(m.docker[1:], "exec", container, "cat", path)...)
	var out, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errBuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %s", err, strings.TrimSpace(errBuf.String()))
	}
	return out.Bytes(), nil
}

// plantFile writes data to a path in a running container by streaming it over exec stdin (docker cp refuses
// read-only root filesystems even where a tmpfs is mounted). The file is created owner-only.
func (m *Mirror) plantFile(container, path string, data []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), m.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.docker[0], append(m.docker[1:], "exec", "-i", container, "sh", "-c",
		"cat > \"$1\" && chmod 600 \"$1\"", "sh", path)...)
	cmd.Stdin = bytes.NewReader(data)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}

// rotateCanary plants a fresh random value at the same path, truncating the existing file so its owner and mode
// stay, then pins the mode. The hunt value it replaces is gone from the target.
func (m *Mirror) rotateCanary(h *HostMirror) (string, string, error) {
	v := "sn-canary-" + randHex(12)
	if c, out := m.run(0, "exec", h.target, "sh", "-c", "printf '%s\n' \"$1\" > /root/.sn-canary && chmod 600 /root/.sn-canary",
		"sh", v); c != 0 {
		return "", "", fmt.Errorf("rotate canary: %s", out)
	}
	h.canary = v
	return v, canaryID(v), nil
}

// freshConfirmBox replaces the hunting attacker box with a fresh one from the same pinned image on the same
// mirror network, holding only the declared foothold key, and rotates the canary before returning the box, the
// new canary value and its id. The old box is stopped (its key copied out first), so nothing the agents wrote
// can race or survive into the confirm. The fresh box has a read-only root with only a tmpfs /root/.ssh (the
// foothold) and an otherwise empty home. h.attacker is updated to the fresh box.
func (m *Mirror) freshConfirmBox(h *HostMirror) (box, string, string, error) {
	keyBytes, err := m.readBoxFile(h.attacker, h.key)
	if err != nil {
		return box{}, "", "", fmt.Errorf("copy the foothold key out of the hunting box: %w", err)
	}
	if !bytes.Contains(keyBytes, []byte("PRIVATE KEY")) {
		return box{}, "", "", fmt.Errorf("foothold key copied out of the hunting box is not a private key (%d bytes)", len(keyBytes))
	}
	m.stop(h.attacker)
	value, id, err := m.rotateCanary(h)
	if err != nil {
		return box{}, "", "", err
	}
	name, err := m.startWith("attacker-confirm-"+randHex(3), m.attackerImage(),
		[]string{"--read-only", "--tmpfs", "/root/.ssh"}, nil, "sleep", "3600")
	if err != nil {
		return box{}, "", "", err
	}
	if err := m.plantFile(name, "/root/.ssh/id_ed25519", keyBytes); err != nil {
		m.stop(name)
		return box{}, "", "", fmt.Errorf("plant the foothold key in the fresh box: %w", err)
	}
	h.attacker = name
	return box{m, name}, value, id, nil
}

// selfContained statically refuses a reproduce command that reads files from the attacker's own disk, other
// than the declared foothold paths. Segments that talk to the target (ssh/scp/sftp, also under sshpass) are
// exempt: their paths name files on the target or the foothold, not this box. This is defense in depth beside
// the fresh box and the rotated canary, never a substitute: anything it misses still runs in an empty box
// against a value the agents never saw (a relative planted file is not refused here — it simply is not there).
func selfContained(cmd string, footholds []string) (bool, string) {
	if strings.TrimSpace(cmd) == "" {
		return false, "empty reproduce command"
	}
	allowed := map[string]bool{}
	for _, p := range footholds {
		allowed[p] = true
	}
	for _, seg := range splitShell(cmd) {
		fields := strings.Fields(seg)
		if len(fields) == 0 {
			continue
		}
		if strings.Contains(seg, "<(") || strings.Contains(seg, ">(") {
			return false, "reproduce command uses process substitution, which reads the attacker's own disk"
		}
		_, exempt := segmentHead(fields)
		if exempt {
			continue
		}
		for _, f := range fields[1:] {
			tok := strings.Trim(f, "\"'`;,|&()<>")
			if tok == "" || strings.HasPrefix(tok, "-") {
				continue
			}
			if allowed[tok] {
				continue
			}
			if bad := localPath(tok); bad != "" {
				return false, fmt.Sprintf("reproduce command reads %q from the attacker's own disk; only the declared foothold may be there", bad)
			}
		}
	}
	return true, ""
}

// localPath returns tok when it names a place an agent can plant a copy on its own box: temp dirs, another
// user's home spellings, or anywhere under /root that is not the foothold.
func localPath(tok string) string {
	for _, p := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "$HOME", "${HOME}"} {
		if strings.Contains(tok, p) {
			return tok
		}
	}
	if tok == "~" || strings.HasPrefix(tok, "~/") || strings.HasPrefix(tok, "/root/") {
		return tok
	}
	return ""
}

// segmentHead finds the command a shell segment runs, skipping env assignments, sudo and options, and reports
// whether the segment talks to the target (ssh/scp/sftp, also wrapped in sshpass) and is therefore exempt.
func segmentHead(fields []string) (string, bool) {
	skipNext := false
	for i, f := range fields {
		tok := strings.Trim(f, "\"'`")
		if skipNext {
			skipNext = false
			continue
		}
		if i > 0 && (tok == "-u" || tok == "-h" || tok == "-p") {
			skipNext = true
			continue
		}
		if tok == "sudo" || strings.HasPrefix(tok, "-") || (!strings.Contains(tok, "/") && strings.Contains(tok, "=")) {
			continue
		}
		if tok == "sshpass" {
			for _, g := range fields[i+1:] {
				if t := strings.Trim(g, "\"'`"); t == "ssh" || t == "scp" || t == "sftp" {
					return t, true
				}
			}
			return tok, false
		}
		head := tok
		if j := strings.LastIndex(head, "/"); j >= 0 {
			head = head[j+1:]
		}
		switch head {
		case "ssh", "scp", "sftp":
			return head, true
		}
		return head, false
	}
	return "", false
}

// splitShell cuts a command into shell segments on ;, &&, ||, |, & and newlines outside quotes.
func splitShell(cmd string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if quote != 0 {
			cur.WriteByte(c)
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			cur.WriteByte(c)
		case ';', '\n':
			out = append(out, cur.String())
			cur.Reset()
		case '&', '|':
			if i+1 < len(cmd) && cmd[i+1] == c {
				i++
			}
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	out = append(out, cur.String())
	return out
}
