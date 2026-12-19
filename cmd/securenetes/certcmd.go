package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/heal"
	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/mirror"
	"github.com/mzpworkspace/securenetes/internal/prove"
	"github.com/mzpworkspace/securenetes/internal/respond"
	"github.com/mzpworkspace/securenetes/internal/rules"
	"github.com/mzpworkspace/securenetes/pkg/license"
)

// billingEndpoint is the billing server and this company's API key (same settings as `license pull`).
func billingEndpoint() (string, string, error) {
	server := strings.TrimRight(os.Getenv("SECURENETES_BILLING_URL"), "/")
	key := os.Getenv("SECURENETES_API_KEY")
	if server == "" || key == "" {
		return "", "", refuse("set SECURENETES_BILLING_URL and SECURENETES_API_KEY (the same as for `license pull`).",
			"don't know where to get the certificate signed.")
	}
	if !strings.HasPrefix(server, "https://") && !strings.HasPrefix(server, "http://127.0.0.1") {
		return "", "", refuse("use the https:// billing URL.", "refusing to send the API key over plain HTTP.")
	}
	return server, key, nil
}

// cmdCertify runs the mirror (Docker attack -> heal -> re-attack -> health, and the API-server twin when there is
// one) and, when every heal is proven, gets a Mirror Proof Certificate signed by Securenetes.
func cmdCertify(c *ctx, args []string) (int, error) {
	o, err := parse(spec{strs: map[string]string{"twin-context": "", "docker": "", "out": "securenetes-certificate.txt"},
		short: map[string]string{"-o": "--out"}, minPos: 1, usage: "securenetes certify PATH... [--twin-context CTX] [-o FILE]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("gate"); err != nil { // the certificate is a plan's gift
		return 0, err
	}
	server, key, err := billingEndpoint()
	if err != nil {
		return 0, err
	}
	docs, err := c.loadDocs(o.pos)
	if err != nil {
		return 0, err
	}
	found := rules.Scan(docs, nil)
	fixed, rep := heal.Fix(docs)
	claim := license.CertClaim{Version: version, Resources: len(docs), Findings: len(found), Healed: len(rep.Fixed)}

	// the API-server twin judges the healed manifests and the runtime defences
	if ctxName := twinContext(o.str("twin-context")); ctxName != "" {
		explicit := o.str("twin-context") != ""
		twin, err := mirror.NewTwin(ctxName)
		if err != nil {
			return 0, refuse("pass the mirror's kube context (tools/mirror-plane.sh start gives sn-mirror).", err.Error())
		}
		if ok, msg := twin.Prepare(docs, "restricted"); !ok {
			if explicit {
				return 0, refuse("start the mirror (tools/mirror-plane.sh start), or certify without --twin-context.",
					"the API-server twin is not reachable: "+tailStr(strings.TrimSpace(msg), 200))
			}
			fmt.Fprintln(c.stderr, "note: the API-server twin is not running; the certificate will not mention it")
		} else {
			ok, msg := twin.DryRun(fixed)
			var bad []string
			for _, ln := range strings.Split(msg, "\n") {
				if strings.Contains(ln, "Error") || strings.Contains(ln, "would violate") {
					bad = append(bad, ln)
				}
			}
			manualOnly := len(bad) > 0
			for _, ln := range bad {
				manualOnly = manualOnly && strings.Contains(ln, "hostPath")
			}
			switch {
			case ok:
				claim.Twin = "healed manifests accepted by a real Kubernetes API server (Pod Security restricted)"
			case manualOnly:
				claim.Twin = "healed manifests accepted by a real Kubernetes API server, except hostPath volumes a person must replace"
			default:
				return 0, refuse("fix what the twin refused, then certify again (a refused heal is never certified).",
					"the API-server twin refused the healed manifests: "+tailStr(strings.TrimSpace(msg), 300))
			}
			if p, err := respond.Build(docs, nil); err == nil && len(p.Objects) > 0 {
				twin.InstallEmbeddedCRDs()
				if ok, _ := twin.DryRun(respond.AsDocs(p.Objects)); ok {
					claim.Defences = len(p.Objects)
				}
			}
		}
	}

	// the Docker mirror: real attack, heal, re-attack, health
	m, err := prove.New(o.str("docker"))
	if err != nil {
		return 0, refuse("install Docker (or pass --docker 'sudo docker'): the certificate needs the mirror.", err.Error())
	}
	if !m.Available() {
		return 0, refuse("start the Docker daemon, then run certify again.", "docker is installed but not reachable.")
	}
	if err := m.Open(); err != nil {
		return 0, err
	}
	proofs, err := prove.Run(docs, m, true)
	m.Close()
	if err != nil {
		return 0, err
	}
	if len(proofs) == 0 {
		return 0, refuse("nothing to certify here: no database without auth and no internet-facing web app to attack.",
			"a certificate needs at least one proven heal.")
	}
	for _, p := range proofs {
		if !p.Proven {
			return 0, refuse("fix what the mirror held back (`securenetes prove` shows it), then certify again.",
				fmt.Sprintf("%s %s is not proven (attack %s -> %s, health %s).", p.Target, p.Hole, p.AttackBefore, p.AttackAfter, p.HealthAfter))
		}
		claim.Proofs = append(claim.Proofs, license.CertProof{Target: p.Target, Hole: p.Hole, Heal: p.Heal,
			AttackBefore: p.AttackBefore, AttackAfter: p.AttackAfter, HealthAfter: p.HealthAfter})
	}
	healed, _ := k8s.Marshal(fixed)
	fj, _ := json.Marshal(found)
	sum := sha256.Sum256(append(healed, fj...))
	claim.Evidence = hex.EncodeToString(sum[:])

	body, _ := json.Marshal(claim)
	req, _ := http.NewRequest(http.MethodPost, server+"/v1/certificates", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return 0, refuse("check SECURENETES_BILLING_URL and the network.", err.Error())
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct{ ID, Certificate, URL, Error string }
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode != http.StatusCreated || out.Certificate == "" {
		return 0, refuse("check the API key and that the plan is active.", fmt.Sprintf("HTTP %d %s", resp.StatusCode, out.Error))
	}
	if _, err := license.VerifyDoc(license.CertPrefix, out.Certificate, nil); err != nil {
		return 0, refuse("update Securenetes; the server's signing key is newer than this build.", err.Error())
	}
	if err := os.WriteFile(o.str("out"), []byte(out.Certificate+"\n"), 0o644); err != nil {
		return 0, err
	}
	fmt.Fprintf(c.stdout, "SOLUTION: share this link with your clients and auditors: %s\n", out.URL)
	fmt.Fprintf(c.stdout, "  certificate %s: %d proven heal(s), saved to %s (anyone can check it: securenetes certificate verify %s)\n",
		out.ID, len(claim.Proofs), o.str("out"), o.str("out"))
	return exitOK, nil
}

// cmdCertificate verifies a certificate offline with the keys this build trusts.
func cmdCertificate(c *ctx, args []string) (int, error) {
	o, err := parse(spec{minPos: 2, usage: "securenetes certificate verify FILE"}, args, nil)
	if err != nil {
		return 0, err
	}
	if o.pos[0] != "verify" {
		return 0, usageErr("the only action is `certificate verify FILE`")
	}
	raw, err := os.ReadFile(o.pos[1])
	if err != nil {
		return 0, err
	}
	doc, err := license.VerifyDoc(license.CertPrefix, string(raw), nil)
	if err != nil {
		fmt.Fprintf(c.stdout, "NOT VALID: %v\n", err)
		return exitFail, nil
	}
	issued, _ := doc["issued"].(float64)
	ps, _ := doc["proofs"].([]any)
	fmt.Fprintf(c.stdout, "VALID: Mirror Proof Certificate %v for %v, issued %s, %d proven heal(s)\n", doc["id"], doc["tenant_name"],
		time.Unix(int64(issued), 0).UTC().Format("2006-01-02 15:04 UTC"), len(ps))
	for _, p := range ps {
		m, _ := p.(map[string]any)
		fmt.Fprintf(c.stdout, "  %v %v: attack %v -> %v, health %v | heal: %v\n", m["target"], m["hole"], m["attack_before"],
			m["attack_after"], m["health_after"], m["heal"])
	}
	if tw, _ := doc["twin"].(string); tw != "" {
		fmt.Fprintf(c.stdout, "  twin: %s\n", tw)
	}
	fmt.Fprintf(c.stdout, "  evidence sha256: %v\n", doc["evidence"])
	return exitOK, nil
}
