package billing

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/license"
)

// The certificate format lives in pkg/license (CertPrefix, CertProof, CertClaim) so the client and any server
// share it.
const CertPrefix = license.CertPrefix

type (
	CertProof = license.CertProof
	CertClaim = license.CertClaim
)

var (
	hexRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	certRe = regexp.MustCompile(`^/c/(snc_[0-9a-f]{16})$`)
)

const certSchema = `CREATE TABLE IF NOT EXISTS certificates (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
    token TEXT NOT NULL, issued_at INTEGER NOT NULL)`

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// IssueCertificate signs and stores a Mirror Proof Certificate for an active paid tenant. Every listed attack
// must have worked before the heal, been blocked after it, with the service healthy.
func (s *Service) IssueCertificate(tenantID string, c CertClaim) (string, string, error) {
	t, err := s.Tenant(tenantID)
	if err != nil {
		return "", "", err
	}
	if !s.entitled(t) {
		return "", "", bad(402, "certificates come with an active paid plan: pay at /pay to unlock")
	}
	if len(c.Proofs) == 0 || len(c.Proofs) > 200 {
		return "", "", bad(422, "a certificate needs 1..200 proven heals")
	}
	for i, p := range c.Proofs {
		if p.AttackBefore != "WORKED" || p.AttackAfter != "BLOCKED" || p.HealthAfter != "PASS" {
			return "", "", bad(422, "proof %d is not proven (attack must work before, be blocked after, service healthy)", i+1)
		}
		c.Proofs[i] = CertProof{Target: clip(p.Target, 200), Hole: clip(p.Hole, 200), Heal: clip(p.Heal, 400),
			AttackBefore: p.AttackBefore, AttackAfter: p.AttackAfter, HealthAfter: p.HealthAfter}
	}
	if !hexRe.MatchString(c.Evidence) || c.Resources < 0 || c.Findings < 0 || c.Healed < 0 || c.Defences < 0 {
		return "", "", bad(422, "evidence must be a sha256 hex digest and counts must be >= 0")
	}
	id := "snc_" + randHex(8)
	now := s.Now()
	doc := map[string]any{"v": 1, "kid": s.signer.Kid, "kind": "mirror-proof", "id": id, "tenant": t.ID, "tenant_name": t.Name,
		"issued": now, "plan": t.Plan, "version": clip(c.Version, 40), "resources": c.Resources, "findings": c.Findings,
		"healed": c.Healed, "proofs": c.Proofs, "twin": clip(c.Twin, 300), "defences": c.Defences, "evidence": c.Evidence}
	tok, err := s.signer.SignDoc(CertPrefix, doc)
	if err != nil {
		return "", "", err
	}
	err = s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("INSERT INTO certificates VALUES (?,?,?,?)", id, t.ID, tok, now); err != nil {
			return err
		}
		return s.audit(tx, t.ID, "certificate.issued", map[string]any{"id": id, "proofs": len(c.Proofs)})
	})
	return id, tok, err
}

// Certificate returns a stored certificate token.
func (s *Service) Certificate(id string) (string, error) {
	var tok string
	err := s.db.QueryRow("SELECT token FROM certificates WHERE id=?", id).Scan(&tok)
	if errors.Is(err, sql.ErrNoRows) {
		return "", bad(404, "certificate not found")
	}
	return tok, err
}

// CertURL is where anyone can check a certificate.
func (s *Service) CertURL(id string) string { return s.publicURL + "/c/" + id }

// certificatePage serves /c/<id>: the certificate, verified by this server's own key, for auditors and clients.
func certificatePage(svc *Service, w http.ResponseWriter, id string) {
	tok, err := svc.Certificate(id)
	var doc map[string]any
	if err == nil {
		doc, err = license.VerifyDoc(CertPrefix, tok, map[string]string{svc.signer.Kid: svc.signer.PublicKey()})
	}
	for k, v := range securityHeaders {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", returnCSP)
	e := html.EscapeString
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`)
	b.WriteString(`<title>Securenetes Mirror Proof Certificate</title></head><body style="font:16px/1.5 system-ui,sans-serif;max-width:820px;margin:2rem auto;padding:0 1rem;color:#1a1a1a">`)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		b.WriteString(`<h1 style="color:#b00">Not a valid certificate</h1><p>` + e(err.Error()) + `</p></body></html>`)
		_, _ = w.Write([]byte(b.String()))
		return
	}
	issued, _ := doc["issued"].(float64)
	fmt.Fprintf(&b, `<p style="color:#070;font-weight:600">&#10003; Verified: signed by Securenetes (key %s)</p>`, e(fmt.Sprint(doc["kid"])))
	fmt.Fprintf(&b, `<h1 style="margin-bottom:.2rem">Mirror Proof Certificate</h1><p style="margin-top:0;color:#555">%s &middot; issued %s &middot; %s</p>`,
		e(fmt.Sprint(doc["tenant_name"])), time.Unix(int64(issued), 0).UTC().Format("2006-01-02 15:04 UTC"), e(fmt.Sprint(doc["id"])))
	fmt.Fprintf(&b, `<p>Every attack below <b>worked</b> on an isolated mirror (duplicate) of this company's systems, was <b>blocked</b> after the heal, `+
		`and the service stayed <b>healthy</b>. Resources mapped: %v &middot; holes found: %v &middot; healed: %v &middot; runtime defences accepted: %v.</p>`,
		doc["resources"], doc["findings"], doc["healed"], doc["defences"])
	b.WriteString(`<table style="width:100%;border-collapse:collapse;font-size:14px"><tr style="text-align:left;border-bottom:2px solid #ccc"><th>Target</th><th>Hole</th><th>Attack before</th><th>After heal</th><th>Health</th><th>Heal</th></tr>`)
	if ps, ok := doc["proofs"].([]any); ok {
		for _, p := range ps {
			m, _ := p.(map[string]any)
			fmt.Fprintf(&b, `<tr style="border-bottom:1px solid #eee"><td>%s</td><td>%s</td><td>%s</td><td style="color:#070">%s</td><td style="color:#070">%s</td><td>%s</td></tr>`,
				e(fmt.Sprint(m["target"])), e(fmt.Sprint(m["hole"])), e(fmt.Sprint(m["attack_before"])), e(fmt.Sprint(m["attack_after"])),
				e(fmt.Sprint(m["health_after"])), e(fmt.Sprint(m["heal"])))
		}
	}
	b.WriteString(`</table>`)
	if tw := fmt.Sprint(doc["twin"]); tw != "" {
		b.WriteString(`<p><b>Kubernetes API-server twin:</b> ` + e(tw) + `</p>`)
	}
	fmt.Fprintf(&b, `<p style="font-size:13px;color:#555">The tests ran on the company's side with a licensed Securenetes binary (%s), on a duplicate, never on production. `+
		`Securenetes signed the results it received; evidence digest (sha256 of the healed configuration and findings): <code>%s</code>. `+
		`Check offline: <code>securenetes certificate verify</code>.</p></body></html>`, e(fmt.Sprint(doc["version"])), e(fmt.Sprint(doc["evidence"])))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

// decodeClaim reads a certificate claim (strict: unknown fields are refused).
func decodeClaim(raw []byte) (CertClaim, error) {
	var c CertClaim
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, bad(400, "certificate claim: %s", err)
	}
	return c, nil
}
