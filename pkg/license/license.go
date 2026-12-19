// Package license verifies Securenetes licences offline (the billing server signs them, see signer.go):
// token SN1.<base64url(payload JSON)>.<base64url(Ed25519 signature over "SN1.<payload part>")>.
// No valid licence = the Free plan, never a crash.
package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/plans"
)

const (
	prefix    = "SN1"
	clockSkew = 300
	maxToken  = 8192
)

// PublicKeys may sign licences: key id -> base64 raw Ed25519 public key (from `securenetes-enterprise keygen`).
// Deliberately not read from the environment (anyone could add their own key).
var PublicKeys = map[string]string{
	// The billing server at securenetes.storive.in (also served at /v1/certificates/public-key).
	"sn-2026-12": "Chg5t9ovRBWIi9Cagvk9fZbXqyOJXDE9tV3XLRDbtY4=",
}

// BuildKID and BuildPublicKey add one more trusted key at build time (the release build, not the environment):
//
//	go build -ldflags "-X .../pkg/license.BuildKID=sn-2026-12 -X .../pkg/license.BuildPublicKey=BASE64"
var BuildKID, BuildPublicKey string

func init() {
	if BuildKID != "" && BuildPublicKey != "" {
		PublicKeys[BuildKID] = BuildPublicKey
	}
}

// FreeFeatures are what every user gets: the whole loop once, on their own machine (find, detail, heal, prove
// on the mirror, apply, report). Staying on guard is a plan's: lock, gate, live defence, AI hunters, certificate.
var FreeFeatures = []string{"scan", "viz", "json", "intel", "switch", "chokepoints", "fix", "mirror"}

// Entitlement is what this run may do.
type Entitlement struct {
	Plan       string
	Features   map[string]bool
	Limits     map[string]int
	Tenant     string
	TenantName string
	ExpiresAt  int64
	Problem    string // why we fell back to Free, if we did
}

// Allows reports whether a feature is in the plan.
func (e Entitlement) Allows(f string) bool { return e.Features[f] }

// Free is the Free plan. Under plans.OpenAccess it has every feature and no limits (the founder's decision while
// Securenetes becomes known); otherwise it is Limited.
func Free(problem string) Entitlement {
	if !plans.OpenAccess {
		return Limited(problem)
	}
	p, err := plans.Effective("free")
	if err != nil { // the free plan is defined in code: this cannot fail unless the code is broken
		return Limited(problem)
	}
	f := map[string]bool{}
	for _, x := range p.Features {
		f[x] = true
	}
	l := map[string]int{}
	for k := range FreeLimits {
		l[k] = 0
	}
	for k, v := range p.Limits {
		l[k] = v
	}
	return Entitlement{Plan: "free", Features: f, Limits: l, Problem: problem}
}

// Limited is the limited Free share: FreeFeatures and FreeLimits. The MCP group always runs on it, whatever the
// machine holds and whether or not everything is open: MCP stays the open door, Free and limited.
func Limited(problem string) Entitlement {
	f := map[string]bool{}
	for _, x := range FreeFeatures {
		f[x] = true
	}
	l := map[string]int{}
	for k, v := range FreeLimits {
		l[k] = v
	}
	return Entitlement{Plan: "free", Features: f, Limits: l, Problem: problem}
}

func b64d(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// Verify returns the payload of a valid token.
func Verify(token string, now time.Time, pubs map[string]string) (map[string]any, error) {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > maxToken {
		return nil, errors.New("empty or oversized licence")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != prefix {
		return nil, errors.New("not a Securenetes licence")
	}
	raw, err1 := b64d(parts[1])
	sig, err2 := b64d(parts[2])
	var payload map[string]any
	if err1 != nil || err2 != nil || json.Unmarshal(raw, &payload) != nil {
		return nil, errors.New("licence is corrupted")
	}
	if v, _ := payload["v"].(float64); v != 1 {
		return nil, errors.New("unsupported licence version")
	}
	if pubs == nil {
		pubs = PublicKeys
	}
	pub, ok := pubs[fmt.Sprint(payload["kid"])]
	key, err := base64.StdEncoding.DecodeString(pub)
	if !ok || err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("licence signed by an unknown key")
	}
	if !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, errors.New("licence signature is invalid (edited or forged)")
	}
	ts := map[string]int64{}
	for _, k := range []string{"iat", "nbf", "exp"} {
		f, ok := payload[k].(float64)
		if !ok || f != float64(int64(f)) {
			return nil, fmt.Errorf("licence is missing %s", k)
		}
		ts[k] = int64(f)
	}
	if ts["nbf"] > now.Unix()+clockSkew {
		return nil, errors.New("licence is not valid yet (check the machine clock)")
	}
	if ts["exp"] <= now.Unix() {
		return nil, fmt.Errorf("licence expired on %s", time.Unix(ts["exp"], 0).UTC().Format("2006-01-02"))
	}
	if _, ok := payload["features"].([]any); !ok {
		return nil, errors.New("licence has no features")
	}
	if _, ok := payload["limits"].(map[string]any); !ok {
		return nil, errors.New("licence has no features")
	}
	return payload, nil
}

// FromPayload turns a verified payload into an entitlement.
func FromPayload(p map[string]any) Entitlement {
	f := map[string]bool{}
	for _, x := range p["features"].([]any) {
		if s, ok := x.(string); ok {
			f[s] = true
		}
	}
	exp, _ := p["exp"].(float64)
	l := map[string]int{}
	for k, v := range p["limits"].(map[string]any) {
		if n, ok := v.(float64); ok {
			l[k] = int(n)
		}
	}
	name, _ := p["tenant_name"].(string)
	return Entitlement{Plan: fmt.Sprint(p["plan"]), Features: f, Limits: l, Tenant: fmt.Sprint(p["tenant"]),
		TenantName: name, ExpiresAt: int64(exp)}
}

func defaultPath() string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "securenetes", "license")
}

// Token finds the licence text (flag, $SECURENETES_LICENSE, $SECURENETES_LICENSE_FILE, ~/.config/securenetes/license)
// without checking it; when there is none, problem says why ("" = simply no licence on this machine).
func Token(flagValue string) (token, problem string) {
	switch {
	case strings.HasPrefix(strings.TrimSpace(flagValue), prefix+"."):
		return flagValue, ""
	case flagValue != "":
		b, err := os.ReadFile(flagValue)
		if err != nil {
			return "", "could not read the licence file"
		}
		return nonBlank(b)
	case os.Getenv("SECURENETES_LICENSE") != "":
		return os.Getenv("SECURENETES_LICENSE"), ""
	}
	path := os.Getenv("SECURENETES_LICENSE_FILE")
	if path == "" {
		path = defaultPath()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", ""
	}
	return nonBlank(b)
}

func nonBlank(b []byte) (string, string) {
	if strings.TrimSpace(string(b)) == "" {
		return "", "the licence file is empty"
	}
	return string(b), ""
}

// Load finds the licence (see Token) and checks it; no valid licence is the Free plan.
func Load(flagValue string) Entitlement {
	token, problem := Token(flagValue)
	if token == "" {
		return Free(problem)
	}
	p, err := Verify(token, time.Now(), nil)
	if err != nil {
		return Free(err.Error())
	}
	return FromPayload(p)
}

// CheapestPlanWith names the cheapest plan that includes a feature (for upgrade messages).
func CheapestPlanWith(feature string) string {
	if p := plans.CheapestWith(feature); p != "" {
		return p
	}
	return "Enterprise"
}
