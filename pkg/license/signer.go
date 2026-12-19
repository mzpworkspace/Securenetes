package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"

	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// GenerateKeypair returns (private key, public key) as base64 of the raw 32-byte Ed25519 keys.
func GenerateKeypair() (string, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv.Seed()), base64.StdEncoding.EncodeToString(pub), nil
}

// Signer issues licences (billing server only: it holds the private key).
type Signer struct {
	key ed25519.PrivateKey
	Kid string
}

// NewSigner loads a base64 raw Ed25519 private key.
func NewSigner(privB64, kid string) (*Signer, error) {
	seed, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("signing key must be base64 of a raw 32-byte Ed25519 key (from `securenetes-enterprise keygen`)")
	}
	if kid == "" {
		return nil, errors.New("signing key id is missing")
	}
	return &Signer{key: ed25519.NewKeyFromSeed(seed), Kid: kid}, nil
}

// PublicKey of the signer (base64).
func (s *Signer) PublicKey() string {
	return base64.StdEncoding.EncodeToString(s.key.Public().(ed25519.PublicKey))
}

func b64e(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Issue signs a licence for a tenant. limits nil = the plan's limits.
func (s *Signer) Issue(tenantID, tenantName, planID string, expiresAt int64, limits map[string]int, now int64) (string, error) {
	p, err := plans.Get(planID)
	if err != nil {
		return "", err
	}
	if limits == nil {
		limits = p.Limits
	}
	features := append([]string{}, p.Features...)
	sort.Strings(features)
	lid := make([]byte, 16)
	if _, err := rand.Read(lid); err != nil {
		return "", err
	}
	payload := map[string]any{"v": 1, "kid": s.Kid, "lid": hex.EncodeToString(lid), "tenant": tenantID,
		"tenant_name": tenantName, "plan": p.ID, "features": features, "limits": limits,
		"iat": now, "nbf": now, "exp": expiresAt}
	raw, err := json.Marshal(payload) // compact, keys sorted
	if err != nil {
		return "", err
	}
	body := prefix + "." + b64e(raw)
	return body + "." + b64e(ed25519.Sign(s.key, []byte(body))), nil
}
