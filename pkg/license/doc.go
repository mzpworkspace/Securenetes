package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// SignDoc signs any JSON document with the vendor key: <prefix>.<base64url(payload)>.<base64url(sig)>.
// Used for licences (SN1) and certificates (SNC1); the prefix is part of what is signed, so one kind can
// never be passed off as another.
func (s *Signer) SignDoc(prefix string, payload any) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	body := prefix + "." + b64e(raw)
	return body + "." + b64e(ed25519.Sign(s.key, []byte(body))), nil
}

// VerifyDoc checks a signed document against the trusted keys (pubs nil = this build's keys) and returns its
// payload. The payload must carry "kid".
func VerifyDoc(prefix, token string, pubs map[string]string) (map[string]any, error) {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > 256*1024 {
		return nil, errors.New("empty or oversized document")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != prefix {
		return nil, errors.New("not a Securenetes " + prefix + " document")
	}
	raw, err1 := b64d(parts[1])
	sig, err2 := b64d(parts[2])
	var payload map[string]any
	if err1 != nil || err2 != nil || json.Unmarshal(raw, &payload) != nil {
		return nil, errors.New("document is corrupted")
	}
	if pubs == nil {
		pubs = PublicKeys
	}
	kid, _ := payload["kid"].(string)
	pub, ok := pubs[kid]
	key, err := base64.StdEncoding.DecodeString(pub)
	if !ok || err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("signed by an unknown key")
	}
	if !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, errors.New("signature is invalid (edited or forged)")
	}
	return payload, nil
}
