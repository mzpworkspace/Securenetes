package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

// Every built-in trusted key must be a real Ed25519 public key, or customer binaries reject every licence.
func TestBuiltInPublicKeysAreEd25519(t *testing.T) {
	if len(PublicKeys) == 0 {
		t.Fatal("no built-in public key: customer binaries would reject every server licence")
	}
	for kid, pub := range PublicKeys {
		raw, err := base64.StdEncoding.DecodeString(pub)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			t.Fatalf("PublicKeys[%q] is not a base64 Ed25519 public key (%d bytes, %v)", kid, len(raw), err)
		}
	}
}
