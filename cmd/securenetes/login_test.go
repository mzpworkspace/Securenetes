package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/billing"
	"github.com/mzpworkspace/securenetes/pkg/license"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// billingServer is a real billing server (in-process) whose signing key this binary trusts for the test.
func billingServer(t *testing.T) (*billing.Service, string) {
	t.Helper()
	priv, pub, err := license.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := license.NewSigner(priv, "sn-login-test")
	if err != nil {
		t.Fatal(err)
	}
	old := license.PublicKeys
	license.PublicKeys = map[string]string{"sn-login-test": pub}
	t.Cleanup(func() { license.PublicKeys = old })
	svc, err := billing.Open(filepath.Join(t.TempDir(), "b.db"), signer, billing.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { svc.Close() })
	h, err := billing.Handler(svc, strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return svc, srv.URL
}

func signup(t *testing.T, url, email string) string {
	t.Helper()
	resp, err := http.Post(url+"/v1/signup", "application/json",
		strings.NewReader(`{"name":"Login Co","email":"`+email+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m struct {
		Key    string `json:"api_key"`
		Tenant struct {
			ID string `json:"id"`
		} `json:"tenant"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&m)
	if resp.StatusCode != 201 {
		t.Fatalf("signup %d", resp.StatusCode)
	}
	return m.Key + "|" + m.Tenant.ID
}

func cli(t *testing.T, in string, args ...string) (int, string) {
	t.Helper()
	old := stdin
	stdin = strings.NewReader(in)
	defer func() { stdin = old }()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String() + errb.String()
}

// The whole customer path: a free key, `license login` (key from stdin, kept 0600), paying adds the days to the
// same key, `license pull` renews, a rotated key stops at once.
func TestLicenseLoginWithACompanyKey(t *testing.T) {
	svc, url := billingServer(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("SECURENETES_BILLING_URL", url)
	t.Setenv("SECURENETES_API_KEY", "")
	t.Setenv("SECURENETES_LICENSE", "")
	t.Setenv("SECURENETES_LICENSE_FILE", "")

	if code, out := cli(t, "", "license", "pull"); code != exitNotEntitled || !strings.Contains(out, "license login") {
		t.Fatalf("pull with no key: %d %s", code, out)
	}
	if code, out := cli(t, "not-a-key\n", "license", "login"); code != exitNotEntitled || exists(license.KeyPath()) ||
		!strings.Contains(out, "SOLUTION:") {
		t.Fatalf("bad key: %d %s", code, out)
	}
	kt := strings.Split(signup(t, url, "it@login.example"), "|")
	key, tenant := kt[0], kt[1]

	// Free key: saved, and the server says plainly it works on Free
	code, out := cli(t, key+"\n", "license", "login")
	if code != exitNotEntitled || !strings.Contains(out, "works on Free") || !strings.Contains(out, plans.PayURL()) {
		t.Fatalf("free login: %d %s", code, out)
	}
	st, err := os.Stat(license.KeyPath())
	if err != nil || st.Mode().Perm() != 0o600 || license.Key() != key {
		t.Fatalf("key not kept 0600: %v", err)
	}
	if strings.Contains(out, key) {
		t.Fatal("the key was printed back")
	}

	// paid: the same key now pulls a licence with the days left
	price, _ := plans.Plans["pro"].Price("monthly", "INR")
	if _, err := svc.RecordManualPayment(tenant, "pro", "monthly", price, "UTR000777888", "admin"); err != nil {
		t.Fatal(err)
	}
	code, out = cli(t, "", "license", "pull")
	if code != exitOK || !strings.Contains(out, "plan:     pro, 30 days left") {
		t.Fatalf("pull after paying: %d %s", code, out)
	}
	if code, out := cli(t, "", "license", "status"); code != exitOK || !strings.Contains(out, "plan:     pro") ||
		!strings.Contains(out, "company key on this machine") {
		t.Fatalf("status: %s", out)
	}

	// a rotated key stops at once
	if _, err := svc.RotateKey(tenant); err != nil {
		t.Fatal(err)
	}
	if code, out := cli(t, "", "license", "pull"); code != exitNotEntitled || !strings.Contains(out, "does not know this key") {
		t.Fatalf("rotated key: %d %s", code, out)
	}
	// never over plain HTTP to another machine
	t.Setenv("SECURENETES_BILLING_URL", "http://billing.example.com")
	if code, out := cli(t, "", "license", "pull"); code != exitNotEntitled || !strings.Contains(out, "plain HTTP") {
		t.Fatalf("plain http: %d %s", code, out)
	}
}

// `billing pubkey` prints the public half of the server's key, and says when this build does not trust it yet.
func TestBillingPubkeyPrintsThePublicHalfOnly(t *testing.T) {
	priv, pub, err := license.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SN_SIGNING_KEY", priv)
	t.Setenv("SN_SIGNING_KID", "sn-test-pub")
	code, out := cli(t, "", "billing", "pubkey")
	if code != exitOK || !strings.Contains(out, `"sn-test-pub": "`+pub+`",`) || strings.Contains(out, priv) ||
		!strings.Contains(out, "does not trust it yet") {
		t.Fatalf("%d %s", code, out)
	}
}
