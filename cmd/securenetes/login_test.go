package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/dash"
	"github.com/mzpworkspace/securenetes/pkg/license"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// keyServer is a stand-in for the hosted key server (which lives in the Enterprise edition): it speaks the same
// contract the client uses (GET /v1/license, POST /v1/reports, Bearer company key) and signs licences with a key
// this binary trusts for the test.
type keyServer struct {
	mu      sync.Mutex
	signer  *license.Signer
	tenants map[string]*fakeTenant // by company key
	URL     string
}

type fakeTenant struct {
	id, plan string
	expires  int64
	reports  [][]byte
}

func newKeyServer(t *testing.T) *keyServer {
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
	ks := &keyServer{signer: signer, tenants: map[string]*fakeTenant{}}
	srv := httptest.NewServer(http.HandlerFunc(ks.serve))
	t.Cleanup(srv.Close)
	ks.URL = srv.URL
	return ks
}

// signup gives a new free company key (the real server does this on /pay).
func (ks *keyServer) signup(t *testing.T) (key, tenant string) {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	key = "snk_" + base64.RawURLEncoding.EncodeToString(b)[:43]
	ks.mu.Lock()
	defer ks.mu.Unlock()
	tenant = fmt.Sprintf("ten_%d", len(ks.tenants)+1)
	ks.tenants[key] = &fakeTenant{id: tenant, plan: "free"}
	return key, tenant
}

func (ks *keyServer) pay(key, plan string, days int) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.tenants[key].plan, ks.tenants[key].expires = plan, time.Now().Add(time.Duration(days)*24*time.Hour).Unix()
}

func (ks *keyServer) rotate(key string) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	delete(ks.tenants, key)
}

func (ks *keyServer) reports(key string) [][]byte {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if tn := ks.tenants[key]; tn != nil {
		return tn.reports
	}
	return nil
}

func (ks *keyServer) serve(w http.ResponseWriter, r *http.Request) {
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	ks.mu.Lock()
	tn := ks.tenants[key]
	ks.mu.Unlock()
	if tn == nil {
		reply(http.StatusUnauthorized, map[string]string{"error": "unknown key"})
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/license":
		if tn.plan == "free" {
			reply(http.StatusPaymentRequired, map[string]string{"error": "no paid plan on this key (free): the key works on Free"})
			return
		}
		tok, err := ks.signer.Issue(tn.id, "Login Co", tn.plan, tn.expires, nil, time.Now().Unix())
		if err != nil {
			reply(http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		days := int(time.Until(time.Unix(tn.expires, 0)).Hours()/24 + 0.5)
		reply(http.StatusOK, map[string]any{"license": tok, "plan": tn.plan, "status": map[string]any{
			"plan": tn.plan, "state": "active", "expires_at": tn.expires, "days_remaining": days}})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/reports":
		b, err := io.ReadAll(io.LimitReader(r.Body, dash.MaxBytes+1))
		if err != nil || len(b) > dash.MaxBytes {
			reply(http.StatusRequestEntityTooLarge, map[string]string{"error": "report is over 2 MB"})
			return
		}
		if _, err := dash.Parse(b); err != nil {
			reply(http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		ks.mu.Lock()
		tn.reports = append(tn.reports, b)
		ks.mu.Unlock()
		reply(http.StatusCreated, map[string]string{"id": "rep_1", "dashboard": "/app"})
	default:
		reply(http.StatusNotFound, map[string]string{"error": "not found"})
	}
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
	ks := newKeyServer(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("SECURENETES_BILLING_URL", ks.URL)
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
	key, _ := ks.signup(t)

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
	ks.pay(key, "pro", 30)
	code, out = cli(t, "", "license", "pull")
	if code != exitOK || !strings.Contains(out, "plan:     pro, 30 days left") {
		t.Fatalf("pull after paying: %d %s", code, out)
	}
	if code, out := cli(t, "", "license", "status"); code != exitOK || !strings.Contains(out, "plan:     pro") ||
		!strings.Contains(out, "company key on this machine") {
		t.Fatalf("status: %s", out)
	}

	// a rotated key stops at once
	ks.rotate(key)
	if code, out := cli(t, "", "license", "pull"); code != exitNotEntitled || !strings.Contains(out, "does not know this key") {
		t.Fatalf("rotated key: %d %s", code, out)
	}
	// never over plain HTTP to another machine
	t.Setenv("SECURENETES_BILLING_URL", "http://billing.example.com")
	if code, out := cli(t, "", "license", "pull"); code != exitNotEntitled || !strings.Contains(out, "plain HTTP") {
		t.Fatalf("plain http: %d %s", code, out)
	}
}
