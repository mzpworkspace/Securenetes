package billing

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/license"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

func (e env) buy(t *testing.T, tenant, plan, cycle string) Activation {
	t.Helper()
	p, err := plans.Plans[plan].Price(cycle, "INR")
	if err != nil {
		t.Fatal(err)
	}
	a, err := e.svc.RecordManualPayment(tenant, plan, cycle, p, fmt.Sprintf("UTR%09d", *e.clock%1_000_000_000+int64(len(plan))), "admin")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (e env) status(t *testing.T, id string) KeyStatus {
	t.Helper()
	tn, err := e.svc.Tenant(id)
	if err != nil {
		t.Fatal(err)
	}
	return e.svc.Status(tn)
}

// A company makes its own key on Free; paying gives the same key exactly the days bought.
func TestSignupGivesAFreeKeyThatPayingUnlocksForTheDaysBought(t *testing.T) {
	e := setup(t)
	tn, key, err := e.svc.Signup("Beta Labs", " Ops@Beta.Example ", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(key, "snk_") || len(key) < 40 || tn.Plan != "free" || tn.Email != "ops@beta.example" {
		t.Fatalf("signup: %+v %q", tn, key)
	}
	var stored string
	_ = e.svc.db.QueryRow("SELECT api_key_hash FROM tenants WHERE id=?", tn.ID).Scan(&stored)
	if stored == key || stored != HashKey(key) {
		t.Fatal("key not stored as its hash only")
	}
	if got, err := e.svc.TenantByKey(key); err != nil || got.ID != tn.ID {
		t.Fatal("new key does not authenticate")
	}
	if st := e.status(t, tn.ID); st.State != "free" || st.DaysRemaining != 0 {
		t.Fatalf("free status: %+v", st)
	}
	if tok, _ := e.svc.IssueLicense(tn.ID); tok != nil {
		t.Fatal("Free key got a paid licence")
	}
	for _, bad := range []string{"", "nobody", "a@b", "x y@z.com"} {
		if _, _, err := e.svc.Signup("X", bad, ""); err == nil {
			t.Fatalf("email %q accepted", bad)
		}
	}
	if _, _, err := e.svc.Signup("Beta again", "ops@beta.example", ""); err == nil || err.(*Error).Status != 409 {
		t.Fatalf("second key for the same email: %v", err)
	}

	start := *e.clock
	e.buy(t, tn.ID, "starter", "monthly")
	if st := e.status(t, tn.ID); st.State != "active" || st.DaysRemaining != 30 || st.ExpiresAt != start+30*day || st.RenewSoon {
		t.Fatalf("monthly: %+v", st)
	}
	// the licence ends with the paid days (plus grace), never later
	tok, _ := e.svc.IssueLicense(tn.ID)
	p := e.verify(t, tok)
	if exp := int64(p["exp"].(float64)); exp > start+30*day+int64(plans.GraceDays["monthly"])*day {
		t.Fatalf("licence outlives the paid days: %d", exp)
	}

	// a yearly company: 365 days
	ty, _, _ := e.svc.Signup("Gamma", "it@gamma.example", "")
	e.buy(t, ty.ID, "pro", "yearly")
	if st := e.status(t, ty.ID); st.DaysRemaining != 365 || st.ExpiresAt != start+365*day {
		t.Fatalf("yearly: %+v", st)
	}
}

// Renewing adds days to the same key: before the end they follow the days left, after the end they start now.
func TestRenewalStacksOnTheSameKey(t *testing.T) {
	e := setup(t)
	start := *e.clock
	e.buy(t, e.t.ID, "starter", "monthly")
	*e.clock += 25 * day
	if st := e.status(t, e.t.ID); st.DaysRemaining != 5 || st.RenewSoon { // 5 days left is not yet "soon"
		t.Fatalf("day 25: %+v", st)
	}
	*e.clock += 2 * day // 3 days left: reminder
	if st := e.status(t, e.t.ID); !st.RenewSoon || st.DaysRemaining != 3 || !strings.Contains(st.Message, "renew") {
		t.Fatalf("day 27: %+v", st)
	}
	e.buy(t, e.t.ID, "starter", "monthly") // early renewal
	if st := e.status(t, e.t.ID); st.ExpiresAt != start+60*day {
		t.Fatalf("early renewal must stack: %+v", st)
	}
	*e.clock = start + 60*day + 1 // paid days over: grace
	if st := e.status(t, e.t.ID); st.State != "grace" || !st.RenewSoon {
		t.Fatalf("grace: %+v", st)
	}
	*e.clock = start + 60*day + int64(plans.GraceDays["monthly"])*day + 1 // fail closed
	if st := e.status(t, e.t.ID); st.State != "expired" || st.DaysRemaining != 0 {
		t.Fatalf("expired: %+v", st)
	}
	if tok, _ := e.svc.IssueLicense(e.t.ID); tok != nil {
		t.Fatal("expired key got a licence")
	}
	if _, _, err := e.svc.IssueCertificate(e.t.ID, CertClaim{Proofs: []CertProof{{AttackBefore: "WORKED", AttackAfter: "BLOCKED", HealthAfter: "PASS"}}}); err == nil || err.(*Error).Status != 402 {
		t.Fatal("expired key may mint certificates")
	}
	now := *e.clock
	e.buy(t, e.t.ID, "starter", "monthly") // renewal after the end: from now
	if st := e.status(t, e.t.ID); st.State != "active" || st.ExpiresAt != now+30*day {
		t.Fatalf("late renewal: %+v", st)
	}
}

// Moving to another plan keeps what was paid, converted at the new plan's price.
func TestPlanChangeCarriesThePaidTime(t *testing.T) {
	e := setup(t)
	start := *e.clock
	e.buy(t, e.t.ID, "pro", "monthly")
	*e.clock += 10 * day // 20 days of Pro left
	e.buy(t, e.t.ID, "enterprise", "monthly")
	left := int64(20 * day)
	want := *e.clock + left*1_099_900/2_999_900 + 30*day
	if st := e.status(t, e.t.ID); st.Plan != "enterprise" || st.ExpiresAt != want {
		t.Fatalf("upgrade: got %d want %d", st.ExpiresAt, want)
	}
	// down to Starter: the Enterprise time left buys more Starter days
	e2 := setup(t)
	e2.buy(t, e2.t.ID, "enterprise", "monthly")
	e2.buy(t, e2.t.ID, "starter", "monthly")
	if st := e2.status(t, e2.t.ID); st.ExpiresAt != start+30*day*2_999_900/499_900+30*day {
		t.Fatalf("downgrade: %+v", st)
	}
	if carry("test", "starter", 10*day) != 0 || carry("starter", "pro", -5) != 0 {
		t.Fatal("carry must give nothing without two sold prices")
	}
}

// A key that is rotated stops at once; a tampered key never matches.
func TestRotatedAndTamperedKeysAreRefused(t *testing.T) {
	e := setup(t)
	_, key, _ := e.svc.Signup("Delta", "sec@delta.example", "")
	tn, _ := e.svc.TenantByKey(key)
	nk, err := e.svc.RotateKey(tn.ID)
	if err != nil || nk == key {
		t.Fatal(err)
	}
	if _, err := e.svc.TenantByKey(key); err == nil {
		t.Fatal("old key still works")
	}
	if got, err := e.svc.TenantByKey(nk); err != nil || got.ID != tn.ID {
		t.Fatal("new key does not work")
	}
	tampered := flipLast(nk)
	if _, err := e.svc.TenantByKey(tampered); err == nil {
		t.Fatal("tampered key accepted")
	}
	if _, err := e.svc.RotateKey("tn_0000000000000000"); err == nil {
		t.Fatal("rotated an unknown company")
	}
}

// A share code on a self-made key rewards the sharer only when the new company pays: free sign-ups alone can be
// made up, payments cannot.
func TestSelfSignupRewardsTheSharerOnlyOnPayment(t *testing.T) {
	e := setup(t)
	e.buy(t, e.t.ID, "pro", "monthly")
	ref, err := e.svc.ReferralOf(e.t.ID)
	if err != nil {
		t.Fatal(err)
	}
	code := ref.Code
	before := e.status(t, e.t.ID).ExpiresAt
	var fakes []string
	for i := 0; i < 3; i++ {
		tn, _, err := e.svc.Signup("Fake", fmt.Sprintf("f%d@fake.example", i), code)
		if err != nil {
			t.Fatal(err)
		}
		fakes = append(fakes, tn.ID)
	}
	var bonus *int64
	_ = e.svc.db.QueryRow("SELECT bonus_until FROM tenants WHERE id=?", e.t.ID).Scan(&bonus)
	if bonus != nil && *bonus > *e.clock {
		t.Fatal("free sign-ups gave the sharer capacity")
	}
	e.buy(t, fakes[0], "starter", "monthly") // one real customer
	_ = e.svc.db.QueryRow("SELECT bonus_until FROM tenants WHERE id=?", e.t.ID).Scan(&bonus)
	if bonus == nil || *bonus <= *e.clock {
		t.Fatal("a paying shared company did not give capacity")
	}
	if after := e.status(t, e.t.ID).ExpiresAt; after != before+int64(plans.ReferralDays)*day {
		t.Fatalf("sharer days: %d -> %d", before, after)
	}
	if _, _, err := e.svc.Signup("X", "x@x.example", "ref_nope"); err == nil {
		t.Fatal("unknown share code accepted")
	}
}

func TestSignupOverHTTPIsShownOnceAndRateLimited(t *testing.T) {
	e := setup(t)
	*e.clock = time.Now().Unix()
	h, _ := Handler(e.svc, adminToken)
	srv := httptest.NewServer(h)
	defer srv.Close()
	post := func(path, token string, body any, fwd string) (int, map[string]any) {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if fwd != "" {
			req.Header.Set("X-Forwarded-For", fwd)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	code, m := post("/v1/signup", "", map[string]string{"name": "Web Co", "email": "a@web.example"}, "198.51.100.1")
	key, _ := m["api_key"].(string)
	if code != 201 || !strings.HasPrefix(key, "snk_") || m["status"].(map[string]any)["state"] != "free" {
		t.Fatalf("signup: %d %v", code, m)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	resp, _ := http.DefaultClient.Do(req)
	var me map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&me)
	resp.Body.Close()
	if me["status"].(map[string]any)["state"] != "free" || strings.Contains(fmt.Sprint(me), key) {
		t.Fatalf("me: %v", me)
	}
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/v1/license", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 402 {
		t.Fatalf("free key got a licence: %d", resp.StatusCode)
	}
	if code, m := post("/v1/key/rotate", key, nil, ""); code != 200 || m["api_key"] == key {
		t.Fatalf("rotate: %d %v", code, m)
	}
	// 5 per client address per hour (the proxy on this machine names the client); others are not blocked
	for i := 2; i <= SignupsPerClient; i++ {
		if code, _ := post("/v1/signup", "", map[string]string{"name": "W", "email": fmt.Sprintf("w%d@web.example", i)}, "198.51.100.1"); code != 201 {
			t.Fatalf("signup %d: %d", i, code)
		}
	}
	if code, _ := post("/v1/signup", "", map[string]string{"name": "W", "email": "w9@web.example"}, "203.0.113.7, 198.51.100.1"); code != 429 {
		t.Fatalf("limit not applied (a forged first X-Forwarded-For entry must not escape it): %d", code)
	}
	if code, _ := post("/v1/signup", "", map[string]string{"name": "W", "email": "w9@web.example"}, "198.51.100.2"); code != 201 {
		t.Fatalf("another client blocked: %d", code)
	}
}

func TestSignupLimiterWindow(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := newLimiter(2, 3, time.Hour)
	l.now = func() time.Time { return now }
	if !l.allow("a") || !l.allow("a") || l.allow("a") || !l.allow("b") || l.allow("c") {
		t.Fatal("per-client or total limit wrong")
	}
	now = now.Add(time.Hour)
	if !l.allow("a") {
		t.Fatal("window did not reset")
	}
}

// The licence a paid key gets carries the plan's limits; a forged licence is refused offline.
func TestPaidKeyLicenceIsSignedAndTamperProof(t *testing.T) {
	e := setup(t)
	e.buy(t, e.t.ID, "pro", "monthly")
	tok, _ := e.svc.IssueLicense(e.t.ID)
	p := e.verify(t, tok)
	if p["plan"] != "pro" {
		t.Fatalf("plan: %v", p["plan"])
	}
	parts := strings.Split(*tok, ".")
	parts[len(parts)-2] = flipLast(parts[len(parts)-2])
	if _, err := license.Verify(strings.Join(parts, "."), time.Unix(*e.clock, 0), e.pubs); err == nil {
		t.Fatal("edited licence accepted")
	}
}

// flipLast changes the last character to another one of the same alphabet.
func flipLast(s string) string {
	if s[len(s)-1] == 'A' {
		return s[:len(s)-1] + "B"
	}
	return s[:len(s)-1] + "A"
}
