package billing

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// open switches the free release on for one test (tests in this package do not run in parallel).
func open(t *testing.T) {
	t.Helper()
	plans.OpenAccess = true
	t.Cleanup(func() { plans.OpenAccess = false })
}

// While Securenetes is free: nothing is sold, the one public plan is Free with every feature and no limits, the
// team and the certificate work without paying, and a revoked key still gets nothing.
func TestOpenReleaseSellsNothingAndOpensEverything(t *testing.T) {
	open(t)
	e := setupWith(t, Options{Launch: 1_900_000_000})

	pp := e.svc.PublicPlans()
	if len(pp) != 1 || pp[0].ID != "free" || len(pp[0].Features) != len(plans.Features) {
		t.Fatalf("public plans: %+v", pp)
	}
	for k, v := range pp[0].Limits {
		if v != 0 {
			t.Fatalf("limit %s = %d, want 0 (unlimited)", k, v)
		}
	}
	for _, id := range plans.Order {
		if e.svc.Sold(plans.Plans[id]) {
			t.Fatalf("plan %s is on sale in the free release", id)
		}
	}
	if _, err := e.svc.StartCheckout(e.t.ID, "starter", "monthly", "razorpay"); status(err) != 410 {
		t.Fatal("checkout must be refused while everything is free", err)
	}
	if err := e.svc.ClaimUPI(e.t.ID, "ord_x", "123456789012"); status(err) != 410 {
		t.Fatal("a UPI claim must be refused while everything is free", err)
	}
	if o, err := e.svc.CurrentOffer(e.t.ID); err != nil || o.Active {
		t.Fatal("no comeback offer while nothing is sold", o, err)
	}

	// the launch window gives no trial plan: Free already has everything
	tn, _, err := e.svc.Signup("Beta Co", "ops@beta.example", "")
	if err != nil || tn.Plan != "free" {
		t.Fatal("sign-up in the free release stays on Free", tn.Plan, err)
	}
	if st := e.svc.Status(tn); !strings.Contains(st.Message, "Free for everyone") {
		t.Fatal(st.Message)
	}

	// team and certificate, without paying
	owner := Seat{Tenant: e.t, Role: RoleOwner, Name: "owner"}
	_, tok, err := e.svc.Invite(owner, "Asha", "asha@acme.example", RoleViewer)
	if err != nil {
		t.Fatal("a team works in the free release", err)
	}
	sid, _, err := e.svc.SignIn(tok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SeatOf(sid); err != nil {
		t.Fatal("a member's session stays valid in the free release", err)
	}
	claim := CertClaim{Version: "dev", Resources: 9, Findings: 108, Healed: 52, Twin: "accepted",
		Evidence: strings.Repeat("ab", 32), Proofs: []CertProof{{Target: "Deployment/shop/cache", Hole: "SN040 Redis without a password",
			Heal: "requirepass from a Secret", AttackBefore: "WORKED", AttackAfter: "BLOCKED", HealthAfter: "PASS"}}}
	if _, _, err := e.svc.IssueCertificate(e.t.ID, claim); err != nil {
		t.Fatal("the certificate works in the free release", err)
	}
	// a revoked key gets nothing, open or not
	if _, err := e.svc.Revoke(e.t.ID, "abuse", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.IssueCertificate(e.t.ID, claim); status(err) != 402 {
		t.Fatal("a revoked company gets no certificate", err)
	}
	if _, err := e.svc.SeatOf(sid); err == nil {
		t.Fatal("a revoked company's member is signed out")
	}
}

// Securenetes AI (paid from Securenetes' own model budget) is not given away: Free gets a 402 that says how to run
// the AI hunters on its own AI, and no model call is made.
func TestOpenReleaseAIGatewaySaysBringYourOwn(t *testing.T) {
	open(t)
	m := &fakeModel{in: 1, out: 1}
	_, srv, key := aiEnv(t, m)
	body := `{"model":"x","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}`
	if code, b := ask(t, srv, key, body); code != 402 || !strings.Contains(b, "ai connect") {
		t.Fatalf("free release AI: %d %s", code, b)
	}
	if len(m.got) != 0 {
		t.Fatal("no model call may be made for a refused request")
	}
}

// The pages say the truth of the release: no plan, price or "buy" while everything is free, and the plans come
// back unchanged when it is switched off.
func TestOpenReleasePagesShowNoPlansOrPrices(t *testing.T) {
	e := setup(t)
	h, err := Handler(e.svc, strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	get := func(path string) string {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d", path, resp.StatusCode)
		}
		return string(b)
	}
	noPlans := func(name, page string) {
		t.Helper()
		for _, bad := range []string{"Choose a plan", "₹", "$59", "Starter", "Enterprise", "Yearly billing", "Every paid plan",
			"subscribed", "net profit", "/v1/plans", "<!--open-->", "<!--closed-->"} {
			if strings.Contains(page, bad) {
				t.Errorf("%s page says %q: the product page never shows a plan or a price", name, bad)
			}
		}
	}
	closedHome, closedPay := get("/"), get("/pay")
	if !strings.Contains(closedPay, "Choose a plan") {
		t.Fatal("with plans on sale /pay sells them")
	}
	noPlans("closed home", closedHome)
	if !strings.Contains(closedHome, `href="/pay"`) || strings.Contains(closedHome, "Free for everyone") {
		t.Fatal("with plans on sale the home page leads to /pay and does not call it free")
	}
	open(t)
	home, pay := get("/"), get("/pay")
	noPlans("open home", home)
	for name, page := range map[string]string{"home": home, "pay": pay} {
		for _, bad := range []string{"Choose a plan", "₹", "Starter", "Enterprise", "Yearly billing", "Every paid plan", "subscribed",
			"net profit"} {
			if strings.Contains(page, bad) {
				t.Errorf("%s page in the free release still says %q", name, bad)
			}
		}
	}
	if !strings.Contains(home, "Apache License 2.0") || !strings.Contains(pay, "Apache License 2.0") {
		t.Fatal("the free pages must say it is open source, under the Apache License 2.0")
	}
	if !strings.Contains(home, "Free for everyone") || !strings.Contains(pay, "Sign in with email") ||
		!strings.Contains(pay, "/app/login/email") {
		t.Fatal("the free pages must offer a key and sign-in by email")
	}
	if app := get("/app"); !strings.Contains(app, "Sign in with your email") {
		t.Fatal("the dashboard sign-in must offer sign-in by email")
	}
}
