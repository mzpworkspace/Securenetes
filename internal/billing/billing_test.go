package billing

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/license"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

const keySecret, whSecret, adminToken = "rzp_secret", "wh_secret", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const day = 86400

// fakeRazorpay: real signature checks; the network calls are replaced by an in-memory Razorpay.
type fakeRazorpay struct {
	*Razorpay
	orders   map[string][2]any
	payments map[string]Payment
	n        int
}

func newFake() *fakeRazorpay {
	r, _ := NewRazorpay("rzp_test_key", keySecret, whSecret)
	f := &fakeRazorpay{Razorpay: r, orders: map[string][2]any{}, payments: map[string]Payment{}}
	r.Create = func(amount int64, currency, _ string, _ map[string]string) (string, error) {
		f.n++
		id := fmt.Sprintf("order_%d", f.n)
		f.orders[id] = [2]any{amount, currency}
		return id, nil
	}
	r.Fetch = func(id string) (Payment, error) { return f.payments[id], nil }
	return f
}

func (f *fakeRazorpay) pay(order string, amount int64, status string) (string, string) {
	id := fmt.Sprintf("pay_%d", len(f.payments)+1)
	o := f.orders[order]
	if amount == 0 {
		amount = o[0].(int64)
	}
	if status == "" {
		status = "captured"
	}
	f.payments[id] = Payment{id, order, amount, o[1].(string), status}
	return id, hmacHex(keySecret, []byte(order+"|"+id))
}

func (f *fakeRazorpay) webhook(event, pid, eventID string) ([]byte, http.Header) {
	b, _ := json.Marshal(map[string]any{"event": event, "payload": map[string]any{"payment": map[string]any{"entity": f.payments[pid]}}})
	return b, http.Header{"X-Razorpay-Signature": {hmacHex(whSecret, b)}, "X-Razorpay-Event-Id": {eventID}}
}

func rzp(pid, sig string) map[string]string {
	return map[string]string{"razorpay_payment_id": pid, "razorpay_signature": sig}
}

type env struct {
	svc   *Service
	rzp   *fakeRazorpay
	clock *int64
	t     Tenant
	pubs  map[string]string
}

func setupWith(t *testing.T, o Options) env {
	priv, pub, err := license.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := license.NewSigner(priv, "sn-test")
	if err != nil {
		t.Fatal(err)
	}
	rz := newFake()
	o.Providers = append([]Provider{rz}, o.Providers...)
	if o.PublicURL == "" {
		o.PublicURL = "https://billing.example"
	}
	svc, err := Open(filepath.Join(t.TempDir(), "b.db"), signer, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { svc.Close() })
	clock := int64(1_800_000_000)
	svc.Now = func() int64 { return clock }
	tn, _, err := svc.CreateTenant("Acme Infra", "ops@acme.example", "infra business")
	if err != nil {
		t.Fatal(err)
	}
	return env{svc, rz, &clock, tn, map[string]string{"sn-test": pub}}
}

func setup(t *testing.T) env { return setupWith(t, Options{}) }

func (e env) verify(t *testing.T, tok *string) map[string]any {
	t.Helper()
	if tok == nil {
		t.Fatal("no licence issued")
	}
	p, err := license.Verify(*tok, time.Unix(*e.clock, 0), e.pubs)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func price(id, cycle string) int64 { p, _ := plans.Plans[id].Price(cycle, "INR"); return p }

func status(err error) int {
	if be, ok := err.(*Error); ok {
		return be.Status
	}
	return 0
}

func mustErr(t *testing.T, err error, contains string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), contains) {
		t.Fatalf("want error containing %q, got %v", contains, err)
	}
}

func (e env) plan(t *testing.T) string {
	tn, _ := e.svc.Tenant(e.t.ID)
	return tn.Plan
}

func TestCheckoutUnlocksTenant(t *testing.T) {
	e := setup(t)
	o, err := e.svc.StartCheckout(e.t.ID, "starter", "monthly", "razorpay")
	if err != nil || o.Amount != price("starter", "monthly") || o.Client["key_id"] != "rzp_test_key" {
		t.Fatal(err, o)
	}
	pid, sig := e.rzp.pay(o.ProviderOrderID, 0, "")
	res, err := e.svc.Confirm("razorpay", o.ProviderOrderID, e.t.ID, rzp(pid, sig))
	if err != nil || !res.Activated || res.Tenant.Plan != "starter" || res.Tenant.PeriodEnd != *e.clock+30*day {
		t.Fatal(err, res)
	}
	lic := e.verify(t, res.License)
	f := fmt.Sprint(lic["features"])
	// every paid plan gets the whole core: heal, lock, the mirror, the gate and fight-back
	if lic["tenant"] != e.t.ID || !strings.Contains(f, "fix") || !strings.Contains(f, "mirror") || !strings.Contains(f, "gate") {
		t.Fatal(lic)
	}
}

func TestBadSignatureIsRejected(t *testing.T) {
	e := setup(t)
	o, _ := e.svc.StartCheckout(e.t.ID, "pro", "monthly", "razorpay")
	pid, _ := e.rzp.pay(o.ProviderOrderID, 0, "")
	_, err := e.svc.Confirm("razorpay", o.ProviderOrderID, e.t.ID, rzp(pid, strings.Repeat("0", 64)))
	mustErr(t, err, "signature")
	if e.plan(t) != "free" {
		t.Fatal("still free")
	}
}

func TestUnderpaidOrUncapturedIsRejected(t *testing.T) {
	e := setup(t)
	o, _ := e.svc.StartCheckout(e.t.ID, "enterprise", "monthly", "razorpay")
	pid, sig := e.rzp.pay(o.ProviderOrderID, 100, "")
	_, err := e.svc.Confirm("razorpay", o.ProviderOrderID, e.t.ID, rzp(pid, sig))
	mustErr(t, err, "amount")
	pid, sig = e.rzp.pay(o.ProviderOrderID, 0, "authorized")
	_, err = e.svc.Confirm("razorpay", o.ProviderOrderID, e.t.ID, rzp(pid, sig))
	mustErr(t, err, "not captured")
	if e.plan(t) != "free" {
		t.Fatal("still free")
	}
}

func TestCannotConfirmAnotherTenantsOrder(t *testing.T) {
	e := setup(t)
	attacker, _, _ := e.svc.CreateTenant("Evil", "e@evil.example", "")
	o, _ := e.svc.StartCheckout(e.t.ID, "enterprise", "monthly", "razorpay")
	pid, sig := e.rzp.pay(o.ProviderOrderID, 0, "")
	_, err := e.svc.Confirm("razorpay", o.ProviderOrderID, attacker.ID, rzp(pid, sig))
	mustErr(t, err, "not found")
	if tn, _ := e.svc.Tenant(attacker.ID); tn.Plan != "free" {
		t.Fatal("attacker unlocked")
	}
}

func TestPaymentReplayedOnAnotherOrderDoesNotUnlock(t *testing.T) {
	e := setup(t)
	o1, _ := e.svc.StartCheckout(e.t.ID, "starter", "monthly", "razorpay")
	pid, sig := e.rzp.pay(o1.ProviderOrderID, 0, "")
	if _, err := e.svc.Confirm("razorpay", o1.ProviderOrderID, e.t.ID, rzp(pid, sig)); err != nil {
		t.Fatal(err)
	}
	o2, _ := e.svc.StartCheckout(e.t.ID, "enterprise", "yearly", "razorpay")
	if _, err := e.svc.Confirm("razorpay", o2.ProviderOrderID, e.t.ID, rzp(pid, sig)); err == nil {
		t.Fatal("signature is bound to order 1")
	}
	if e.plan(t) != "starter" {
		t.Fatal(e.plan(t))
	}
}

func TestCheckoutAndWebhookActivateOnce(t *testing.T) {
	e := setup(t)
	o, _ := e.svc.StartCheckout(e.t.ID, "pro", "monthly", "razorpay")
	pid, sig := e.rzp.pay(o.ProviderOrderID, 0, "")
	if _, err := e.svc.Confirm("razorpay", o.ProviderOrderID, e.t.ID, rzp(pid, sig)); err != nil {
		t.Fatal(err)
	}
	tn, _ := e.svc.Tenant(e.t.ID)
	body, h := e.rzp.webhook("payment.captured", pid, "evt_1")
	if r, err := e.svc.HandleWebhook("razorpay", body, h); err != nil || r != "activated" {
		t.Fatal(r, err)
	}
	if a, err := e.svc.Confirm("razorpay", o.ProviderOrderID, e.t.ID, rzp(pid, sig)); err != nil || a.Activated {
		t.Fatal("second activation must be a no-op", a, err)
	}
	if tn2, _ := e.svc.Tenant(e.t.ID); tn2.PeriodEnd != tn.PeriodEnd {
		t.Fatal("period extended twice")
	}
	if r, _ := e.svc.HandleWebhook("razorpay", body, h); r != "duplicate" {
		t.Fatal(r)
	}
}

func TestWebhookAloneUnlocksWhenBrowserClosed(t *testing.T) {
	e := setup(t)
	o, _ := e.svc.StartCheckout(e.t.ID, "enterprise", "yearly", "razorpay")
	pid, _ := e.rzp.pay(o.ProviderOrderID, 0, "")
	body, h := e.rzp.webhook("payment.captured", pid, "evt_9")
	if r, err := e.svc.HandleWebhook("razorpay", body, h); err != nil || r != "activated" {
		t.Fatal(r, err)
	}
	if tok, _ := e.svc.IssueLicense(e.t.ID); tok == nil {
		t.Fatal("no licence")
	}
}

func TestWebhookWithBadSignatureIsRefused(t *testing.T) {
	e := setup(t)
	o, _ := e.svc.StartCheckout(e.t.ID, "enterprise", "monthly", "razorpay")
	pid, _ := e.rzp.pay(o.ProviderOrderID, 0, "")
	body, h := e.rzp.webhook("payment.captured", pid, "evt_x")
	h.Set("X-Razorpay-Signature", strings.Repeat("f", 64))
	if _, err := e.svc.HandleWebhook("razorpay", body, h); status(err) != 401 {
		t.Fatal(err)
	}
	if e.plan(t) != "free" {
		t.Fatal("unlocked by a forged webhook")
	}
}

func TestRefundRevokesAndStopsNewLicences(t *testing.T) {
	e := setup(t)
	o, _ := e.svc.StartCheckout(e.t.ID, "pro", "monthly", "razorpay")
	pid, sig := e.rzp.pay(o.ProviderOrderID, 0, "")
	_, _ = e.svc.Confirm("razorpay", o.ProviderOrderID, e.t.ID, rzp(pid, sig))
	body, _ := json.Marshal(map[string]any{"event": "refund.processed", "payload": map[string]any{"refund": map[string]any{
		"entity": map[string]any{"payment_id": pid, "amount": 1, "currency": "INR"}}}})
	h := http.Header{"X-Razorpay-Signature": {hmacHex(whSecret, body)}, "X-Razorpay-Event-Id": {"evt_r"}}
	if r, err := e.svc.HandleWebhook("razorpay", body, h); err != nil || r != "revoked" {
		t.Fatal(r, err)
	}
	if tok, _ := e.svc.IssueLicense(e.t.ID); e.plan(t) != "free" || tok != nil {
		t.Fatal("refund must revoke")
	}
}

func TestRenewalStacksAndLicenceIsShortLived(t *testing.T) {
	e := setup(t)
	p := price("starter", "yearly")
	if _, err := e.svc.RecordManualPayment(e.t.ID, "starter", "yearly", p, "UTR000111", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RecordManualPayment(e.t.ID, "starter", "yearly", p, "UTR000222", "admin"); err != nil {
		t.Fatal(err)
	}
	if tn, _ := e.svc.Tenant(e.t.ID); tn.PeriodEnd != *e.clock+730*day {
		t.Fatal(tn.PeriodEnd)
	}
	tok, _ := e.svc.IssueLicense(e.t.ID)
	if exp := e.verify(t, tok)["exp"].(float64); int64(exp) != *e.clock+35*day {
		t.Fatal("licence must be short-lived", exp)
	}
	*e.clock += 731*day + 7*day
	if tok, _ := e.svc.IssueLicense(e.t.ID); tok != nil {
		t.Fatal("lapsed tenant got a licence")
	}
}

func TestManualPaymentChecksAmountAndReference(t *testing.T) {
	e := setup(t)
	_, err := e.svc.RecordManualPayment(e.t.ID, "enterprise", "monthly", 100, "UTR123456", "admin")
	mustErr(t, err, "does not match")
	p := price("starter", "monthly")
	if _, err := e.svc.RecordManualPayment(e.t.ID, "starter", "monthly", p, "utr123456", "admin"); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.RecordManualPayment(e.t.ID, "starter", "monthly", p, "UTR123456", "admin")
	mustErr(t, err, "already used")
}

func TestCustomLimitsGoIntoLicence(t *testing.T) {
	e := setup(t)
	if _, err := e.svc.RecordManualPayment(e.t.ID, "enterprise", "monthly", price("enterprise", "monthly"), "UTR999999", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetCustomLimits(e.t.ID, map[string]int{"max_clusters": 40}, "admin"); err != nil {
		t.Fatal(err)
	}
	tok, _ := e.svc.IssueLicense(e.t.ID)
	if l := e.verify(t, tok)["limits"].(map[string]any); l["max_clusters"].(float64) != 40 {
		t.Fatal(l)
	}
}

// ---------- test plan ----------

func TestTestPlanIsSoldOnlyWhenEnabledAndLastsOneDay(t *testing.T) {
	off := setup(t)
	if _, err := off.svc.StartCheckout(off.t.ID, "test", "day", "razorpay"); err == nil {
		t.Fatal("the test plan must not be sold unless SN_ENABLE_TEST_PLAN is on")
	}
	for _, p := range off.svc.PublicPlans() {
		if p.ID == "test" {
			t.Fatal("hidden plan listed")
		}
	}
	e := setupWith(t, Options{TestPlan: true})
	o, err := e.svc.StartCheckout(e.t.ID, "test", "day", "razorpay")
	if err != nil || o.Amount != 100 || o.Currency != "INR" {
		t.Fatal("₹1 =", o.Amount, err)
	}
	pid, sig := e.rzp.pay(o.ProviderOrderID, 0, "")
	a, err := e.svc.Confirm("razorpay", o.ProviderOrderID, e.t.ID, rzp(pid, sig))
	if err != nil || a.Tenant.Plan != "test" || a.Tenant.PeriodEnd != *e.clock+day {
		t.Fatal(a, err)
	}
	if exp := e.verify(t, a.License)["exp"].(float64); int64(exp) != *e.clock+day {
		t.Fatal("test licence: one day, no grace", exp)
	}
	if plans.CheapestWith("fix") != "Starter" {
		t.Fatal("upgrade messages must never point at the test plan")
	}
}

// ---------- direct UPI ----------

func TestUPIClaimNeedsAdminConfirmationAndUTRIsUsableOnce(t *testing.T) {
	e := setupWith(t, Options{TestPlan: true, UPI: &UPI{VPA: "founder@axl", Payee: "Securenetes"}})
	o, err := e.svc.StartCheckout(e.t.ID, "test", "day", "upi")
	if err != nil || o.Amount != 100 || !strings.HasPrefix(o.Client["uri"], "upi://pay?") ||
		!strings.HasPrefix(o.Client["uri"], "upi://pay?pa=founder@axl&") || !strings.Contains(o.Client["uri"], "am=1.00") {
		t.Fatal(o, err)
	}
	mustErr(t, e.svc.ClaimUPI(e.t.ID, o.OrderID, "12345"), "12-digit")
	other, _, _ := e.svc.CreateTenant("Evil", "e@evil.example", "")
	mustErr(t, e.svc.ClaimUPI(other.ID, o.OrderID, "123456789012"), "not found")
	if err := e.svc.ClaimUPI(e.t.ID, o.OrderID, "123456789012"); err != nil {
		t.Fatal(err)
	}
	if e.plan(t) != "free" {
		t.Fatal("a claim alone must never unlock")
	}
	pend, _ := e.svc.PendingUPI()
	if len(pend) != 1 || pend[0].UTR != "123456789012" || pend[0].Amount != "1.00" {
		t.Fatal(pend)
	}
	_, err = e.svc.ConfirmUPI(o.OrderID, "999999999999", "admin")
	mustErr(t, err, "does not match")
	a, err := e.svc.ConfirmUPI(o.OrderID, "123456789012", "admin")
	if err != nil || !a.Activated || a.Tenant.Plan != "test" {
		t.Fatal(a, err)
	}
	// the same UTR cannot unlock a second order or a manual payment
	o2, _ := e.svc.StartCheckout(e.t.ID, "test", "day", "upi")
	_ = e.svc.ClaimUPI(e.t.ID, o2.OrderID, "123456789012")
	_, err = e.svc.ConfirmUPI(o2.OrderID, "123456789012", "admin")
	mustErr(t, err, "already used")
	if pend, _ := e.svc.PendingUPI(); len(pend) != 1 || pend[0].OrderID != o2.OrderID {
		t.Fatal("confirmed orders leave the pending list", pend)
	}
}

// ---------- Stripe (a fake Stripe API; real signature checks) ----------

type fakeStripe struct {
	srv      *httptest.Server
	sessions map[string]map[string]any
	t        *testing.T
}

func newFakeStripe(t *testing.T) *fakeStripe {
	f := &fakeStripe{sessions: map[string]map[string]any{}, t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, _, ok := r.BasicAuth(); !ok || u != "sk_test_x" {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/checkout/sessions":
			_ = r.ParseForm()
			id := fmt.Sprintf("cs_test_%d", len(f.sessions)+1)
			if !strings.Contains(r.PostForm.Get("success_url"), "{CHECKOUT_SESSION_ID}") {
				t.Error("success_url must carry the session id")
			}
			var amt int64
			fmt.Sscan(r.PostForm.Get("line_items[0][price_data][unit_amount]"), &amt)
			f.sessions[id] = map[string]any{"id": id, "url": "https://checkout.stripe.test/" + id, "payment_status": "unpaid",
				"amount_total": amt, "currency": r.PostForm.Get("line_items[0][price_data][currency]"), "payment_intent": nil}
			_ = json.NewEncoder(w).Encode(f.sessions[id])
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/checkout/sessions/"):
			ss, ok := f.sessions[strings.TrimPrefix(r.URL.Path, "/v1/checkout/sessions/")]
			if !ok {
				w.WriteHeader(404)
				return
			}
			_ = json.NewEncoder(w).Encode(ss)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeStripe) pay(id string, amount int64) {
	f.sessions[id]["payment_status"] = "paid"
	f.sessions[id]["payment_intent"] = "pi_" + id
	if amount > 0 {
		f.sessions[id]["amount_total"] = amount
	}
}

func stripeEvent(st *Stripe, id, typ string, obj any, at time.Time) ([]byte, http.Header) {
	raw, _ := json.Marshal(map[string]any{"id": id, "type": typ, "data": map[string]any{"object": obj}})
	ts := fmt.Sprint(at.Unix())
	return raw, http.Header{"Stripe-Signature": {"t=" + ts + ",v1=" + hmacHex("whsec_test", append([]byte(ts+"."), raw...))}}
}

func TestStripeCheckoutReturnAndWebhook(t *testing.T) {
	fs := newFakeStripe(t)
	st, err := NewStripe("sk_test_x", "whsec_test")
	if err != nil {
		t.Fatal(err)
	}
	st.API = fs.srv.URL
	e := setupWith(t, Options{TestPlan: true, Providers: []Provider{st}})
	o, err := e.svc.StartCheckout(e.t.ID, "test", "day", "stripe")
	if err != nil || o.Currency != "INR" || o.Amount != 100 || !strings.HasPrefix(o.Client["url"], "https://checkout.stripe.test/") {
		t.Fatal(o, err)
	}
	// unpaid session: nothing unlocks
	_, err = e.svc.Confirm("stripe", o.ProviderOrderID, "", nil)
	mustErr(t, err, "not captured")
	// paid, but less than the price: refused
	fs.pay(o.ProviderOrderID, 50)
	_, err = e.svc.Confirm("stripe", o.ProviderOrderID, "", nil)
	mustErr(t, err, "amount")
	fs.pay(o.ProviderOrderID, 100)
	a, err := e.svc.Confirm("stripe", o.ProviderOrderID, "", nil)
	if err != nil || !a.Activated || a.Tenant.Plan != "test" {
		t.Fatal(a, err)
	}
	// the webhook for the same payment is a no-op; a forged or stale one is refused
	obj := fs.sessions[o.ProviderOrderID]
	raw, h := stripeEvent(st, "evt_1", "checkout.session.completed", obj, time.Now())
	if r, err := e.svc.HandleWebhook("stripe", raw, h); err != nil || r != "activated" {
		t.Fatal(r, err)
	}
	if tn, _ := e.svc.Tenant(e.t.ID); tn.PeriodEnd != *e.clock+day {
		t.Fatal("webhook after return must not extend the period")
	}
	raw2, h2 := stripeEvent(st, "evt_2", "checkout.session.completed", obj, time.Now().Add(-10*time.Minute))
	if _, err := e.svc.HandleWebhook("stripe", raw2, h2); status(err) != 401 {
		t.Fatal("stale signature must be refused (replay)", err)
	}
	h.Set("Stripe-Signature", "t=1,v1=00")
	if _, err := e.svc.HandleWebhook("stripe", raw, h); status(err) != 401 {
		t.Fatal("forged signature must be refused", err)
	}
	// refund revokes
	raw3, h3 := stripeEvent(st, "evt_3", "charge.refunded", map[string]any{"payment_intent": "pi_" + o.ProviderOrderID}, time.Now())
	if r, err := e.svc.HandleWebhook("stripe", raw3, h3); err != nil || r != "revoked" {
		t.Fatal(r, err)
	}
}

// ---------- PayPal (a fake PayPal API) ----------

type fakePayPal struct {
	srv      *httptest.Server
	orders   map[string]map[string]any
	captured map[string]bool
	verify   string
}

func newFakePayPal(t *testing.T) *fakePayPal {
	f := &fakePayPal{orders: map[string]map[string]any{}, captured: map[string]bool{}, verify: "SUCCESS"}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/oauth2/token" {
			if u, p, _ := r.BasicAuth(); u != "cid" || p != "csecret" {
				w.WriteHeader(401)
				return
			}
			_, _ = io.WriteString(w, `{"access_token":"tok","expires_in":3600}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.Method == "POST" && r.URL.Path == "/v2/checkout/orders":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := fmt.Sprintf("PP%d", len(f.orders)+1)
			amt := m(m(body["purchase_units"].([]any)[0])["amount"])
			f.orders[id] = map[string]any{"value": amt["value"], "currency": amt["currency_code"], "approved": false}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "status": "PAYER_ACTION_REQUIRED",
				"links": []any{map[string]any{"rel": "payer-action", "href": "https://paypal.test/approve/" + id}}})
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/capture"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v2/checkout/orders/"), "/capture")
			o := f.orders[id]
			if o == nil || o["approved"] != true {
				w.WriteHeader(422)
				_, _ = io.WriteString(w, `{"name":"UNPROCESSABLE_ENTITY"}`)
				return
			}
			if f.captured[id] {
				w.WriteHeader(422)
				_, _ = io.WriteString(w, `{"name":"UNPROCESSABLE_ENTITY","details":[{"issue":"ORDER_ALREADY_CAPTURED"}]}`)
				return
			}
			f.captured[id] = true
			_ = json.NewEncoder(w).Encode(f.order(id))
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v2/checkout/orders/"):
			_ = json.NewEncoder(w).Encode(f.order(strings.TrimPrefix(r.URL.Path, "/v2/checkout/orders/")))
		case r.URL.Path == "/v1/notifications/verify-webhook-signature":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			st := f.verify
			if body["webhook_id"] != "WH1" {
				st = "FAILURE"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"verification_status": st})
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakePayPal) order(id string) map[string]any {
	o := f.orders[id]
	status := "APPROVED"
	caps := []any{}
	if f.captured[id] {
		status = "COMPLETED"
		caps = []any{map[string]any{"id": "CAP-" + id, "status": "COMPLETED",
			"amount": map[string]any{"currency_code": o["currency"], "value": o["value"]}}}
	}
	return map[string]any{"id": id, "status": status, "purchase_units": []any{map[string]any{"payments": map[string]any{"captures": caps}}}}
}

func TestPayPalUSDCaptureOnServerAndWebhook(t *testing.T) {
	fp := newFakePayPal(t)
	pp, err := NewPayPal("cid", "csecret", "WH1", false)
	if err != nil {
		t.Fatal(err)
	}
	pp.API = fp.srv.URL
	e := setupWith(t, Options{TestPlan: true, Providers: []Provider{pp}})
	if o, err := e.svc.StartCheckout(e.t.ID, "starter", "monthly", "paypal"); err != nil || o.Currency != "USD" || o.Amount != 59_00 ||
		fp.orders[o.ProviderOrderID]["value"] != "59.00" {
		t.Fatal("Starter outside India is $59 a month", o, err)
	}
	o, err := e.svc.StartCheckout(e.t.ID, "test", "day", "paypal")
	if err != nil || o.Currency != "USD" || o.Amount != 100 || fp.orders[o.ProviderOrderID]["value"] != "1.00" {
		t.Fatal(o, err)
	}
	if _, err := e.svc.Confirm("paypal", o.ProviderOrderID, "", nil); err == nil {
		t.Fatal("not approved by the buyer: capture must fail")
	}
	fp.orders[o.ProviderOrderID]["approved"] = true
	a, err := e.svc.Confirm("paypal", o.ProviderOrderID, "", nil)
	if err != nil || !a.Activated || a.Tenant.Plan != "test" {
		t.Fatal(a, err)
	}
	// second return: PayPal says already captured; we read it back and it is a no-op
	if a, err := e.svc.Confirm("paypal", o.ProviderOrderID, "", nil); err != nil || a.Activated {
		t.Fatal("second confirm must be a no-op", a, err)
	}
	hdr := http.Header{"Paypal-Cert-Url": {"https://api.paypal.com/v1/notifications/certs/CERT-1"}, "Paypal-Auth-Algo": {"SHA256withRSA"},
		"Paypal-Transmission-Id": {"t1"}, "Paypal-Transmission-Sig": {"sig"}, "Paypal-Transmission-Time": {"2026-12-08T00:00:00Z"}}
	refund, _ := json.Marshal(map[string]any{"id": "WH-EVT-1", "event_type": "PAYMENT.CAPTURE.REFUNDED", "resource": map[string]any{
		"id": "REF-1", "links": []any{map[string]any{"rel": "up", "href": fp.srv.URL + "/v2/payments/captures/CAP-" + o.ProviderOrderID}}}})
	evil := hdr.Clone()
	evil.Set("Paypal-Cert-Url", "https://evil.example/cert")
	if _, err := e.svc.HandleWebhook("paypal", refund, evil); status(err) != 401 {
		t.Fatal("cert URL outside paypal.com must be refused", err)
	}
	fp.verify = "FAILURE"
	if _, err := e.svc.HandleWebhook("paypal", refund, hdr); status(err) != 401 {
		t.Fatal("PayPal said FAILURE: refuse", err)
	}
	fp.verify = "SUCCESS"
	if r, err := e.svc.HandleWebhook("paypal", refund, hdr); err != nil || r != "revoked" {
		t.Fatal(r, err)
	}
}

func TestCentsParsing(t *testing.T) {
	for in, want := range map[string]int64{"1.00": 100, "1": 100, "1.5": 150, "0.01": 1, "1.005": -1, "": -1, "-1.00": -1, "x": -1} {
		if got := cents(in); got != want {
			t.Errorf("cents(%q) = %d, want %d", in, got, want)
		}
	}
}

// ---------- HTTP ----------

func TestHTTPAPIEndToEnd(t *testing.T) {
	e := setupWith(t, Options{TestPlan: true, UPI: &UPI{VPA: "founder@axl", Payee: "Securenetes"}})
	*e.clock = time.Now().Unix()
	h, err := Handler(e.svc, adminToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Handler(e.svc, "short"); err == nil {
		t.Fatal("short admin token must be refused")
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	call := func(method, path string, body any, token string, hdr map[string]string) (int, map[string]any) {
		var rd io.Reader
		switch b := body.(type) {
		case []byte:
			rd = bytes.NewReader(b)
		case nil:
		default:
			raw, _ := json.Marshal(b)
			rd = bytes.NewReader(raw)
		}
		req, _ := http.NewRequest(method, srv.URL+path, rd)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	if st, _ := call("POST", "/v1/admin/tenants", map[string]any{"name": "X", "email": "x@x.io"}, "wrong", nil); st != 401 {
		t.Fatal(st)
	}
	st, out := call("POST", "/v1/admin/tenants", map[string]any{"name": "Beta", "email": "b@beta.io"}, adminToken, nil)
	if st != 201 {
		t.Fatal(st, out)
	}
	key := out["api_key"].(string)
	if st, _ := call("GET", "/v1/license", nil, key, nil); st != 402 {
		t.Fatal("not paid yet", st)
	}
	if st, _ := call("GET", "/v1/license", nil, "snk_nope", nil); st != 401 {
		t.Fatal(st)
	}
	st, o := call("POST", "/v1/checkout", map[string]any{"plan": "pro", "cycle": "monthly", "amount": 1}, key, nil)
	if st != 201 || int64(o["amount"].(float64)) != price("pro", "monthly") {
		t.Fatal("client amount must be ignored", st, o)
	}
	pid, sig := e.rzp.pay(o["provider_order_id"].(string), 0, "")
	st, res := call("POST", "/v1/checkout/confirm", map[string]any{"razorpay_order_id": o["provider_order_id"],
		"razorpay_payment_id": pid, "razorpay_signature": sig}, key, nil)
	if st != 200 || res["tenant"].(map[string]any)["plan"] != "pro" {
		t.Fatal(st, res)
	}
	st, lic := call("GET", "/v1/license", nil, key, nil)
	tok := lic["license"].(string)
	if st != 200 || e.verify(t, &tok)["plan"] != "pro" {
		t.Fatal(st, lic)
	}
	if st, _ := call("POST", "/v1/webhooks/razorpay", []byte("{}"), "", map[string]string{"X-Razorpay-Signature": "x"}); st != 401 {
		t.Fatal(st)
	}
	if st, _ := call("POST", "/v1/webhooks/stripe", []byte("{}"), "", nil); st != 404 {
		t.Fatal("unconfigured provider webhook", st)
	}
	st, pl := call("GET", "/v1/plans", nil, "", nil)
	if st != 200 || !strings.Contains(fmt.Sprint(pl["methods"]), "upi") {
		t.Fatal(st, pl)
	}
	// UPI over HTTP: claim (tenant) -> pending (admin) -> confirm (admin)
	st, u := call("POST", "/v1/checkout", map[string]any{"plan": "test", "cycle": "day", "method": "upi"}, key, nil)
	if st != 201 || !strings.HasPrefix(u["client"].(map[string]any)["uri"].(string), "upi://pay?") {
		t.Fatal(st, u)
	}
	if st, _ := call("POST", "/v1/checkout/upi-claim", map[string]any{"order_id": u["order_id"], "utr": "222233334444"}, key, nil); st != 202 {
		t.Fatal(st)
	}
	if st, _ := call("GET", "/v1/admin/upi/pending", nil, key, nil); st != 401 {
		t.Fatal("pending list is admin only", st)
	}
	if st, p := call("GET", "/v1/admin/upi/pending", nil, adminToken, nil); st != 200 || len(p["pending"].([]any)) != 1 {
		t.Fatal(st, p)
	}
	if st, a := call("POST", "/v1/admin/upi/confirm", map[string]any{"order_id": u["order_id"], "utr": "222233334444"}, adminToken, nil); st != 200 ||
		a["tenant"].(map[string]any)["plan"] != "test" {
		t.Fatal(st, a)
	}
	if st, _ := call("POST", "/v1/checkout", bytes.Repeat([]byte("a"), MaxBody+1), key, nil); st != 413 {
		t.Fatal("oversized body", st)
	}
	resp, _ := http.Get(srv.URL + "/pay")
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("pay page")
	}
	home, _ := http.Get(srv.URL + "/")
	hb, _ := io.ReadAll(home.Body)
	if home.StatusCode != 200 || !strings.Contains(string(hb), `href="/pay"`) ||
		!strings.Contains(home.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("product page at / must lead to /pay under the same CSP")
	}
	for _, p := range []string{"/", "/pay", "/pay/font.woff2", "/healthz", "/v1/plans"} { // uptime monitors send HEAD
		if h, err := http.Head(srv.URL + p); err != nil || h.StatusCode != 200 {
			t.Fatal("HEAD "+p, h, err)
		}
	}
	if h, err := http.Head(srv.URL + "/v1/me"); err != nil || h.StatusCode != 401 {
		t.Fatal("HEAD keeps the same auth as GET", h, err)
	}
	resp, _ = http.Get(srv.URL + "/pay/return?provider=stripe&session_id=%3Cscript%3E")
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || strings.Contains(string(b), "<script>") {
		t.Fatal("return page must escape and not unlock", string(b))
	}
}

// ---------- comeback offer and yearly ----------

func TestComebackOfferOnlyForNewCompaniesWhoLeftAndCameBack(t *testing.T) {
	e := setup(t)
	if o, _ := e.svc.CurrentOffer(e.t.ID); o.Active {
		t.Fatal("no offer before they ever looked at a plan")
	}
	first, _ := e.svc.StartCheckout(e.t.ID, "starter", "monthly", "razorpay")
	if first.Amount != 4_999_00 || first.Discount != "" {
		t.Fatal("first visit pays the list price", first)
	}
	*e.clock += 10 * 60
	if o, _ := e.svc.CurrentOffer(e.t.ID); o.Active {
		t.Fatal("10 minutes is not leaving")
	}
	*e.clock += OfferCooldown // they left and came back
	o, err := e.svc.CurrentOffer(e.t.ID)
	if err != nil || !o.Active || o.Prices["starter"]["offer"] != 2_499_00 || o.Prices["pro"]["offer"] != 5_499_00 ||
		o.Prices["enterprise"]["offer"] != 14_999_00 {
		t.Fatal(o, err)
	}
	back, _ := e.svc.StartCheckout(e.t.ID, "starter", "monthly", "razorpay")
	if back.Amount != 2_499_00 || back.ListAmount != 4_999_00 || back.Discount != "comeback-50" {
		t.Fatal(back)
	}
	if y, _ := e.svc.StartCheckout(e.t.ID, "starter", "yearly", "razorpay"); y.Amount != 47_990_00 || y.Discount != "" {
		t.Fatal("the offer is monthly only; yearly is always 20% off", y)
	}
	// they pay the offer price: the provider is checked against the discounted order amount
	pid, sig := e.rzp.pay(back.ProviderOrderID, 0, "")
	if a, err := e.svc.Confirm("razorpay", back.ProviderOrderID, e.t.ID, rzp(pid, sig)); err != nil || a.Tenant.Plan != "starter" {
		t.Fatal(a, err)
	}
	// once a customer: never again, even after the window
	if o, _ := e.svc.CurrentOffer(e.t.ID); o.Active {
		t.Fatal("existing customers never get the comeback offer")
	}
	if again, _ := e.svc.StartCheckout(e.t.ID, "pro", "monthly", "razorpay"); again.Amount != 10_999_00 {
		t.Fatal(again)
	}
}

func TestComebackOfferExpires(t *testing.T) {
	e := setup(t)
	_, _ = e.svc.StartCheckout(e.t.ID, "pro", "monthly", "razorpay")
	*e.clock += OfferCooldown
	if o, _ := e.svc.CurrentOffer(e.t.ID); !o.Active {
		t.Fatal("offer starts on return")
	}
	*e.clock += OfferWindow
	if o, _ := e.svc.CurrentOffer(e.t.ID); o.Active {
		t.Fatal("offer ends after its window")
	}
	if c, _ := e.svc.StartCheckout(e.t.ID, "pro", "monthly", "razorpay"); c.Amount != 10_999_00 {
		t.Fatal(c)
	}
}

func TestYearlyIsAlwaysTwentyPercentOff(t *testing.T) {
	for _, id := range []string{"starter", "pro", "enterprise"} {
		p := plans.Plans[id]
		for _, cur := range []string{"INR", "USD"} {
			m, err1 := p.Price("monthly", cur)
			y, err2 := p.Price("yearly", cur)
			if err1 != nil || err2 != nil {
				t.Fatalf("%s has no %s price: %v %v", id, cur, err1, err2)
			}
			if want := m * 12 * 80 / 100 / 100 * 100; y != want {
				t.Errorf("%s %s yearly %d, want %d (20%% off 12 months)", id, cur, y, want)
			}
		}
	}
}

func TestSharingRewards(t *testing.T) {
	e := setup(t) // e.t is the sharer
	if _, err := e.svc.RecordManualPayment(e.t.ID, "pro", "monthly", price("pro", "monthly"), "UTR111111", "admin"); err != nil {
		t.Fatal(err)
	}
	sharer, _ := e.svc.Tenant(e.t.ID)
	ref, _ := e.svc.ReferralOf(e.t.ID)
	if !strings.HasPrefix(ref.Code, "ref_") {
		t.Fatal(ref)
	}
	if _, _, err := e.svc.CreateTenantReferred("X", "x@x.example", "", "ref_nope"); err == nil {
		t.Fatal("unknown share code must be refused")
	}
	// the shared company joins: +50% capacity for the sharer's current billing period
	joined, _, err := e.svc.CreateTenantReferred("Beta", "b@beta.example", "", ref.Code)
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := e.svc.IssueLicense(e.t.ID)
	if l := e.verify(t, tok)["limits"].(map[string]any); l["max_resources"].(float64) != 7_500 || l["max_clusters"].(float64) != 7 {
		t.Fatal("+50% for sharing", l)
	}
	// it buys any plan: +15 days for the sharer, once
	if _, err := e.svc.RecordManualPayment(joined.ID, "starter", "monthly", price("starter", "monthly"), "UTR222222", "admin"); err != nil {
		t.Fatal(err)
	}
	if tn, _ := e.svc.Tenant(e.t.ID); tn.PeriodEnd != sharer.PeriodEnd+15*day {
		t.Fatal("+15 days when the shared company buys", tn.PeriodEnd-sharer.PeriodEnd)
	}
	if _, err := e.svc.RecordManualPayment(joined.ID, "starter", "monthly", price("starter", "monthly"), "UTR333333", "admin"); err != nil {
		t.Fatal(err)
	}
	if tn, _ := e.svc.Tenant(e.t.ID); tn.PeriodEnd != sharer.PeriodEnd+15*day {
		t.Fatal("the reward is once per shared company, not per renewal")
	}
	if r, _ := e.svc.ReferralOf(e.t.ID); r.Joined != 1 || r.Paid != 1 {
		t.Fatal(r)
	}
	// the bonus ends with the billing period
	*e.clock = sharer.PeriodEnd + 16*day - 1
	tok, _ = e.svc.IssueLicense(e.t.ID)
	if l := e.verify(t, tok)["limits"].(map[string]any); l["max_resources"].(float64) != 5_000 {
		t.Fatal("bonus capacity ends with the period it was given for", l)
	}
}

func TestMirrorProofCertificate(t *testing.T) {
	e := setup(t)
	claim := CertClaim{Version: "dev", Resources: 9, Findings: 108, Healed: 52, Twin: "accepted",
		Evidence: strings.Repeat("ab", 32), Proofs: []CertProof{{Target: "Deployment/shop/cache", Hole: "SN040 Redis without a password",
			Heal: "requirepass from a Secret", AttackBefore: "WORKED", AttackAfter: "BLOCKED", HealthAfter: "PASS"}}}
	if _, _, err := e.svc.IssueCertificate(e.t.ID, claim); status(err) != 402 {
		t.Fatal("free companies get no certificate", err)
	}
	_, _ = e.svc.RecordManualPayment(e.t.ID, "starter", "monthly", price("starter", "monthly"), "UTR444444", "admin")
	bad := claim
	bad.Proofs = []CertProof{{Target: "x", Hole: "y", Heal: "z", AttackBefore: "WORKED", AttackAfter: "WORKED", HealthAfter: "PASS"}}
	if _, _, err := e.svc.IssueCertificate(e.t.ID, bad); status(err) != 422 {
		t.Fatal("an unproven heal is never certified", err)
	}
	id, tok, err := e.svc.IssueCertificate(e.t.ID, claim)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := license.VerifyDoc(CertPrefix, tok, e.pubs)
	if err != nil || doc["id"] != id || doc["tenant"] != e.t.ID {
		t.Fatal(doc, err)
	}
	if _, err := license.VerifyDoc(CertPrefix, strings.Replace(tok, ".", ".x", 1), e.pubs); err == nil {
		t.Fatal("an edited certificate must fail")
	}
	if _, err := license.VerifyDoc("SN1", tok, e.pubs); err == nil {
		t.Fatal("a certificate is not a licence")
	}
	h, _ := Handler(e.svc, adminToken)
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, _ := http.Get(srv.URL + "/c/" + id)
	page, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(page), "Verified: signed by Securenetes") || !strings.Contains(string(page), "SN040") {
		t.Fatal(resp.StatusCode, string(page))
	}
	if resp, _ := http.Get(srv.URL + "/c/snc_0000000000000000"); resp.StatusCode != 404 {
		t.Fatal("unknown certificate", resp.StatusCode)
	}
}
