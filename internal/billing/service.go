package billing

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mzpworkspace/securenetes/pkg/live"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure Go SQLite

	"github.com/mzpworkspace/securenetes/pkg/license"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// LicenseMaxTTL: licences are short-lived so refunds and revokes take effect.
const LicenseMaxTTL = 35 * 86400

// Money rules enforced by the schema, not only by code: a payment id (or bank UTR) is recorded once per
// provider, and an order moves created -> paid once (UPDATE ... WHERE status='created').
const schema = `
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, tenant_type TEXT NOT NULL DEFAULT '',
    api_key_hash TEXT NOT NULL UNIQUE, plan TEXT NOT NULL DEFAULT 'free',
    status TEXT NOT NULL DEFAULT 'active', period_end INTEGER NOT NULL DEFAULT 0, custom_limits TEXT,
    created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), plan TEXT NOT NULL, cycle TEXT NOT NULL,
    amount INTEGER NOT NULL, currency TEXT NOT NULL, provider TEXT NOT NULL, provider_order_id TEXT UNIQUE,
    status TEXT NOT NULL DEFAULT 'created', created_at INTEGER NOT NULL, paid_at INTEGER);
CREATE TABLE IF NOT EXISTS payments (
    provider TEXT NOT NULL, payment_id TEXT NOT NULL, order_id TEXT NOT NULL REFERENCES orders(id),
    tenant_id TEXT NOT NULL, amount INTEGER NOT NULL, currency TEXT NOT NULL, status TEXT NOT NULL,
    source TEXT NOT NULL, recorded_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
    PRIMARY KEY (provider, payment_id));
CREATE TABLE IF NOT EXISTS webhook_events (
    provider TEXT NOT NULL, event_id TEXT NOT NULL, received_at INTEGER NOT NULL, PRIMARY KEY (provider, event_id));
CREATE TABLE IF NOT EXISTS licenses (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), plan TEXT NOT NULL, token TEXT NOT NULL,
    issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (at INTEGER NOT NULL, tenant_id TEXT, action TEXT NOT NULL, detail TEXT NOT NULL);`

// migrations add columns to databases made by earlier versions (each runs once; "duplicate column" is fine).
var migrations = []string{
	"ALTER TABLE orders ADD COLUMN claim_ref TEXT",      // UPI: UTR the customer says they paid with
	"ALTER TABLE orders ADD COLUMN claimed_at INTEGER",  // UPI: when they said so
	"ALTER TABLE orders ADD COLUMN list_amount INTEGER", // price before an offer
	"ALTER TABLE orders ADD COLUMN discount TEXT",       // which offer (comeback-50)
	"ALTER TABLE tenants ADD COLUMN offer_started_at INTEGER",
	"ALTER TABLE tenants ADD COLUMN offer_used INTEGER NOT NULL DEFAULT 0",
	"ALTER TABLE tenants ADD COLUMN referral_code TEXT",                       // this company's share code
	"ALTER TABLE tenants ADD COLUMN referred_by TEXT",                         // tenant id of the company that shared with it
	"ALTER TABLE tenants ADD COLUMN bonus_until INTEGER",                      // +50% capacity until this time (sharing reward)
	"ALTER TABLE tenants ADD COLUMN referral_paid INTEGER NOT NULL DEFAULT 0", // its first payment rewarded the sharer
	"CREATE UNIQUE INDEX IF NOT EXISTS tenants_referral_code ON tenants(referral_code)",
	"ALTER TABLE tenants ADD COLUMN join_pending INTEGER NOT NULL DEFAULT 0", // shared, signed up alone: rewarded on first payment
	"ALTER TABLE tenants ADD COLUMN trial_until INTEGER NOT NULL DEFAULT 0",  // launch offer: free days end here
	"ALTER TABLE reports ADD COLUMN domains TEXT NOT NULL DEFAULT ''",        // areas the report covers (kubernetes,aws,...): the Connect view
}

// Error carries an HTTP status.
type Error struct {
	Msg    string
	Status int
}

func (e *Error) Error() string { return e.Msg }

func bad(status int, format string, a ...any) error { return &Error{fmt.Sprintf(format, a...), status} }

// Tenant is a customer company.
type Tenant struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Email        string  `json:"email"`
	TenantType   string  `json:"tenant_type"`
	Plan         string  `json:"plan"`
	Status       string  `json:"status"`
	PeriodEnd    int64   `json:"period_end"`
	CustomLimits *string `json:"custom_limits"`
	CreatedAt    int64   `json:"created_at"`
	TrialUntil   int64   `json:"trial_until,omitempty"` // launch offer: the free days end here (0 = none)
}

type order struct {
	ID, TenantID, Plan, Cycle, Currency, Provider, Status string
	ProviderOrderID, ClaimRef                             sql.NullString
	Amount                                                int64
}

// UPI is direct UPI to your own UPI ID (no gateway). The customer pays and submits the UTR; nothing unlocks
// until an admin sees the money in the bank and confirms.
type UPI struct {
	VPA, Payee string
}

var vpaRe = regexp.MustCompile(`^[A-Za-z0-9.\-_]{2,256}@[A-Za-z]{2,64}$`)

// Options configure the service.
type Options struct {
	Providers []Provider // Razorpay / Stripe / PayPal: whichever are configured
	UPI       *UPI       // nil = no direct UPI
	PublicURL string     // https://... of this server (return URLs for Stripe / PayPal)
	TestPlan  bool       // sell the hidden ₹1 / $1 test plan
	AI        *AI        // Securenetes AI gateway; nil = off
	Launch    int64      // launch offer runs until this time (unix); 0 = off
	Seller    *Seller    // issues a GST tax invoice for every payment; nil = no invoices
	Mail      Mailer     // sends sign-in codes; nil = sign-in by email is off
}

// Service is the billing logic.
type Service struct {
	ai        *AI // Securenetes AI gateway (nil = off)
	db        *sql.DB
	signer    *license.Signer
	providers map[string]Provider
	upi       *UPI
	publicURL string
	testPlan  bool
	launch    int64
	seller    *Seller
	mail      Mailer
	live      *live.Hub // what just happened, to every open dashboard of the company
	Now       func() int64
}

// Open opens (or creates) the billing database.
func Open(path string, signer *license.Signer, o Options) (*Service, error) {
	if o.UPI != nil && !vpaRe.MatchString(o.UPI.VPA) {
		return nil, errors.New("UPI ID must look like name@bank")
	}
	if o.Seller != nil {
		if err := o.Seller.Check(); err != nil {
			return nil, err
		}
	}
	if o.PublicURL != "" {
		u, err := url.Parse(o.PublicURL)
		if err != nil || (u.Scheme != "https" && u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") || u.Host == "" {
			return nil, errors.New("public URL must be https://your-billing-host")
		}
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema + ";" + certSchema + ";" + aiSchema + ";" + teamSchema + ";" + invoiceSchema + ";" + loginSchema); err != nil {
		db.Close()
		return nil, err
	}
	for _, q := range append(append([]string{}, migrations...), buyerMigrations...) {
		if _, err := db.Exec(q); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			db.Close()
			return nil, err
		}
	}
	s := &Service{db: db, signer: signer, providers: map[string]Provider{}, upi: o.UPI, live: live.New(),
		publicURL: strings.TrimRight(o.PublicURL, "/"), testPlan: o.TestPlan, launch: o.Launch, ai: o.AI, seller: o.Seller, mail: o.Mail, Now: func() int64 { return time.Now().Unix() }}
	for _, p := range o.Providers {
		if p.Name() == "upi" || p.Name() == "manual" {
			return nil, errors.New("provider name is reserved")
		}
		s.providers[p.Name()] = p
	}
	if len(s.providers) > 0 && s.publicURL == "" {
		for _, p := range s.providers {
			if p.Name() != "razorpay" { // Razorpay opens in a modal; Stripe and PayPal redirect back
				db.Close()
				return nil, fmt.Errorf("%s needs SN_PUBLIC_URL (https://your-billing-host) for its return page", p.Name())
			}
		}
	}
	return s, nil
}

// Close the database.
func (s *Service) Close() error { return s.db.Close() }

// tx runs fn in one IMMEDIATE transaction (writers are serialised).
func (s *Service) tx(fn func(*sql.Tx) error) error {
	t, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	if err := fn(t); err != nil {
		t.Rollback()
		return err
	}
	return t.Commit()
}

func (s *Service) audit(t *sql.Tx, tenant, action string, detail map[string]any) error {
	raw, _ := json.Marshal(detail)
	var tid any
	if tenant != "" {
		tid = tenant
	}
	_, err := t.Exec("INSERT INTO audit VALUES (?,?,?,?)", s.Now(), tid, action, string(raw))
	return err
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // never fall back to predictable ids or keys
	}
	return hex.EncodeToString(b)
}

// HashKey hashes an API key (keys are never stored in clear).
func HashKey(k string) string { h := sha256.Sum256([]byte(k)); return hex.EncodeToString(h[:]) }

// CreateTenant returns the tenant and its API key (shown once).
func (s *Service) CreateTenant(name, email, typ string) (Tenant, string, error) {
	return s.CreateTenantReferred(name, email, typ, "")
}

// CreateTenantReferred creates a company that another company shared Securenetes with (ref = its share code).
func (s *Service) CreateTenantReferred(name, email, typ, ref string) (Tenant, string, error) {
	return s.createTenant(name, email, typ, ref, false, false)
}

// newKey is a company key: 32 random bytes, never stored in clear.
func newKey() string {
	kb := make([]byte, 32)
	if _, err := rand.Read(kb); err != nil {
		panic(err) // never fall back to a predictable key
	}
	return "snk_" + base64.RawURLEncoding.EncodeToString(kb)
}

// createTenant makes a company and its key. deferJoin: the sharer is rewarded when this company first pays, not now.
func (s *Service) createTenant(name, email, typ, ref string, deferJoin, trial bool) (Tenant, string, error) {
	name, email = strings.TrimSpace(name), strings.ToLower(strings.TrimSpace(email))
	if name == "" || len(name) > 200 || !strings.Contains(email, "@") || len(email) > 254 {
		return Tenant{}, "", bad(400, "tenant needs a name and a valid email")
	}
	key := newKey()
	id := "tn_" + randHex(8)
	err := s.tx(func(t *sql.Tx) error {
		var sharer any
		if ref = strings.TrimSpace(ref); ref != "" {
			var sid string
			if err := t.QueryRow("SELECT id FROM tenants WHERE referral_code=?", ref).Scan(&sid); err != nil {
				return bad(400, "unknown share code")
			}
			sharer = sid
		}
		pending := 0
		if sharer != nil && deferJoin {
			pending = 1
		}
		plan, until := "free", int64(0)
		if trial {
			plan, until = plans.LaunchPlan, s.Now()+int64(plans.LaunchDays)*86400
		}
		if _, err := t.Exec("INSERT INTO tenants (id,name,email,tenant_type,api_key_hash,created_at,referral_code,referred_by,join_pending,plan,period_end,trial_until) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
			id, name, email, typ, HashKey(key), s.Now(), "ref_"+randHex(5), sharer, pending, plan, until, until); err != nil {
			return err
		}
		if trial {
			if err := s.audit(t, id, "launch.trial", map[string]any{"plan": plan, "until": until}); err != nil {
				return err
			}
		}
		if sharer != nil && !deferJoin {
			if err := s.rewardJoin(t, sharer.(string), id); err != nil {
				return err
			}
		}
		return s.audit(t, id, "tenant.created", map[string]any{"name": name, "referred_by": sharer})
	})
	if err != nil {
		return Tenant{}, "", err
	}
	tn, err := s.Tenant(id)
	return tn, key, err
}

type querier interface {
	QueryRow(string, ...any) *sql.Row
}

func tenantFrom(q querier, id string) (Tenant, error) {
	var t Tenant
	var cl sql.NullString
	err := q.QueryRow("SELECT id,name,email,tenant_type,plan,status,period_end,custom_limits,created_at,trial_until FROM tenants WHERE id=?", id).
		Scan(&t.ID, &t.Name, &t.Email, &t.TenantType, &t.Plan, &t.Status, &t.PeriodEnd, &cl, &t.CreatedAt, &t.TrialUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return t, bad(404, "tenant not found")
	}
	if cl.Valid {
		t.CustomLimits = &cl.String
	}
	return t, err
}

// Tenant by id.
func (s *Service) Tenant(id string) (Tenant, error) { return tenantFrom(s.db, id) }

// TenantByKey authenticates an API key.
func (s *Service) TenantByKey(key string) (Tenant, error) {
	if !strings.HasPrefix(key, "snk_") {
		return Tenant{}, bad(401, "missing or malformed API key")
	}
	var id string
	if err := s.db.QueryRow("SELECT id FROM tenants WHERE api_key_hash=?", HashKey(key)).Scan(&id); err != nil {
		return Tenant{}, bad(401, "invalid API key")
	}
	return s.Tenant(id)
}

// Methods lists the payment methods this server offers, with their currencies.
func (s *Service) Methods() []map[string]any {
	var out []map[string]any
	var names []string
	for n := range s.providers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		out = append(out, map[string]any{"id": n, "currencies": s.providers[n].Currencies()})
	}
	if s.upi != nil {
		out = append(out, map[string]any{"id": "upi", "currencies": []string{"INR"}, "manual_confirmation": true})
	}
	return out
}

// Sold reports whether a plan is on sale on this server.
func (s *Service) Sold(p plans.Plan) bool {
	return !plans.OpenAccess && len(p.Prices) > 0 && (!p.Hidden || s.testPlan)
}

// PublicPlans is the plan list for /v1/plans.
func (s *Service) PublicPlans() []plans.Plan {
	if plans.OpenAccess { // nothing is sold: the one plan is Free, with everything in it
		p, _ := plans.Effective("free")
		return []plans.Plan{p}
	}
	var out []plans.Plan
	for _, id := range plans.Order {
		if p := plans.Plans[id]; !p.Hidden || s.testPlan {
			out = append(out, p)
		}
	}
	return out
}

// Checkout is what the pay page needs: a Razorpay key id, a URL to send the buyer to, or UPI details.
type Checkout struct {
	OrderID         string            `json:"order_id"`
	Provider        string            `json:"provider"`
	ProviderOrderID string            `json:"provider_order_id"`
	Amount          int64             `json:"amount"`
	Currency        string            `json:"currency"`
	Plan            string            `json:"plan"`
	Cycle           string            `json:"cycle"`
	Name            string            `json:"name"`
	Email           string            `json:"email"`
	Client          map[string]string `json:"client"`
	ListAmount      int64             `json:"list_amount"`        // price before an offer
	Discount        string            `json:"discount,omitempty"` // offer applied
}

func (s *Service) price(planID, cycle string, currencies []string) (plans.Plan, int64, string, error) {
	p, err := plans.Get(planID)
	if err != nil {
		return p, 0, "", bad(400, "%s", err)
	}
	if !s.Sold(p) {
		return p, 0, "", bad(400, "plan '%s' is not sold online", p.ID)
	}
	if _, ok := plans.Cycles[cycle]; !ok {
		return p, 0, "", bad(400, "cycle must be one of monthly, yearly, day")
	}
	for _, c := range currencies {
		if amount, err := p.Price(cycle, c); err == nil {
			return p, amount, c, nil
		}
	}
	return p, 0, "", bad(400, "plan '%s' (%s) has no price in %s", p.ID, cycle, strings.Join(currencies, "/"))
}

// URI builds the upi:// payment link for an order (opens GPay, PhonePe, Paytm, BHIM...).
func (u *UPI) URI(amount int64, note string) string {
	// pa stays raw (name@bank, already checked against vpaRe): some UPI apps do not decode %40
	esc := func(v string) string { return strings.ReplaceAll(url.QueryEscape(v), "+", "%20") }
	return "upi://pay?pa=" + u.VPA + "&pn=" + esc(u.Payee) + "&am=" + decimal(amount) + "&cu=INR&tn=" + esc(note)
}

// StartCheckout creates an order with a provider; the amount comes from plans, never from the client.
func (s *Service) StartCheckout(tenantID, planID, cycle, method string) (Checkout, error) {
	if plans.OpenAccess {
		return Checkout{}, errFreeForAll
	}
	if method == "" {
		method = "razorpay"
	}
	t, err := s.Tenant(tenantID)
	if err != nil {
		return Checkout{}, err
	}
	oid := "ord_" + randHex(8)
	var prov Provider
	var currencies []string
	switch {
	case method == "upi" && s.upi != nil:
		currencies = []string{"INR"}
	case s.providers[method] != nil:
		prov = s.providers[method]
		currencies = prov.Currencies()
	default:
		return Checkout{}, bad(503, "payment method '%s' is not configured on this server", method)
	}
	p, amount, currency, err := s.price(planID, cycle, currencies)
	if err != nil {
		return Checkout{}, err
	}
	list, discount := amount, ""
	if cycle == "monthly" && currency == "INR" && !p.Hidden {
		active, _, err := s.offer(tenantID)
		if err != nil {
			return Checkout{}, err
		}
		if active {
			amount, discount = offerPrice(amount), offerName
		}
	}
	desc := fmt.Sprintf("Securenetes %s (%s)", p.Name, cycle)
	var created Created
	if prov == nil { // direct UPI: our own order id is the reference
		created = Created{ProviderOrderID: oid, Client: map[string]string{"uri": s.upi.URI(amount, "Securenetes "+oid),
			"vpa": s.upi.VPA, "payee": s.upi.Payee, "amount": decimal(amount)}}
	} else {
		created, err = prov.CreateOrder(Order{ID: oid, TenantID: tenantID, Plan: p.ID, Cycle: cycle, Currency: currency,
			Amount: amount, Description: desc, Email: t.Email,
			ReturnURL: s.publicURL + "/pay/return?provider=" + method, CancelURL: s.publicURL + "/pay?cancelled=1"})
		if err != nil {
			return Checkout{}, bad(502, "payment provider: %s", err)
		}
	}
	err = s.tx(func(tx *sql.Tx) error {
		var disc any
		if discount != "" {
			disc = discount
		}
		if _, err := tx.Exec("INSERT INTO orders (id,tenant_id,plan,cycle,amount,currency,provider,provider_order_id,created_at,list_amount,discount) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
			oid, tenantID, p.ID, cycle, amount, currency, method, created.ProviderOrderID, s.Now(), list, disc); err != nil {
			return err
		}
		return s.audit(tx, tenantID, "order.created", map[string]any{"order": oid, "plan": p.ID, "cycle": cycle,
			"amount": amount, "currency": currency, "provider": method, "discount": discount})
	})
	return Checkout{oid, method, created.ProviderOrderID, amount, currency, p.ID, cycle, t.Name, t.Email, created.Client, list, discount}, err
}

func (s *Service) orderBy(where string, args ...any) (*order, error) {
	var o order
	err := s.db.QueryRow("SELECT id,tenant_id,plan,cycle,amount,currency,provider,status,provider_order_id,claim_ref FROM orders WHERE "+where, args...).
		Scan(&o.ID, &o.TenantID, &o.Plan, &o.Cycle, &o.Amount, &o.Currency, &o.Provider, &o.Status, &o.ProviderOrderID, &o.ClaimRef)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &o, err
}

// Activation is the result of a payment.
type Activation struct {
	Activated bool      `json:"activated"`
	License   *string   `json:"license"`
	Tenant    Tenant    `json:"tenant"`
	Status    KeyStatus `json:"status"` // what the key is good for now: days left, until when
}

// Confirm asks the provider about a payment for one of its orders and activates on a match. tenantID ""
// is the provider's return page (the order decides the tenant; the provider vouches for the payment).
func (s *Service) Confirm(method, providerOrderID, tenantID string, params map[string]string) (Activation, error) {
	prov := s.providers[method]
	if prov == nil {
		return Activation{}, bad(503, "payment method '%s' is not configured on this server", method)
	}
	o, err := s.orderBy("provider_order_id=? AND provider=?", providerOrderID, method)
	if err != nil {
		return Activation{}, err
	}
	// same answer for "no such order" and "someone else's order": no order-id probing
	if o == nil || (tenantID != "" && o.TenantID != tenantID) {
		return Activation{}, bad(404, "order not found")
	}
	p, err := prov.Confirm(providerOrderID, params)
	if errors.Is(err, ErrSignature) {
		return Activation{}, bad(400, "payment signature does not match")
	}
	if err != nil {
		return Activation{}, bad(502, "payment provider: %s", err)
	}
	if err := checkPayment(o, p, p.ID); err != nil {
		return Activation{}, err
	}
	return s.activate(o, method, p.ID, p.Amount, p.Currency, "checkout", "")
}

func checkPayment(o *order, p Payment, paymentID string) error {
	switch {
	case p.Status != "captured":
		return bad(402, "payment is '%s', not captured", p.Status)
	case p.OrderID != o.ProviderOrderID.String:
		return bad(400, "payment belongs to a different order")
	case p.Amount != o.Amount || strings.ToUpper(p.Currency) != o.Currency:
		return bad(400, "paid amount does not match the plan price")
	case paymentID == "":
		return bad(400, "payment id missing")
	}
	return nil
}

// HandleWebhook: server-to-server, so a closed browser tab still unlocks. Whichever arrives first activates.
func (s *Service) HandleWebhook(method string, raw []byte, h map[string][]string) (string, error) {
	prov := s.providers[method]
	if prov == nil {
		return "", bad(404, "not found")
	}
	ev, err := prov.Webhook(raw, h)
	if errors.Is(err, ErrSignature) {
		return "", bad(401, "webhook signature does not match")
	}
	if err != nil {
		return "", bad(400, "%s", err)
	}
	if ev.ID != "" {
		var x int
		if s.db.QueryRow("SELECT 1 FROM webhook_events WHERE provider=? AND event_id=?", method, ev.ID).Scan(&x) == nil {
			return "duplicate", nil
		}
	}
	res, err := s.applyEvent(method, ev)
	if err != nil {
		return "", err
	}
	// recorded only after success: a crash mid-way lets the provider's retry finish the job
	if ev.ID != "" {
		err = s.tx(func(t *sql.Tx) error {
			_, err := t.Exec("INSERT OR IGNORE INTO webhook_events VALUES (?,?,?)", method, ev.ID, s.Now())
			return err
		})
	}
	return res, err
}

func (s *Service) applyEvent(method string, ev Event) (string, error) {
	switch ev.Type {
	case "paid":
		o, err := s.orderBy("provider_order_id=? AND provider=?", ev.OrderID, method)
		if err != nil {
			return "", err
		}
		if o == nil {
			return "unknown-order", nil // not one of ours (or a test event): acknowledge, do nothing
		}
		p := Payment{ev.PaymentID, ev.OrderID, ev.Amount, ev.Currency, ev.Status}
		if err := checkPayment(o, p, ev.PaymentID); err != nil {
			// permanent mismatch: answer 200 so it is not retried forever, keep the evidence
			_ = s.tx(func(t *sql.Tx) error {
				return s.audit(t, o.TenantID, "payment.rejected", map[string]any{"order": o.ID, "payment": ev.PaymentID, "reason": err.Error()})
			})
			return "rejected: " + err.Error(), nil
		}
		if _, err := s.activate(o, method, ev.PaymentID, ev.Amount, ev.Currency, "webhook", ""); err != nil {
			return "", err
		}
		return "activated", nil
	case "refund":
		return s.refund(method, ev.PaymentID)
	}
	return "ignored", nil
}

var utrRe = regexp.MustCompile(`^[0-9]{12}$`)

// ClaimUPI: the customer says they paid an order by UPI and gives the 12-digit UTR. Nothing unlocks yet.
func (s *Service) ClaimUPI(tenantID, orderID, utr string) error {
	if plans.OpenAccess {
		return errFreeForAll
	}
	utr = strings.TrimSpace(utr)
	if !utrRe.MatchString(utr) {
		return bad(400, "UTR / UPI reference is the 12-digit number in your UPI app's payment details")
	}
	o, err := s.orderBy("id=? AND provider='upi'", orderID)
	if err != nil {
		return err
	}
	if o == nil || o.TenantID != tenantID {
		return bad(404, "order not found")
	}
	if o.Status != "created" {
		return bad(409, "order is already %s", o.Status)
	}
	return s.tx(func(t *sql.Tx) error {
		if _, err := t.Exec("UPDATE orders SET claim_ref=?, claimed_at=? WHERE id=? AND status='created'", utr, s.Now(), o.ID); err != nil {
			return err
		}
		return s.audit(t, o.TenantID, "upi.claimed", map[string]any{"order": o.ID, "utr": utr})
	})
}

// UPIClaim is an order waiting for the admin.
type UPIClaim struct {
	OrderID string `json:"order_id"`
	Tenant  string `json:"tenant"`
	Plan    string `json:"plan"`
	Cycle   string `json:"cycle"`
	Amount  string `json:"amount_inr"`
	UTR     string `json:"utr"`
	Claimed int64  `json:"claimed_at"`
}

// PendingUPI lists claimed UPI orders the admin has not confirmed yet.
func (s *Service) PendingUPI() ([]UPIClaim, error) {
	rows, err := s.db.Query(`SELECT o.id, t.name || ' <' || t.email || '>', o.plan, o.cycle, o.amount, o.claim_ref, o.claimed_at
		FROM orders o JOIN tenants t ON t.id=o.tenant_id WHERE o.provider='upi' AND o.status='created' AND o.claim_ref IS NOT NULL
		ORDER BY o.claimed_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UPIClaim{}
	for rows.Next() {
		var c UPIClaim
		var amt int64
		if err := rows.Scan(&c.OrderID, &c.Tenant, &c.Plan, &c.Cycle, &amt, &c.UTR, &c.Claimed); err != nil {
			return nil, err
		}
		c.Amount = decimal(amt)
		out = append(out, c)
	}
	return out, rows.Err()
}

// ConfirmUPI (admin only): you saw the money with this UTR in your bank app. The UTR must match the claim and
// can unlock only once (it shares the "manual" namespace with bank transfers).
func (s *Service) ConfirmUPI(orderID, utr, by string) (Activation, error) {
	o, err := s.orderBy("id=? AND provider='upi'", orderID)
	if err != nil {
		return Activation{}, err
	}
	if o == nil {
		return Activation{}, bad(404, "order not found")
	}
	utr = strings.TrimSpace(utr)
	if !o.ClaimRef.Valid || o.ClaimRef.String != utr {
		return Activation{}, bad(400, "UTR does not match what the customer submitted for this order")
	}
	return s.activate(o, "manual", utr, o.Amount, o.Currency, "upi", by)
}

// RecordManualPayment: UPI / NEFT / RTGS straight to your account without an order (admin only). Same amount
// checks; the reference is usable once.
func (s *Service) RecordManualPayment(tenantID, planID, cycle string, amount int64, reference, by string) (Activation, error) {
	p, err := plans.Get(planID)
	if err != nil {
		return Activation{}, bad(400, "%s", err)
	}
	if _, ok := plans.Cycles[cycle]; !ok {
		return Activation{}, bad(400, "cycle must be one of monthly, yearly, day")
	}
	price, err := p.Price(cycle, "INR")
	if err != nil {
		return Activation{}, bad(400, "%s", err)
	}
	if amount != price {
		return Activation{}, bad(400, "amount %d does not match %s/%s price %d (paise)", amount, p.ID, cycle, price)
	}
	reference = strings.ToUpper(strings.TrimSpace(reference))
	if len(reference) < 6 {
		return Activation{}, bad(400, "give the bank UTR / UPI reference number")
	}
	if _, err := s.Tenant(tenantID); err != nil {
		return Activation{}, err
	}
	oid := "ord_" + randHex(8)
	if err := s.tx(func(t *sql.Tx) error {
		_, err := t.Exec("INSERT INTO orders (id,tenant_id,plan,cycle,amount,currency,provider,created_at) VALUES (?,?,?,?,?,?,?,?)",
			oid, tenantID, p.ID, cycle, amount, "INR", "manual", s.Now())
		return err
	}); err != nil {
		return Activation{}, err
	}
	o, err := s.orderBy("id=?", oid)
	if err != nil {
		return Activation{}, err
	}
	return s.activate(o, "manual", reference, amount, "INR", "manual", by)
}

func (s *Service) activate(o *order, provider, paymentID string, amount int64, currency, source, by string) (Activation, error) {
	now := s.Now()
	already := false
	err := s.tx(func(t *sql.Tx) error {
		var dup string
		err := t.QueryRow("SELECT order_id FROM payments WHERE provider=? AND payment_id=?", provider, paymentID).Scan(&dup)
		switch {
		case err == nil:
			if dup != o.ID {
				return bad(409, "this payment reference was already used")
			}
			already = true
			return nil
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		var earlier int
		_ = t.QueryRow("SELECT COUNT(*) FROM payments WHERE tenant_id=?", o.TenantID).Scan(&earlier)
		first := earlier == 0
		if _, err := t.Exec("INSERT INTO payments VALUES (?,?,?,?,?,?,?,?,?,?)", provider, paymentID, o.ID, o.TenantID, amount,
			strings.ToUpper(currency), "captured", source, by, now); err != nil {
			return err
		}
		if err := s.issueInvoice(t, o, provider, paymentID, amount, currency, now); err != nil {
			return err
		}
		res, err := t.Exec("UPDATE orders SET status='paid', paid_at=? WHERE id=? AND status='created'", now, o.ID)
		if err != nil {
			return err
		}
		moved, _ := res.RowsAffected()
		if moved == 0 { // a second, different payment for an order that is already paid
			already = true
			return s.audit(t, o.TenantID, "payment.extra_for_paid_order", map[string]any{"order": o.ID, "payment": paymentID, "action": "refund it"})
		}
		tn, err := tenantFrom(t, o.TenantID)
		if err != nil {
			return err
		}
		days := int64(plans.Cycles[o.Cycle]) * 86400
		start, carried := now, int64(0)
		if tn.Plan != "free" && tn.Status == "active" && tn.PeriodEnd > now {
			if tn.Plan == o.Plan {
				start = tn.PeriodEnd // renewal before the end: the new days follow the days still left
			} else {
				carried = carry(tn.Plan, o.Plan, tn.PeriodEnd-now) // a plan change keeps what was paid, at the new price
				if first && tn.TrialUntil > 0 {
					carried = tn.PeriodEnd - now // free launch days are kept day for day, not priced
				}
				start = now + carried
			}
		}
		end := start + days
		if first {
			var pending int
			var sharer sql.NullString
			if err := t.QueryRow("SELECT join_pending, referred_by FROM tenants WHERE id=?", o.TenantID).Scan(&pending, &sharer); err != nil {
				return err
			}
			if pending == 1 && sharer.Valid {
				if _, err := t.Exec("UPDATE tenants SET join_pending=0 WHERE id=?", o.TenantID); err != nil {
					return err
				}
				if err := s.rewardJoin(t, sharer.String, o.TenantID); err != nil {
					return err
				}
			}
			if err := s.rewardSharer(t, o.TenantID); err != nil {
				return err
			}
		}
		if _, err := t.Exec("UPDATE tenants SET plan=?, status='active', period_end=? WHERE id=?", o.Plan, end, o.TenantID); err != nil {
			return err
		}
		// any first payment ends the comeback offer for good (used or not)
		if _, err := t.Exec("UPDATE tenants SET offer_used=1 WHERE id=?", o.TenantID); err != nil {
			return err
		}
		return s.audit(t, o.TenantID, "plan.activated", map[string]any{"order": o.ID, "plan": o.Plan, "payment": paymentID,
			"provider": provider, "source": source, "period_end": end, "carried_seconds": carried, "by": by})
	})
	if err != nil {
		return Activation{}, err
	}
	lic, err := s.IssueLicense(o.TenantID)
	if err != nil {
		return Activation{}, err
	}
	tn, err := s.Tenant(o.TenantID)
	return Activation{!already, lic, tn, s.Status(tn)}, err
}

func (s *Service) refund(provider, paymentID string) (string, error) {
	out := "revoked"
	err := s.tx(func(t *sql.Tx) error {
		var tenant string
		err := t.QueryRow("SELECT tenant_id FROM payments WHERE provider=? AND payment_id=?", provider, paymentID).Scan(&tenant)
		if errors.Is(err, sql.ErrNoRows) {
			out = "unknown-payment"
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := t.Exec("UPDATE payments SET status='refunded' WHERE provider=? AND payment_id=?", provider, paymentID); err != nil {
			return err
		}
		if err := s.creditNote(t, provider, paymentID, s.Now()); err != nil {
			return err
		}
		if _, err := t.Exec("UPDATE tenants SET plan='free', status='revoked', period_end=? WHERE id=?", s.Now(), tenant); err != nil {
			return err
		}
		return s.audit(t, tenant, "plan.revoked", map[string]any{"payment": paymentID, "reason": "refund"})
	})
	return out, err
}

// Revoke a tenant's plan.
func (s *Service) Revoke(tenantID, reason, by string) (Tenant, error) {
	if _, err := s.Tenant(tenantID); err != nil {
		return Tenant{}, err
	}
	err := s.tx(func(t *sql.Tx) error {
		if _, err := t.Exec("UPDATE tenants SET plan='free', status='revoked', period_end=? WHERE id=?", s.Now(), tenantID); err != nil {
			return err
		}
		return s.audit(t, tenantID, "plan.revoked", map[string]any{"reason": reason, "by": by})
	})
	if err != nil {
		return Tenant{}, err
	}
	return s.Tenant(tenantID)
}

// SetCustomLimits sets enterprise limits (whole numbers, 0 = unlimited).
func (s *Service) SetCustomLimits(tenantID string, limits map[string]int, by string) (Tenant, error) {
	for _, v := range limits {
		if v < 0 {
			return Tenant{}, bad(400, "limits must be whole numbers, 0 = unlimited")
		}
	}
	if _, err := s.Tenant(tenantID); err != nil {
		return Tenant{}, err
	}
	raw, _ := json.Marshal(limits)
	err := s.tx(func(t *sql.Tx) error {
		if _, err := t.Exec("UPDATE tenants SET custom_limits=? WHERE id=?", string(raw), tenantID); err != nil {
			return err
		}
		return s.audit(t, tenantID, "limits.set", map[string]any{"limits": limits, "by": by})
	})
	if err != nil {
		return Tenant{}, err
	}
	return s.Tenant(tenantID)
}

// grace after the paid period, by the cycle of the tenant's last paid order.
func (s *Service) grace(tenantID string) int64 {
	var cycle string
	if s.db.QueryRow("SELECT cycle FROM orders WHERE tenant_id=? AND status='paid' ORDER BY paid_at DESC LIMIT 1", tenantID).Scan(&cycle) != nil {
		var trial int64
		if s.db.QueryRow("SELECT trial_until FROM tenants WHERE id=?", tenantID).Scan(&trial) == nil && trial > 0 {
			return 0 // the launch month: no grace after free days
		}
		return 7 * 86400
	}
	return int64(plans.GraceDays[cycle]) * 86400
}

// IssueLicense signs a fresh licence for an active paid tenant; nil if they are on Free / lapsed.
func (s *Service) IssueLicense(tenantID string) (*string, error) {
	t, err := s.Tenant(tenantID)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	g := s.grace(tenantID)
	if !s.paid(t) { // fail closed: no licence once the paid days and grace are over
		return nil, nil
	}
	p, err := plans.Get(t.Plan)
	if err != nil {
		return nil, err
	}
	limits := map[string]int{}
	for k, v := range p.Limits {
		limits[k] = v
	}
	if t.CustomLimits != nil {
		var extra map[string]int
		if err := json.Unmarshal([]byte(*t.CustomLimits), &extra); err != nil {
			return nil, err
		}
		for k, v := range extra {
			limits[k] = v
		}
	}
	// sharing reward: +50% on every limit until bonus_until (0 = unlimited stays 0)
	var bonusUntil sql.NullInt64
	_ = s.db.QueryRow("SELECT bonus_until FROM tenants WHERE id=?", t.ID).Scan(&bonusUntil)
	if bonusUntil.Valid && now < bonusUntil.Int64 && !p.Hidden {
		for k, v := range limits {
			if k != "ask_per_day" {
				limits[k] = v + v*plans.ReferralCapacityPercent/100
			}
		}
	}
	exp := t.PeriodEnd + g
	if now+LicenseMaxTTL < exp {
		exp = now + LicenseMaxTTL
	}
	tok, err := s.signer.Issue(t.ID, t.Name, p.ID, exp, limits, now)
	if err != nil {
		return nil, err
	}
	err = s.tx(func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO licenses VALUES (?,?,?,?,?,?)", "lic_"+randHex(8), t.ID, p.ID, tok, now, exp)
		return err
	})
	return &tok, err
}
