// Package plans holds the tenant plans: what each kind of company gets after it pays. The billing server
// copies a plan's features and limits into the signed licence, so a custom deal is a licence change, not a code
// change. Prices live only here, on the server side: a checkout never trusts an amount sent by the browser.
// Prices are in the currency's minor unit: paise for INR, cents for USD.
package plans

import (
	"fmt"
	"os"
	"strings"
)

// Features is every gated capability of the CLI.
//
// Free is the whole loop once, run on the company's own machine: find every hole with its detail, heal it in a
// copy, prove the heal on the mirror (attack, heal, attack again), apply it, report it. It costs us nothing to
// run and lets anyone see Securenetes work end to end.
//
// A plan keeps Securenetes on guard inside the company for as long as it pays, because holes come back with
// every change and attacks happen live: "lock" (a closed hole that comes back fails the change) and "gate"
// (the admission guard, live defence and fight-back with respond, the AI hunters, the certificate).
var Features = []string{"scan", "viz", "json", "intel", "switch", "fix", "lock", "chokepoints", "gate", "mirror"}

// FreeFeatures are Free's share of Features (the licence package grants the same without a licence).
var FreeFeatures = []string{"scan", "viz", "json", "intel", "switch", "chokepoints", "fix", "mirror"}

// OpenAccess is the founder's decision (Dec 2026): until Securenetes is well known, everyone gets every feature
// with no limits, and no plan is sold. The plans stay in this file, unsold, so switching this off brings them back
// unchanged. Securenetes AI (paid from Securenetes' own model budget) stays at Free's budget; anyone can connect
// their own AI with `securenetes ai connect`. Tests switch it off to check plan behaviour.
var OpenAccess = true

// Effective is the plan a tenant on id really gets now: under OpenAccess, Free has every feature and every limit
// is 0 (unlimited). Paid plans are returned as they are.
func Effective(id string) (Plan, error) {
	p, err := Get(id)
	if err != nil || id != "free" || !OpenAccess {
		return p, err
	}
	p.Features = append([]string(nil), Features...)
	open := map[string]int{}
	for k := range p.Limits {
		open[k] = 0
	}
	p.Limits = open
	return p, nil
}

// Cycles: days of access one payment buys. "day" is used only by the test plan.
var Cycles = map[string]int{"monthly": 30, "yearly": 365, "day": 1}

// Launch offer: a company that signs up while the billing server runs the launch (SN_LAUNCH_UNTIL) gets LaunchPlan
// for LaunchDays free, with no card, and a Securenetes AI budget of LaunchAICents. Then the same key is on Free
// unless the company buys; there is no grace after a free month.
const (
	LaunchPlan    = "pro"
	LaunchDays    = 30
	LaunchAICents = 5_00
)

// RenewReminderDays: from this many days before the paid days end, every status says to renew.
const RenewReminderDays = 3

// GraceDays after a paid period ends, by cycle (the test plan gets none).
var GraceDays = map[string]int{"monthly": 7, "yearly": 7, "day": 0}

// Plan is one plan.
type Plan struct {
	ID         string                      `json:"id"`
	Name       string                      `json:"name"`
	TenantType string                      `json:"for"`
	Features   []string                    `json:"features"`
	Limits     map[string]int              `json:"limits"` // 0 = unlimited
	Prices     map[string]map[string]int64 `json:"prices"` // currency -> cycle -> minor units; missing = not sold
	Hidden     bool                        `json:"-"`      // sold only when the server enables it (test plan)
	// AIMonthCents is the plan's Securenetes AI budget per calendar month, in US cents of model cost (0 = no AI).
	// When it is used up the AI hunters stop with an upgrade message; they never fall back to a weaker model.
	AIMonthCents int `json:"ai_month_cents"`
}

// Price of one cycle in one currency.
func (p Plan) Price(cycle, currency string) (int64, error) {
	v, ok := p.Prices[currency][cycle]
	if !ok {
		return 0, fmt.Errorf("plan '%s' has no %s %s price", p.ID, cycle, currency)
	}
	return v, nil
}

// Has reports whether the plan includes a feature.
func (p Plan) Has(f string) bool {
	for _, x := range p.Features {
		if x == f {
			return true
		}
	}
	return false
}

// Order is the display order.
var Order = []string{"free", "starter", "pro", "enterprise", "test"}

// Every paid plan gets everything in Free plus the guard: the lock, the gate, live defence and fight-back, the AI
// hunters and the certificate. Paid plans differ only in how much infrastructure they cover, and in their monthly
// Securenetes AI budget ($10 / $22 / $60: Starter's $10 scaled by each plan's price).

// Plans by id. Yearly = 12 months with 20% off, always (rounded down to whole rupees or dollars). INR is shown in
// India, USD everywhere else ($59 / $129 / $349 a month, set by the founder).
var Plans = map[string]Plan{
	"free": {ID: "free", Name: "Free", TenantType: "anyone trying it", Features: FreeFeatures,
		Limits: map[string]int{"max_resources": 100, "max_clusters": 1, "max_repos": 1, "ask_per_day": 3, "max_members": 1, "history_days": 1},
		Prices: map[string]map[string]int64{}},
	"starter": {ID: "starter", Name: "Starter", TenantType: "small business", Features: Features,
		Limits: map[string]int{"max_resources": 500, "max_clusters": 1, "max_repos": 5, "max_members": 5, "history_days": 30},
		Prices: map[string]map[string]int64{"INR": {"monthly": 4_999_00, "yearly": 47_990_00},
			"USD": {"monthly": 59_00, "yearly": 566_00}}, AIMonthCents: 10_00},
	"pro": {ID: "pro", Name: "Pro", TenantType: "growing company with production clusters", Features: Features,
		Limits: map[string]int{"max_resources": 5_000, "max_clusters": 5, "max_repos": 50, "max_members": 25, "history_days": 180},
		Prices: map[string]map[string]int64{"INR": {"monthly": 10_999_00, "yearly": 1_05_590_00},
			"USD": {"monthly": 129_00, "yearly": 1_238_00}}, AIMonthCents: 22_00},
	"enterprise": {ID: "enterprise", Name: "Enterprise", TenantType: "large and infrastructure companies", Features: Features,
		Limits: map[string]int{"max_resources": 0, "max_clusters": 0, "max_repos": 0, "max_members": 0, "history_days": 365},
		Prices: map[string]map[string]int64{"INR": {"monthly": 29_999_00, "yearly": 2_87_990_00},
			"USD": {"monthly": 349_00, "yearly": 3_350_00}}, AIMonthCents: 60_00},
	// test: a real ₹1 / $1 payment that unlocks the Starter plan for one day, to prove every payment path end
	// to end. Sold only when the billing server runs with SN_ENABLE_TEST_PLAN=1.
	"test": {ID: "test", Name: "Payment test (1 day)", TenantType: "founder: proves a payment path end to end",
		Features: Features, Limits: map[string]int{"max_resources": 500, "max_clusters": 1, "max_repos": 5, "max_members": 5, "history_days": 30},
		Prices: map[string]map[string]int64{"INR": {"day": 100}, "USD": {"day": 100}}, Hidden: true, AIMonthCents: 2_00},
}

// BillingURL is the billing server `license pull` and `license login` talk to: SECURENETES_BILLING_URL when it is
// https (or this machine, for testing), else the server behind PayPage.
func BillingURL() string {
	s := strings.TrimRight(os.Getenv("SECURENETES_BILLING_URL"), "/")
	if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://127.0.0.1") {
		return s
	}
	return strings.TrimSuffix(PayPage, "/pay")
}

// PayPage is where a company buys a plan (a release build may set it with -ldflags "-X .../plans.PayPage=URL").
var PayPage = "https://securenetes.storive.in/pay"

// PayURL is the pay page every upgrade message names: this company's own billing server when one is set
// (SECURENETES_BILLING_URL, https only, the same setting `license pull` uses), else PayPage.
func PayURL() string {
	if s := strings.TrimRight(os.Getenv("SECURENETES_BILLING_URL"), "/"); strings.HasPrefix(s, "https://") {
		return s + "/pay"
	}
	return PayPage
}

// Every paid plan comes with one gift: the Mirror Proof Certificate (`securenetes certify`).

// Sharing: a company that brings another company gets
var (
	// ReferralCapacityPercent extra on every limit for its current billing period, when the shared company joins;
	ReferralCapacityPercent = 50
	// ReferralDays added to its paid period when the shared company pays for the first time.
	ReferralDays = 15
)

// Get a plan by id.
func Get(id string) (Plan, error) {
	p, ok := Plans[id]
	if !ok {
		return Plan{}, fmt.Errorf("unknown plan '%s'; choose one of %s", id, strings.Join(Order, ", "))
	}
	return p, nil
}

// CheapestWith is the cheapest plan sold online (INR, monthly) that includes a feature ("" if none).
func CheapestWith(feature string) string {
	best, price := "", int64(-1)
	for _, id := range Order {
		p := Plans[id]
		m, ok := p.Prices["INR"]["monthly"]
		if ok && !p.Hidden && p.Has(feature) && (price < 0 || m < price) {
			best, price = p.Name, m
		}
	}
	return best
}
