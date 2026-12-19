package billing

import (
	"database/sql"
	"github.com/mzpworkspace/securenetes/pkg/assist"
	"github.com/mzpworkspace/securenetes/pkg/live"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// A company key (snk_...) is made the moment a company signs up, Free or not: it is the company's account. Paying
// moves the same key to a plan for exactly the days bought (30 monthly, 365 yearly), and renewing adds days to the
// same key, so nothing in CI or a cluster has to change. The key is shown once and stored only as its hash.

// KeyStatus is what a company key is good for right now.
type KeyStatus struct {
	Plan          string `json:"plan"`
	State         string `json:"state"`                 // free, active, grace, expired, revoked
	ExpiresAt     int64  `json:"expires_at,omitempty"`  // end of the paid days
	GraceUntil    int64  `json:"grace_until,omitempty"` // the guard keeps running until here, then stops
	DaysRemaining int    `json:"days_remaining"`        // whole days of paid time left (0 when not paid)
	RenewSoon     bool   `json:"renew_soon"`            // plans.RenewReminderDays or fewer left, or in grace
	Trial         bool   `json:"trial,omitempty"`       // the free launch month (no card, no grace after it)
	Message       string `json:"message"`
}

// Status of a tenant's key at this moment. A paid plan is good until its paid days end, plus the grace days of its
// cycle; after that it is expired (fail closed: no licence, AI or certificate), and the key stays Free.
func (s *Service) Status(t Tenant) KeyStatus {
	now := s.Now()
	st := KeyStatus{Plan: t.Plan}
	switch {
	case t.Status != "active":
		st.Plan, st.State, st.Message = "free", "revoked", "this plan was revoked; the key works on Free. Pay at /pay to unlock again."
		return st
	case t.Plan == "free" && plans.OpenAccess:
		st.State, st.Message = "free", "Free for everyone right now: every feature, no limits, nothing to pay."
		return st
	case t.Plan == "free":
		st.State, st.Message = "free", "Free: the whole loop once on your machine. A plan keeps the guard on: pay at /pay."
		return st
	}
	g := s.grace(t.ID)
	st.ExpiresAt = t.PeriodEnd
	st.GraceUntil = t.PeriodEnd + g
	switch {
	case now < t.PeriodEnd:
		st.State = "active"
		st.DaysRemaining = int((t.PeriodEnd - now + 86399) / 86400)
		st.RenewSoon = st.DaysRemaining <= plans.RenewReminderDays
		st.Message = plans.Plans[t.Plan].Name + " active until " + istDate(t.PeriodEnd)
		if st.RenewSoon {
			st.Message += ": renew at /pay to keep the guard on (the same key gets the new days)"
		}
		if s.trialing(t) {
			st.Trial = true
			st.Message = plans.Plans[t.Plan].Name + " free for the launch until " + istDate(t.PeriodEnd) + "; then Free on " +
				"the same key unless you buy at /pay (buying now adds the days after the free month)"
		}
	case now < st.GraceUntil:
		st.State, st.RenewSoon = "grace", true
		st.Message = "paid days ended on " + istDate(t.PeriodEnd) + "; the guard stops on " + istDate(st.GraceUntil) +
			" unless you renew at /pay (the same key gets the new days)"
	default:
		st.State = "expired"
		st.Message = "expired on " + istDate(t.PeriodEnd) + ": the key now works on Free. Renew at /pay; the same key " +
			"gets the new days."
	}
	return st
}

// paid: the tenant may use what a plan gives (licence, AI hunters, certificate) right now.
func (s *Service) paid(t Tenant) bool {
	st := s.Status(t)
	return st.State == "active" || st.State == "grace"
}

// entitled reports whether a tenant may use what a plan unlocks (team, certificate): a paid plan, or any active
// tenant while plans.OpenAccess makes everything free. A revoked key never is.
func (s *Service) entitled(t Tenant) bool {
	return s.paid(t) || (plans.OpenAccess && t.Status == "active")
}

// errFreeForAll refuses anything that would take money while everything is free.
var errFreeForAll = bad(410, "SOLUTION: nothing to buy: Securenetes is free for everyone right now, with every feature")

var ist = time.FixedZone("IST", 5*3600+1800)

func istDate(unix int64) string { return time.Unix(unix, 0).In(ist).Format("2 Jan 2006 15:04 IST") }

var emailRe = regexp.MustCompile(`^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,189}\.[A-Za-z]{2,24}$`)

// Signup makes a company and its key on the Free plan, by itself (the pay page's "new company"). One key per
// email. A share code is kept, and the company that shared is rewarded when this one first pays: a free sign-up
// alone could be made up any number of times.
func (s *Service) Signup(name, email, ref string) (Tenant, string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if !emailRe.MatchString(email) {
		return Tenant{}, "", bad(400, "give a work email like you@company.com")
	}
	var x int
	if s.db.QueryRow("SELECT 1 FROM tenants WHERE email=? LIMIT 1", email).Scan(&x) == nil {
		return Tenant{}, "", bad(409, "this email already has a company key: use it (\"I have a key\"), or sign in "+
			"with this email (\"Sign in with email\") to open your dashboard and make a new key")
	}
	return s.createTenant(name, email, "", ref, true, s.Launching() && !plans.OpenAccess)
}

// RotateKey replaces a company's key (the old one stops at once) and returns the new one, shown once.
func (s *Service) RotateKey(tenantID string) (string, error) {
	key := newKey()
	err := s.tx(func(t *sql.Tx) error {
		res, err := t.Exec("UPDATE tenants SET api_key_hash=? WHERE id=?", HashKey(key), tenantID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return bad(404, "tenant not found")
		}
		return s.audit(t, tenantID, "key.rotated", map[string]any{})
	})
	if err != nil {
		return "", err
	}
	_, _ = s.live.Publish(tenantID, live.KeyRotated, nil) // never the key itself
	return key, nil
}

// carry converts the paid time left on one plan into time on another, by their monthly INR prices, so moving
// up or down never loses what was paid. No price to compare (the test plan) carries nothing.
func carry(from, to string, left int64) int64 {
	a, okA := plans.Plans[from].Prices["INR"]["monthly"]
	b, okB := plans.Plans[to].Prices["INR"]["monthly"]
	if !okA || !okB || b <= 0 || left <= 0 || plans.Plans[from].Hidden || plans.Plans[to].Hidden {
		return 0
	}
	return left * a / b
}

// limiter allows each client address a few sign-ups per hour, and the whole server a bounded number, so the
// public sign-up cannot fill the database.
type limiter struct {
	mu        sync.Mutex
	perClient int
	total     int
	window    time.Duration
	now       func() time.Time
	start     time.Time
	used      int
	byClient  map[string]int
}

func newLimiter(perClient, total int, window time.Duration) *limiter {
	return &limiter{perClient: perClient, total: total, window: window, now: time.Now, byClient: map[string]int{}}
}

func (l *limiter) allow(client string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := l.now(); now.Sub(l.start) >= l.window {
		l.start, l.used, l.byClient = now, 0, map[string]int{}
	}
	if l.used >= l.total || l.byClient[client] >= l.perClient {
		return false
	}
	l.used++
	l.byClient[client]++
	return true
}

// clientIP: the TCP peer, or behind the TLS proxy on this machine the last X-Forwarded-For entry (the one the
// proxy itself added; earlier entries are whatever the caller sent).
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if f := r.Header.Get("X-Forwarded-For"); f != "" {
			parts := strings.Split(f, ",")
			if x := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); x != nil {
				return x.String()
			}
		}
	}
	return host
}

// Sign-ups each client address may make per hour, and the whole server per hour.
const (
	SignupsPerClient = 5
	SignupsPerHour   = 300
)

// limits are the per-address limits of one server.
type limits struct {
	signups, logins, asks *limiter
	helper                *assist.Assistant
}

// Dashboard sign-in tries per client address, and for the whole server, per 10 minutes.
const (
	LoginsPerClient = 20
	LoginsPerWindow = 2000
)

// Launching: the launch offer is on now (every new sign-up gets the free month).
func (s *Service) Launching() bool { return s.launch > s.Now() }

// LaunchInfo is what the pay page shows about the launch offer.
func (s *Service) LaunchInfo() map[string]any {
	if !s.Launching() {
		return map[string]any{"active": false}
	}
	return map[string]any{"active": true, "until": s.launch, "plan": plans.LaunchPlan, "days": plans.LaunchDays,
		"ai_usd": float64(plans.LaunchAICents) / 100}
}

// trialing: the tenant is in its free launch month and has not paid (a payment makes it a normal plan).
func (s *Service) trialing(t Tenant) bool {
	if t.TrialUntil == 0 || s.Now() >= t.TrialUntil || t.PeriodEnd > t.TrialUntil || t.Status != "active" {
		return false
	}
	var x int
	return s.db.QueryRow("SELECT 1 FROM payments WHERE tenant_id=? LIMIT 1", t.ID).Scan(&x) != nil
}

// aiBudgetCents: the plan's monthly Securenetes AI budget, or the launch month's.
func (s *Service) aiBudgetCents(t Tenant, p plans.Plan) int {
	if s.trialing(t) {
		return plans.LaunchAICents
	}
	return p.AIMonthCents
}
