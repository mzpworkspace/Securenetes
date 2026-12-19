package billing

import (
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/dash"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// MaxBody of a request.
const MaxBody = 64 * 1024

//go:embed pay.html
var payPage []byte

// homePage is the product page at "/": what Securenetes does, where each part stands today, and the way to /pay.
// It shows no plan or price; homeFor picks its free or selling wording.
//
//go:embed home.html
var homePage []byte

// payFont is the pay page's typeface (Schibsted Grotesk, SIL OFL 1.1, assets/schibsted-grotesk-OFL.txt), served
// from this binary so the page loads no third-party font.
//
//go:embed assets/schibsted-grotesk.woff2
var payFont []byte

var securityHeaders = map[string]string{"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
	"Cache-Control": "no-store"}

const payCSP = "default-src 'self'; script-src 'self' 'unsafe-inline' https://checkout.razorpay.com; " +
	"frame-src https://api.razorpay.com https://checkout.razorpay.com; " +
	"connect-src 'self' https://lumberjack.razorpay.com; img-src 'self' data: https:; " +
	"style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"

var adminPath = regexp.MustCompile(`^/v1/admin/tenants/(tn_[0-9a-f]{16})/(revoke|limits)$`)

// Handler is the billing HTTP API:
//
//	public:  GET /healthz, GET /v1/plans, GET /pay, POST /v1/signup (Free key, rate limited), POST /v1/webhooks/...,
//	         GET /funding.json, GET /.well-known/funding-manifest-urls (funding.json manifest), GET /install.sh,
//	         POST /v1/assist (the assistant: this site only, rate limited)
//	tenant:  GET /v1/me, POST /v1/checkout, POST /v1/checkout/confirm, GET /v1/license, POST /v1/key/rotate,
//	         POST /v1/reports  (Bearer snk_...)
//	team:    /app (dashboard), POST /app/login, /app/api/...  (session cookie)
//	admin:   POST /v1/admin/tenants, POST /v1/admin/payments, POST /v1/admin/tenants/<id>/revoke|limits
//
// Put it behind a TLS reverse proxy with rate limiting.
func Handler(svc *Service, adminToken string) (http.Handler, error) {
	if len(adminToken) < 32 {
		return nil, errors.New("SN_ADMIN_TOKEN must be at least 32 characters")
	}
	lim := &limits{signups: newLimiter(SignupsPerClient, SignupsPerHour, time.Hour),
		logins: newLimiter(LoginsPerClient, LoginsPerWindow, 10*time.Minute),
		asks:   newLimiter(AsksPerClient, AsksPerWindow, 10*time.Minute), helper: newAssistant()}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		status := serve(svc, adminToken, lim, w, r)
		// no request bodies or keys in logs
		log.Printf("billing: %s %s %d %s", r.Method, r.URL.Path, status, time.Since(start).Round(time.Millisecond))
	}), nil
}

func send(w http.ResponseWriter, status int, body any) int {
	for k, v := range securityHeaders {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
	return status
}

func raw(r *http.Request) ([]byte, error) {
	if r.ContentLength > MaxBody {
		return nil, bad(413, "request body too large")
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		return nil, bad(400, "could not read the body")
	}
	if len(b) > MaxBody {
		return nil, bad(413, "request body too large")
	}
	return b, nil
}

func object(r *http.Request) (map[string]any, error) {
	b, err := raw(r)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return map[string]any{}, nil
	}
	var v any
	if json.Unmarshal(b, &v) != nil {
		return nil, bad(400, "body must be JSON")
	}
	o, ok := v.(map[string]any)
	if !ok {
		return nil, bad(400, "body must be a JSON object")
	}
	return o, nil
}

func str(o map[string]any, k, def string) string {
	v, ok := o[k]
	if !ok || v == nil {
		return def
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func serve(svc *Service, admin string, lim *limits, w http.ResponseWriter, r *http.Request) int {
	out, status, err := route(svc, admin, lim, w, r)
	if err != nil {
		var be *Error
		if errors.As(err, &be) {
			return send(w, be.Status, map[string]string{"error": be.Msg})
		}
		log.Printf("billing: internal error on %s: %v", r.URL.Path, err) // never leak internals to the caller
		return send(w, 500, map[string]string{"error": "internal error"})
	}
	if out == nil { // already written (the pay page)
		return status
	}
	return send(w, status, out)
}

func route(svc *Service, admin string, lim *limits, w http.ResponseWriter, r *http.Request) (any, int, error) {
	path := r.URL.Path
	if path == "/app" || strings.HasPrefix(path, "/app/") {
		return dashRoute(svc, lim.logins, w, r)
	}
	tenant := func() (Tenant, error) { return svc.TenantByKey(bearer(r)) }
	isAdmin := func() error {
		if subtle.ConstantTimeCompare([]byte(bearer(r)), []byte(admin)) != 1 {
			return bad(401, "admin token required")
		}
		return nil
	}
	method := r.Method
	if method == http.MethodHead { // a HEAD (uptime monitors) is a GET without the body; net/http drops the body
		method = http.MethodGet
	}
	if (path == "/v1/agent/v1/messages" && method == http.MethodPost) || (path == "/v1/agent/usage" && method == http.MethodGet) {
		t, err := tenant()
		if err != nil {
			return nil, 0, err
		}
		return aiRoute(svc, w, r, t)
	}
	if path == "/v1/assist" && method == http.MethodPost {
		return askRoute(lim, r)
	}
	if m := certRe.FindStringSubmatch(path); m != nil && method == http.MethodGet {
		certificatePage(svc, w, m[1])
		return nil, 200, nil
	}
	switch method {
	case http.MethodGet:
		switch path {
		case "/healthz":
			return map[string]bool{"ok": true}, 200, nil
		case "/v1/plans":
			return map[string]any{"plans": svc.PublicPlans(), "methods": svc.Methods(), "launch": svc.LaunchInfo()}, 200, nil
		case "/pay/return":
			returnPage(svc, w, r)
			return nil, 200, nil
		case "/v1/admin/upi/pending":
			if err := isAdmin(); err != nil {
				return nil, 0, err
			}
			l, err := svc.PendingUPI()
			return map[string]any{"pending": l}, 200, err
		case "/pay", "/":
			for k, v := range securityHeaders {
				w.Header().Set(k, v)
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", payCSP)
			w.WriteHeader(200)
			switch {
			case path == "/":
				_, _ = w.Write(versioned(homeFor(homePage, plans.OpenAccess)))
			case plans.OpenAccess:
				_, _ = w.Write(freeIndex)
			default:
				_, _ = w.Write(versioned(payPage))
			}
			return nil, 200, nil
		case "/favicon.svg":
			return serveIcon(w, "image/svg+xml", faviconSVG)
		case "/favicon.ico": // browsers ask for this name; a PNG inside is understood by all of them
			return serveIcon(w, "image/png", faviconPNG)
		case "/apple-touch-icon.png":
			return serveIcon(w, "image/png", touchIcon)
		case "/install.sh":
			return servePlain(w, "text/plain; charset=utf-8", installScript)
		case "/funding.json":
			return servePlain(w, "application/json", fundingManifest)
		case "/.well-known/funding-manifest-urls":
			return servePlain(w, "text/plain; charset=utf-8", []byte(fundingURLs))
		case "/pay/font.woff2":
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Type", "font/woff2")
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			w.WriteHeader(200)
			_, _ = w.Write(payFont)
			return nil, 200, nil
		case "/v1/certificates/public-key":
			return map[string]string{"kid": svc.signer.Kid, "public_key": svc.signer.PublicKey()}, 200, nil
		case "/v1/referral":
			t, err := tenant()
			if err != nil {
				return nil, 0, err
			}
			ref, err := svc.ReferralOf(t.ID)
			return ref, 200, err
		case "/v1/offer":
			t, err := tenant()
			if err != nil {
				return nil, 0, err
			}
			o, err := svc.CurrentOffer(t.ID)
			return o, 200, err
		case "/v1/me":
			t, err := tenant()
			if err != nil {
				return nil, 0, err
			}
			return map[string]any{"tenant": t, "status": svc.Status(t)}, 200, nil
		case "/v1/license":
			t, err := tenant()
			if err != nil {
				return nil, 0, err
			}
			tok, err := svc.IssueLicense(t.ID)
			if err != nil {
				return nil, 0, err
			}
			st := svc.Status(t)
			if tok == nil {
				return nil, 0, bad(402, "no paid plan on this key (%s): %s", st.State, st.Message)
			}
			return map[string]any{"license": *tok, "plan": t.Plan, "status": st}, 200, nil
		}
	case http.MethodPost:
		switch path {
		case "/v1/signup":
			if !lim.signups.allow(clientIP(r)) {
				return nil, 0, bad(429, "too many new company keys from here this hour; try again later")
			}
			b, err := object(r)
			if err != nil {
				return nil, 0, err
			}
			t, key, err := svc.Signup(str(b, "name", ""), str(b, "email", ""), str(b, "ref", ""))
			if err != nil {
				return nil, 0, err
			}
			return map[string]any{"tenant": t, "api_key": key, "status": svc.Status(t),
				"note": "copy this key now: it is shown once and stored only as a hash"}, 201, nil
		case "/v1/reports":
			t, err := tenant()
			if err != nil {
				return nil, 0, err
			}
			if r.ContentLength > dash.MaxBytes {
				return nil, 0, bad(413, "report is over 2 MB")
			}
			b, err := io.ReadAll(io.LimitReader(r.Body, dash.MaxBytes+1))
			if err != nil {
				return nil, 0, bad(400, "could not read the report")
			}
			id, err := svc.StoreReport(t, b)
			return map[string]string{"id": id, "dashboard": "/app"}, 201, err
		case "/v1/key/rotate":
			t, err := tenant()
			if err != nil {
				return nil, 0, err
			}
			key, err := svc.RotateKey(t.ID)
			return map[string]string{"api_key": key, "note": "the old key stopped working; this one is shown once"}, 200, err
		case "/v1/webhooks/razorpay", "/v1/webhooks/stripe", "/v1/webhooks/paypal":
			b, err := raw(r)
			if err != nil {
				return nil, 0, err
			}
			res, err := svc.HandleWebhook(strings.TrimPrefix(path, "/v1/webhooks/"), b, r.Header)
			return map[string]string{"result": res}, 200, err
		case "/v1/checkout":
			t, err := tenant()
			if err != nil {
				return nil, 0, err
			}
			b, err := object(r)
			if err != nil {
				return nil, 0, err
			}
			// any amount the client sends is ignored: the price comes from plans
			c, err := svc.StartCheckout(t.ID, str(b, "plan", ""), str(b, "cycle", "monthly"), str(b, "method", "razorpay"))
			return c, 201, err
		case "/v1/certificates":
			t, err := tenant()
			if err != nil {
				return nil, 0, err
			}
			b, err := raw(r)
			if err != nil {
				return nil, 0, err
			}
			c, err := decodeClaim(b)
			if err != nil {
				return nil, 0, err
			}
			id, tok, err := svc.IssueCertificate(t.ID, c)
			return map[string]string{"id": id, "certificate": tok, "url": svc.CertURL(id)}, 201, err
		case "/v1/checkout/upi-claim":
			t, err := tenant()
			if err != nil {
				return nil, 0, err
			}
			b, err := object(r)
			if err != nil {
				return nil, 0, err
			}
			if err := svc.ClaimUPI(t.ID, str(b, "order_id", ""), str(b, "utr", "")); err != nil {
				return nil, 0, err
			}
			return map[string]string{"status": "waiting for confirmation",
				"next": "access unlocks as soon as the payment is seen in the bank; then run: securenetes license pull"}, 202, nil
		case "/v1/checkout/confirm":
			t, err := tenant()
			if err != nil {
				return nil, 0, err
			}
			b, err := object(r)
			if err != nil {
				return nil, 0, err
			}
			a, err := svc.Confirm("razorpay", str(b, "razorpay_order_id", ""), t.ID, map[string]string{
				"razorpay_payment_id": str(b, "razorpay_payment_id", ""), "razorpay_signature": str(b, "razorpay_signature", "")})
			return a, 200, err
		case "/v1/admin/upi/confirm":
			if err := isAdmin(); err != nil {
				return nil, 0, err
			}
			b, err := object(r)
			if err != nil {
				return nil, 0, err
			}
			a, err := svc.ConfirmUPI(str(b, "order_id", ""), str(b, "utr", ""), "admin")
			return a, 200, err
		case "/v1/admin/tenants":
			if err := isAdmin(); err != nil {
				return nil, 0, err
			}
			b, err := object(r)
			if err != nil {
				return nil, 0, err
			}
			t, key, err := svc.CreateTenantReferred(str(b, "name", ""), str(b, "email", ""), str(b, "tenant_type", ""), str(b, "ref", ""))
			return map[string]any{"tenant": t, "api_key": key,
				"note": "give this API key to the customer now; it is not shown again"}, 201, err
		case "/v1/admin/payments":
			if err := isAdmin(); err != nil {
				return nil, 0, err
			}
			b, err := object(r)
			if err != nil {
				return nil, 0, err
			}
			amt, ok := b["amount"].(float64)
			if !ok || amt != float64(int64(amt)) {
				return nil, 0, bad(400, "bad request: amount must be a whole number of paise")
			}
			a, err := svc.RecordManualPayment(str(b, "tenant_id", ""), str(b, "plan", ""), str(b, "cycle", "monthly"),
				int64(amt), str(b, "reference", ""), "admin")
			return a, 200, err
		}
		if m := adminPath.FindStringSubmatch(path); m != nil {
			if err := isAdmin(); err != nil {
				return nil, 0, err
			}
			b, err := object(r)
			if err != nil {
				return nil, 0, err
			}
			if m[2] == "revoke" {
				t, err := svc.Revoke(m[1], str(b, "reason", ""), "admin")
				return t, 200, err
			}
			limits := map[string]int{}
			for k, v := range b {
				f, ok := v.(float64)
				if !ok || f != float64(int64(f)) || f < 0 {
					return nil, 0, bad(400, "limits must be whole numbers, 0 = unlimited")
				}
				limits[k] = int(f)
			}
			t, err := svc.SetCustomLimits(m[1], limits, "admin")
			return t, 200, err
		}
	}
	return nil, 0, bad(404, "not found")
}
