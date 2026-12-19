package billing

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// The team dashboard's pages are files in this binary; the browser runs only scripts from this origin (no inline
// script, no third-party code), and the session lives in a cookie no script can read.

//go:embed app/index.html app/app.js app/app.css app/assist.js app/assist.css
var appFiles embed.FS

const appCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; " +
	"connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// cookieName: __Host- makes the browser refuse it unless Secure, Path=/ and no Domain (no subdomain can set it).
const cookieName = "__Host-sn_session"

var appTypes = map[string]string{"/app": "text/html; charset=utf-8", "/app/app.js": "text/javascript; charset=utf-8",
	"/app/app.css": "text/css; charset=utf-8", "/app/assist.js": "text/javascript; charset=utf-8",
	"/app/assist.css": "text/css; charset=utf-8"}

// assetVersion is a hash of the dashboard's scripts and styles. Pages link them as /app/app.js?v=<assetVersion>, so a
// browser keeps them for a year and loads only the small page itself on the next visit; a new binary changes the
// hash, so nobody ever runs an old script after a deploy.
var assetVersion = func() string {
	h := sha256.New()
	for _, p := range []string{"/app/app.js", "/app/app.css", "/app/assist.js", "/app/assist.css"} {
		b, err := appFiles.ReadFile("app/" + strings.TrimPrefix(p, "/app/"))
		if err != nil {
			panic("billing: embedded dashboard file missing: " + p) // a build error, caught by every test
		}
		h.Write([]byte(p))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}()

// versioned points a page's links to the dashboard scripts and styles at this build's assetVersion.
func versioned(page []byte) []byte {
	for _, p := range []string{"/app/app.js", "/app/app.css", "/app/assist.js", "/app/assist.css"} {
		page = bytes.ReplaceAll(page, []byte(`"`+p+`"`), []byte(`"`+p+"?v="+assetVersion+`"`))
	}
	return page
}

// The pages with versioned links, made once.
var appIndex, freeIndex = func() ([]byte, []byte) {
	b, err := appFiles.ReadFile("app/index.html")
	if err != nil {
		panic("billing: embedded dashboard page missing")
	}
	return versioned(b), versioned(freePage)
}()

func appFile(w http.ResponseWriter, r *http.Request, path string) {
	var b []byte
	if path == "/app" {
		b = appIndex
	} else {
		var err error
		if b, err = appFiles.ReadFile("app/" + strings.TrimPrefix(path, "/app/")); err != nil {
			http.NotFound(w, nil)
			return
		}
	}
	for k, v := range securityHeaders {
		w.Header().Set(k, v)
	}
	if path != "/app" { // the page itself stays no-store; its scripts and styles are cached by version
		if r.URL.Query().Get("v") == assetVersion {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
	}
	w.Header().Set("Content-Type", appTypes[path])
	w.Header().Set("Content-Security-Policy", appCSP)
	w.WriteHeader(200)
	_, _ = w.Write(b)
}

// sameOrigin: a dashboard change must come from the dashboard itself (with SameSite=Strict, a second lock).
func sameOrigin(r *http.Request) error {
	u, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || u.Host == "" || u.Host != r.Host {
		return bad(403, "changes are accepted only from this dashboard")
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return bad(415, "send JSON")
	}
	return nil
}

func seatJSON(svc *Service, s Seat) map[string]any {
	t := s.Tenant
	lim := func(n string) int { return svc.limit(t, n) }
	return map[string]any{"company": t.Name, "who": s.Name, "role": s.Role, "status": svc.Status(t),
		"limits": map[string]int{"members": lim("max_members"), "history_days": lim("history_days"),
			"repos": lim("max_repos"), "clusters": lim("max_clusters")},
		"pay": "/pay", "plans": plans.Order, "open": plans.OpenAccess}
}

// dashRoute serves /app: the pages, sign-in, and the dashboard API (/app/api/...).
func dashRoute(svc *Service, logins *limiter, w http.ResponseWriter, r *http.Request) (any, int, error) {
	path := r.URL.Path
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if _, ok := appTypes[path]; ok {
			appFile(w, r, path)
			return nil, 200, nil
		}
	}
	switch {
	case path == "/app/login" && r.Method == http.MethodPost:
		if err := sameOrigin(r); err != nil {
			return nil, 0, err
		}
		if !logins.allow(clientIP(r)) {
			return nil, 0, bad(429, "too many sign-in tries from here; wait a few minutes")
		}
		b, err := object(r)
		if err != nil {
			return nil, 0, err
		}
		sid, seat, err := svc.SignIn(str(b, "secret", ""))
		if err != nil {
			return nil, 0, err
		}
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: sid, Path: "/", MaxAge: SessionTTL, Secure: true,
			HttpOnly: true, SameSite: http.SameSiteStrictMode})
		return seatJSON(svc, seat), 200, nil
	case (path == "/app/login/email" || path == "/app/login/code") && r.Method == http.MethodPost:
		if err := sameOrigin(r); err != nil {
			return nil, 0, err
		}
		if !logins.allow(clientIP(r)) {
			return nil, 0, bad(429, "too many sign-in tries from here; wait a few minutes")
		}
		b, err := object(r)
		if err != nil {
			return nil, 0, err
		}
		if path == "/app/login/email" {
			if err := svc.LoginStart(str(b, "email", "")); err != nil {
				return nil, 0, err
			}
			return map[string]string{"note": "if a company key was made with this email, a 6-digit code is on its " +
				"way; it works for 10 minutes"}, 200, nil
		}
		sid, seat, err := svc.LoginVerify(str(b, "email", ""), str(b, "code", ""))
		if err != nil {
			return nil, 0, err
		}
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: sid, Path: "/", MaxAge: SessionTTL, Secure: true,
			HttpOnly: true, SameSite: http.SameSiteStrictMode})
		return seatJSON(svc, seat), 200, nil
	case path == "/app/logout" && r.Method == http.MethodPost:
		if err := sameOrigin(r); err != nil {
			return nil, 0, err
		}
		if c, err := r.Cookie(cookieName); err == nil {
			_ = svc.SignOut(c.Value)
		}
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true,
			SameSite: http.SameSiteStrictMode})
		return map[string]bool{"ok": true}, 200, nil
	case !strings.HasPrefix(path, "/app/api/") && path != "/app/invoice":
		return nil, 0, bad(404, "not found")
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil, 0, bad(401, "sign in")
	}
	seat, err := svc.SeatOf(c.Value)
	if err != nil {
		return nil, 0, err
	}
	tid := seat.Tenant.ID
	if r.Method == http.MethodPost {
		if err := sameOrigin(r); err != nil {
			return nil, 0, err
		}
		b, err := object(r)
		if err != nil {
			return nil, 0, err
		}
		switch path {
		case "/app/api/team/invite":
			m, tok, err := svc.Invite(seat, str(b, "name", ""), str(b, "email", ""), str(b, "role", RoleViewer))
			return map[string]any{"member": m, "token": tok,
				"note": "give this token to " + m.Name + " privately; it is shown once"}, 201, err
		case "/app/api/key/rotate":
			if seat.Role != RoleOwner {
				return nil, 0, bad(403, "only the owner can make a new company key")
			}
			k, err := svc.RotateKey(tid)
			return map[string]string{"key": k, "note": "the old key stopped now; put this one in `securenetes " +
				"license login` and in CI (SECURENETES_API_KEY). It is shown once"}, 201, err
		case "/app/api/team/remove":
			return map[string]bool{"ok": true}, 200, svc.RemoveMember(seat, str(b, "id", ""))
		case "/app/api/billing":
			bu, err := svc.SetBuyer(seat, Buyer{Name: str(b, "name", ""), GSTIN: str(b, "gstin", ""),
				State: str(b, "state", ""), Address: str(b, "address", "")})
			return map[string]any{"buyer": bu}, 200, err
		}
		return nil, 0, bad(404, "not found")
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return nil, 0, bad(405, "method not allowed")
	}
	switch path {
	case "/app/api/me":
		return seatJSON(svc, seat), 200, nil
	case "/app/api/live":
		return liveStream(svc, w, r, tid, HashKey(c.Value))
	case "/app/api/overview":
		o, err := svc.Overview(tid)
		return map[string]any{"sources": o, "now": time.Unix(svc.Now(), 0).Unix()}, 200, err
	case "/app/api/report":
		body, err := svc.ReportBody(tid, r.URL.Query().Get("id"))
		return body, 200, err
	case "/app/api/team":
		m, err := svc.Members(tid)
		return map[string]any{"members": m, "owner": seat.Tenant.Name, "can_manage": seat.Role != RoleViewer}, 200, err
	case "/app/api/activity":
		a, err := svc.ActivityOf(tid)
		return map[string]any{"activity": a}, 200, err
	case "/app/api/billing":
		if seat.Role == RoleViewer {
			return nil, 0, bad(403, "invoices are for the owner and admins")
		}
		bu, err := svc.BuyerOf(tid)
		if err != nil {
			return nil, 0, err
		}
		invs, err := svc.Invoices(tid)
		return map[string]any{"buyer": bu, "invoices": invs, "issuing": svc.seller != nil, "states": States}, 200, err
	case "/app/invoice":
		if seat.Role == RoleViewer {
			return nil, 0, bad(403, "invoices are for the owner and admins")
		}
		inv, err := svc.InvoiceOf(tid, r.URL.Query().Get("n"))
		if err != nil {
			return nil, 0, err
		}
		return nil, 200, writeInvoice(w, inv)
	}
	return nil, 0, bad(404, "not found")
}
