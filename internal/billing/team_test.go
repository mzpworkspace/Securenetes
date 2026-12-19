package billing

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/dash"
)

func reportJSON(t *testing.T, source string, high int) []byte {
	t.Helper()
	r := dash.Report{Kind: dash.Kind, Source: source, Commit: "abcdef1", Version: "v1", Locked: []string{"SN001"},
		Findings: []dash.Finding{}}
	for i := 0; i < high; i++ {
		r.Findings = append(r.Findings, dash.Finding{Rule: "SN014", Title: "Exposed", Severity: "high",
			Resource: fmt.Sprintf("Service/shop/web-%d", i), Solution: "use ClusterIP", Domain: "kubernetes"})
	}
	r.Graph = &dash.Graph{Nodes: []dash.Node{{ID: "internet", Kind: "Internet"}, {ID: "Service/shop/web", Kind: "Service"}},
		Edges: []dash.Edge{{Src: "internet", Dst: "Service/shop/web", Label: "LoadBalancer"}}, Paths: [][]string{{"internet", "Service/shop/web"}},
		Choke: []dash.Choke{}}
	b, _ := json.Marshal(r)
	return b
}

func errStatus(err error) int {
	if e, ok := err.(*Error); ok {
		return e.Status
	}
	return 0
}

// Reports keep the plan's history, always the newest of each source, and never more sources than the plan shows.
func TestReportsKeepThePlansHistory(t *testing.T) {
	e := setup(t)
	tn, _ := e.svc.Tenant(e.t.ID)
	if _, err := e.svc.StoreReport(tn, []byte(`{"kind":"nope"}`)); errStatus(err) != 422 {
		t.Fatalf("bad report: %v", err)
	}
	// Free: 1 repo + 1 cluster, one day of history
	for _, src := range []string{"acme/shop", "prod-cluster"} {
		if _, err := e.svc.StoreReport(tn, reportJSON(t, src, 2)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.StoreReport(tn, reportJSON(t, "acme/third", 1)); errStatus(err) != 402 {
		t.Fatalf("third source on Free: %v", err)
	}
	*e.clock += 3 * day
	if _, err := e.svc.StoreReport(tn, reportJSON(t, "acme/shop", 1)); err != nil {
		t.Fatal(err)
	}
	o, _ := e.svc.Overview(tn.ID)
	if len(o) != 2 || o[0].Source != "acme/shop" || o[0].Counts["high"] != 1 || len(o[0].Trend) != 1 || len(o[1].Trend) != 1 {
		t.Fatalf("free history: %+v", o)
	}
	if len(o[0].Domains) != 1 || o[0].Domains[0] != "kubernetes" { // the Connect view reads which areas report in
		t.Fatalf("areas of the newest report: %+v", o[0].Domains)
	}
	// paid (Starter, 30 days): the trend grows
	e.buy(t, tn.ID, "starter", "monthly")
	tn, _ = e.svc.Tenant(tn.ID)
	for i := 0; i < 3; i++ {
		*e.clock += day
		if _, err := e.svc.StoreReport(tn, reportJSON(t, "acme/shop", 3-i)); err != nil {
			t.Fatal(err)
		}
	}
	o, _ = e.svc.Overview(tn.ID)
	if len(o[0].Trend) != 4 || o[0].Counts["high"] != 1 || o[0].Locked != 1 {
		t.Fatalf("paid trend: %+v", o[0])
	}
	body, err := e.svc.ReportBody(tn.ID, o[0].ReportID)
	if err != nil || !strings.Contains(string(body), `"source":"acme/shop"`) {
		t.Fatalf("report body: %v", err)
	}
	other, _, _ := e.svc.Signup("Other", "x@other.example", "")
	if _, err := e.svc.ReportBody(other.ID, o[0].ReportID); errStatus(err) != 404 {
		t.Fatal("another company read this report")
	}
	old := ReportsPerDay
	ReportsPerDay = 1 // one report already came in the last 24 hours
	defer func() { ReportsPerDay = old }()
	if _, err := e.svc.StoreReport(tn, reportJSON(t, "acme/shop", 1)); errStatus(err) != 429 {
		t.Fatalf("daily cap: %v", err)
	}
}

// A team comes with a plan: seats by plan, viewers only look, removed or expired people are out at once.
func TestTeamSeatsRolesAndExpiry(t *testing.T) {
	e := setup(t)
	owner := func() Seat { tn, _ := e.svc.Tenant(e.t.ID); return Seat{Tenant: tn, Role: RoleOwner, Name: "owner"} }
	if _, _, err := e.svc.Invite(owner(), "Asha", "asha@acme.example", RoleViewer); errStatus(err) != 402 {
		t.Fatalf("Free team: %v", err)
	}
	start := *e.clock
	e.buy(t, e.t.ID, "starter", "monthly") // 5 seats: owner + 4
	_, viewerTok, err := e.svc.Invite(owner(), "Asha", "asha@acme.example", RoleViewer)
	if err != nil || !strings.HasPrefix(viewerTok, "snm_") {
		t.Fatal(err)
	}
	adm, adminTok, err := e.svc.Invite(owner(), "Ravi", "ravi@acme.example", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Invite(owner(), "Asha", "ASHA@acme.example", RoleViewer); errStatus(err) != 409 {
		t.Fatalf("same email twice: %v", err)
	}
	if _, _, err := e.svc.Invite(owner(), "X", "x@acme.example", "owner"); errStatus(err) != 400 {
		t.Fatal("made a second owner")
	}
	_, vs, err := e.svc.SignIn(viewerTok)
	if err != nil || vs.Role != RoleViewer {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Invite(vs, "Y", "y@acme.example", RoleViewer); errStatus(err) != 403 {
		t.Fatal("a viewer invited someone")
	}
	_, as, _ := e.svc.SignIn(adminTok)
	for _, n := range []string{"c", "d"} {
		if _, _, err := e.svc.Invite(as, n, n+"@acme.example", RoleViewer); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := e.svc.Invite(as, "f", "f@acme.example", RoleViewer); errStatus(err) != 402 {
		t.Fatalf("6th seat on Starter: %v", err)
	}
	// removing someone ends their sessions at once
	sid, _, _ := e.svc.SignIn(viewerTok)
	ms, _ := e.svc.Members(e.t.ID)
	var ashaID string
	for _, m := range ms {
		if m.Email == "asha@acme.example" {
			ashaID = m.ID
		}
	}
	if err := e.svc.RemoveMember(as, as.Member); err == nil {
		t.Fatal("removed themselves")
	}
	if err := e.svc.RemoveMember(as, ashaID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SeatOf(sid); err == nil {
		t.Fatal("removed member still in")
	}
	if _, _, err := e.svc.SignIn(viewerTok); err == nil {
		t.Fatal("removed member signed in")
	}
	// session lifetime
	osid, _, _ := e.svc.SignIn(adminTok)
	*e.clock += SessionTTL + 1
	if _, err := e.svc.SeatOf(osid); err == nil {
		t.Fatal("session outlived its TTL")
	}
	// the plan ends: members are out, the owner still sees the Free view
	*e.clock = start + 30*day + 8*day
	if _, _, err := e.svc.SignIn(adminTok); errStatus(err) != 402 {
		t.Fatalf("member after expiry: %v", err)
	}
	_ = adm
	var key string
	_, key, _ = e.svc.Signup("Owner Co", "own@owner.example", "")
	if _, seat, err := e.svc.SignIn(key); err != nil || seat.Role != RoleOwner {
		t.Fatalf("owner sign-in on Free: %v", err)
	}
	if _, _, err := e.svc.SignIn("snk_wrong"); errStatus(err) != 401 {
		t.Fatal("wrong key signed in")
	}
	// activity speaks plainly and carries no payment ids
	a, _ := e.svc.ActivityOf(e.t.ID)
	joined := fmt.Sprint(a)
	if !strings.Contains(joined, "member invited: Ravi") || strings.Contains(joined, "UTR") {
		t.Fatalf("activity: %s", joined)
	}
}

// The dashboard over HTTP: the page loads only its own scripts, the session is a cookie no script can read,
// changes come only from the dashboard itself.
func TestDashboardHTTP(t *testing.T) {
	e := setup(t)
	*e.clock = time.Now().Unix()
	_, key, _ := e.svc.Signup("Web Co", "it@webco.example", "")
	tn, _ := e.svc.TenantByKey(key)
	e.buy(t, tn.ID, "pro", "monthly")
	h, _ := Handler(e.svc, adminToken)
	srv := httptest.NewServer(h)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	do := func(method, path, body string, hdr map[string]string) (*http.Response, map[string]any) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		if m == nil {
			m = map[string]any{"raw": string(raw)}
		}
		return resp, m
	}
	resp, _ := do("GET", "/app", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self'") ||
		strings.Contains(resp.Header.Get("Content-Security-Policy"), "unsafe-inline") {
		t.Fatalf("page: %d %s", resp.StatusCode, resp.Header.Get("Content-Security-Policy"))
	}
	for _, p := range []string{"/app/app.js", "/app/app.css"} {
		if r, _ := do("GET", p, "", nil); r.StatusCode != 200 {
			t.Fatalf("%s: %d", p, r.StatusCode)
		}
	}
	if r, _ := do("GET", "/app/api/overview", "", nil); r.StatusCode != 401 {
		t.Fatal("API answered without a session")
	}
	// a report arrives with the company key
	rb := reportJSON(t, "webco/api", 2)
	if r, _ := do("POST", "/v1/reports", string(rb), map[string]string{"Authorization": "Bearer " + key,
		"Content-Type": "application/json"}); r.StatusCode != 201 {
		t.Fatalf("report: %d", r.StatusCode)
	}
	// sign-in needs the dashboard's own origin
	login := `{"secret":"` + key + `"}`
	for name, hdr := range map[string]map[string]string{
		"no origin":    {"Content-Type": "application/json"},
		"other origin": {"Content-Type": "application/json", "Origin": "https://evil.example"},
		"not json":     {"Content-Type": "text/plain", "Origin": "http://" + host},
	} {
		if r, _ := do("POST", "/app/login", login, hdr); r.StatusCode < 400 {
			t.Fatalf("%s: signed in", name)
		}
	}
	jsonHdr := map[string]string{"Content-Type": "application/json", "Origin": "http://" + host}
	resp, me := do("POST", "/app/login", login, jsonHdr)
	if resp.StatusCode != 200 || me["role"] != RoleOwner {
		t.Fatalf("login: %d %v", resp.StatusCode, me)
	}
	ck := resp.Cookies()
	if len(ck) != 1 || ck[0].Name != cookieName || !ck[0].HttpOnly || !ck[0].Secure || ck[0].SameSite != http.SameSiteStrictMode ||
		ck[0].Path != "/" || ck[0].Domain != "" {
		t.Fatalf("cookie: %+v", ck)
	}
	if strings.Contains(fmt.Sprint(me), key) {
		t.Fatal("the key came back")
	}
	sess := map[string]string{"Cookie": cookieName + "=" + ck[0].Value}
	_, ov := do("GET", "/app/api/overview", "", sess)
	srcs, _ := ov["sources"].([]any)
	if len(srcs) != 1 || srcs[0].(map[string]any)["source"] != "webco/api" {
		t.Fatalf("overview: %v", ov)
	}
	id := srcs[0].(map[string]any)["report_id"].(string)
	if r, body := do("GET", "/app/api/report?id="+id, "", sess); r.StatusCode != 200 || body["graph"] == nil {
		t.Fatalf("report: %d", r.StatusCode)
	}
	// invite needs the same origin too
	inv := `{"name":"Meera","email":"meera@webco.example","role":"viewer"}`
	if r, _ := do("POST", "/app/api/team/invite", inv, map[string]string{"Cookie": sess["Cookie"],
		"Content-Type": "application/json", "Origin": "https://evil.example"}); r.StatusCode != 403 {
		t.Fatal("cross-site invite accepted")
	}
	h2 := map[string]string{"Cookie": sess["Cookie"], "Content-Type": "application/json", "Origin": "http://" + host}
	r, m := do("POST", "/app/api/team/invite", inv, h2)
	if r.StatusCode != 201 || !strings.HasPrefix(fmt.Sprint(m["token"]), "snm_") {
		t.Fatalf("invite: %d %v", r.StatusCode, m)
	}
	if _, team := do("GET", "/app/api/team", "", sess); len(team["members"].([]any)) != 1 {
		t.Fatalf("team: %v", team)
	}
	if _, act := do("GET", "/app/api/activity", "", sess); !strings.Contains(fmt.Sprint(act), "report received: webco/api") {
		t.Fatalf("activity: %v", act)
	}
	// sign out ends the session
	do("POST", "/app/logout", "{}", h2)
	if r, _ := do("GET", "/app/api/me", "", sess); r.StatusCode != 401 {
		t.Fatal("session still works after sign-out")
	}
	// an oversized report is refused before it is read
	big := bytes.Repeat([]byte(" "), dash.MaxBytes+10)
	if r, _ := do("POST", "/v1/reports", string(big), map[string]string{"Authorization": "Bearer " + key,
		"Content-Type": "application/json"}); r.StatusCode != 413 && r.StatusCode != 422 {
		t.Fatalf("big report: %d", r.StatusCode)
	}
}

// A database made before reports kept their areas still opens: the column is added and old rows read as none.
func TestReportsDomainsMigration(t *testing.T) {
	e := setup(t)
	tn, _ := e.svc.Tenant(e.t.ID)
	if _, err := e.svc.db.Exec(`INSERT INTO reports (id, tenant_id, source, commit_id, received_at, critical, high, medium,
		low, info, locked, body) VALUES ('rep_old', ?, 'old/repo', 'abc1234', 1, 0, 0, 0, 0, 0, 0, '{}')`, tn.ID); err != nil {
		t.Fatal(err)
	}
	o, err := e.svc.Overview(tn.ID)
	if err != nil || len(o) != 1 || o[0].Domains == nil || len(o[0].Domains) != 0 {
		t.Fatalf("old row: %v %+v", err, o)
	}
}
