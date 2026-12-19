package billing

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/mzpworkspace/securenetes/pkg/live"
	"strings"

	"github.com/mzpworkspace/securenetes/pkg/dash"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// The team dashboard (/app): the company key's owner and the members it invites see the reports its machines send
// (`securenetes report --push`). Members have their own token (snm_...), never the company key: they can look
// (viewer) or also manage the team (admin), and they stop the moment the plan's days end.

const teamSchema = `
CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), source TEXT NOT NULL, commit_id TEXT NOT NULL,
    received_at INTEGER NOT NULL, critical INTEGER NOT NULL, high INTEGER NOT NULL, medium INTEGER NOT NULL,
    low INTEGER NOT NULL, info INTEGER NOT NULL, locked INTEGER NOT NULL, body TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS reports_tenant ON reports(tenant_id, source, received_at);
CREATE TABLE IF NOT EXISTS members (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), name TEXT NOT NULL, email TEXT NOT NULL,
    role TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, last_seen INTEGER,
    UNIQUE (tenant_id, email));
CREATE TABLE IF NOT EXISTS sessions (
    id_hash TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), member_id TEXT, role TEXT NOT NULL,
    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);`

// SessionTTL: a dashboard sign-in lasts this long.
const SessionTTL = 12 * 3600

// ReportsPerDay caps what one company may send in a day.
var ReportsPerDay = 500

// Roles on the team.
const (
	RoleOwner  = "owner" // holds the company key
	RoleAdmin  = "admin"
	RoleViewer = "viewer"
)

// Seat is who is signed in to the dashboard.
type Seat struct {
	Tenant Tenant
	Member string // member id; "" for the owner
	Name   string
	Role   string
}

// Member of a company's team.
type Member struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Email     string `json:"email"`
	Role      string `json:"role"`
	CreatedAt int64  `json:"created_at"`
	LastSeen  int64  `json:"last_seen"`
}

func token(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// limit is a plan limit for a tenant on its plan now (expired or revoked = Free's).
func (s *Service) limit(t Tenant, name string) int {
	p, _ := plans.Effective("free") // a plan defined in code: it always exists
	if s.paid(t) {
		p = plans.Plans[t.Plan]
	}
	return p.Limits[name]
}

// StoreReport keeps a report for the dashboard for the plan's history days (Free: one day).
func (s *Service) StoreReport(t Tenant, raw []byte) (string, error) {
	r, err := dash.Parse(raw)
	if err != nil {
		return "", bad(422, "%s", err)
	}
	now := s.Now()
	c := r.Counts()
	id := "rep_" + randHex(8)
	body, _ := json.Marshal(r) // the checked form, not the raw bytes
	err = s.tx(func(tx *sql.Tx) error {
		var today int
		if err := tx.QueryRow("SELECT COUNT(*) FROM reports WHERE tenant_id=? AND received_at>?", t.ID, now-86400).Scan(&today); err != nil {
			return err
		}
		if today >= ReportsPerDay {
			return bad(429, "%d reports a day is the most one company can send; the next ones count tomorrow", ReportsPerDay)
		}
		var known int
		if err := tx.QueryRow("SELECT COUNT(*) FROM reports WHERE tenant_id=? AND source=?", t.ID, r.Source).Scan(&known); err != nil {
			return err
		}
		if known == 0 {
			max := s.limit(t, "max_repos") + s.limit(t, "max_clusters")
			unlimited := s.limit(t, "max_repos") == 0 || s.limit(t, "max_clusters") == 0
			var sources int
			if err := tx.QueryRow("SELECT COUNT(DISTINCT source) FROM reports WHERE tenant_id=?", t.ID).Scan(&sources); err != nil {
				return err
			}
			if !unlimited && sources >= max {
				return bad(402, "your plan shows %d repos and clusters on the dashboard; a bigger plan shows more (/pay)", max)
			}
		}
		if _, err := tx.Exec(`INSERT INTO reports (id, tenant_id, source, commit_id, received_at, critical, high, medium, low,
			info, locked, body, domains) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, t.ID, r.Source, r.Commit, now,
			c["critical"], c["high"], c["medium"], c["low"], c["info"], len(r.Locked), string(body),
			strings.Join(r.Domains(), ",")); err != nil {
			return err
		}
		if keep := int64(s.limit(t, "history_days")) * 86400; keep > 0 { // 0 = keep everything
			// older than the plan keeps, except each source's newest (SQLite returns the row of MAX())
			if _, err := tx.Exec(`DELETE FROM reports WHERE tenant_id=? AND received_at<? AND id NOT IN
				(SELECT id FROM (SELECT id, MAX(received_at) FROM reports WHERE tenant_id=? GROUP BY source))`,
				t.ID, now-keep, t.ID); err != nil {
				return err
			}
		}
		return s.audit(tx, t.ID, "report.received", map[string]any{"source": r.Source, "holes": len(r.Findings)})
	})
	if err == nil {
		_, _ = s.live.Publish(t.ID, live.ReportReceived, map[string]any{"source": r.Source, "report_id": id,
			"critical": c["critical"], "high": c["high"], "medium": c["medium"], "low": c["low"], "locked": len(r.Locked)})
	}
	return id, err
}

// Invite adds a member and returns their token, shown once. Only a paid plan has a team.
func (s *Service) Invite(by Seat, name, email, role string) (Member, string, error) {
	if by.Role != RoleOwner && by.Role != RoleAdmin {
		return Member{}, "", bad(403, "only the owner or an admin can invite")
	}
	if role != RoleAdmin && role != RoleViewer {
		return Member{}, "", bad(400, "role is admin or viewer")
	}
	name, email = strings.TrimSpace(name), strings.ToLower(strings.TrimSpace(email))
	if name == "" || len([]rune(name)) > 100 || !emailRe.MatchString(email) {
		return Member{}, "", bad(400, "give the person's name and work email")
	}
	t, err := s.Tenant(by.Tenant.ID)
	if err != nil {
		return Member{}, "", err
	}
	if !s.entitled(t) {
		return Member{}, "", bad(402, "a team comes with a paid plan: buy one at /pay and invite your people")
	}
	tok := token("snm_")
	m := Member{ID: "mb_" + randHex(8), Name: name, Email: email, Role: role, CreatedAt: s.Now()}
	err = s.tx(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow("SELECT COUNT(*) FROM members WHERE tenant_id=?", t.ID).Scan(&n); err != nil {
			return err
		}
		if max := s.limit(t, "max_members"); max > 0 && n+1 >= max { // the owner takes a seat too
			return bad(402, "your plan has %d seats (the owner is one); a bigger plan has more (/pay)", max)
		}
		if _, err := tx.Exec("INSERT INTO members (id,tenant_id,name,email,role,token_hash,created_at) VALUES (?,?,?,?,?,?,?)",
			m.ID, t.ID, m.Name, m.Email, m.Role, HashKey(tok), m.CreatedAt); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return bad(409, "%s is already on the team", email)
			}
			return err
		}
		return s.audit(tx, t.ID, "member.invited", map[string]any{"name": m.Name, "role": role, "by": by.Name})
	})
	if err != nil {
		return Member{}, "", err
	}
	_, _ = s.live.Publish(t.ID, live.MemberChanged, map[string]any{"change": "invited"})
	return m, tok, nil
}

// RemoveMember takes someone off the team; their sessions end at once.
func (s *Service) RemoveMember(by Seat, id string) (err error) {
	if by.Role != RoleOwner && by.Role != RoleAdmin {
		return bad(403, "only the owner or an admin can remove")
	}
	if id == by.Member {
		return bad(400, "ask the owner or another admin to remove you")
	}
	defer func() {
		if err == nil {
			_, _ = s.live.Publish(by.Tenant.ID, live.MemberChanged, map[string]any{"change": "removed"})
		}
	}()
	return s.tx(func(tx *sql.Tx) error {
		var name string
		if err := tx.QueryRow("SELECT name FROM members WHERE id=? AND tenant_id=?", id, by.Tenant.ID).Scan(&name); err != nil {
			return bad(404, "no such member")
		}
		if _, err := tx.Exec("DELETE FROM sessions WHERE member_id=?", id); err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM members WHERE id=?", id); err != nil {
			return err
		}
		return s.audit(tx, by.Tenant.ID, "member.removed", map[string]any{"name": name, "by": by.Name})
	})
}

// Members of a company.
func (s *Service) Members(tenantID string) ([]Member, error) {
	rows, err := s.db.Query("SELECT id,name,email,role,created_at,COALESCE(last_seen,0) FROM members WHERE tenant_id=? ORDER BY created_at", tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Member{}
	for rows.Next() {
		var m Member
		if err := rows.Scan(&m.ID, &m.Name, &m.Email, &m.Role, &m.CreatedAt, &m.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// SignIn turns a company key (owner) or a member token into a dashboard session; the session id is shown once.
func (s *Service) SignIn(secret string) (string, Seat, error) {
	secret = strings.TrimSpace(secret)
	var seat Seat
	switch {
	case strings.HasPrefix(secret, "snk_"):
		t, err := s.TenantByKey(secret)
		if err != nil {
			return "", seat, bad(401, "that key or token does not open a dashboard")
		}
		seat = Seat{Tenant: t, Role: RoleOwner, Name: t.Name + " (owner)"}
	case strings.HasPrefix(secret, "snm_"):
		var tid string
		err := s.db.QueryRow("SELECT id,tenant_id,name,role FROM members WHERE token_hash=?", HashKey(secret)).
			Scan(&seat.Member, &tid, &seat.Name, &seat.Role)
		if err != nil {
			return "", seat, bad(401, "that key or token does not open a dashboard")
		}
		t, err := s.Tenant(tid)
		if err != nil {
			return "", seat, err
		}
		if !s.entitled(t) {
			return "", seat, bad(402, "your company's plan has ended; ask the owner to renew")
		}
		seat.Tenant = t
	default:
		return "", seat, bad(401, "that key or token does not open a dashboard")
	}
	return s.startSession(seat)
}

// startSession opens a dashboard session for a seat; the session id is shown once.
func (s *Service) startSession(seat Seat) (string, Seat, error) {
	sid := token("sns_")
	now := s.Now()
	var member any
	if seat.Member != "" {
		member = seat.Member
	}
	err := s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM sessions WHERE expires_at<?", now); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO sessions VALUES (?,?,?,?,?,?)", HashKey(sid), seat.Tenant.ID, member, seat.Role, now, now+SessionTTL); err != nil {
			return err
		}
		if member != nil {
			if _, err := tx.Exec("UPDATE members SET last_seen=? WHERE id=?", now, member); err != nil {
				return err
			}
		}
		return s.audit(tx, seat.Tenant.ID, "dashboard.signin", map[string]any{"who": seat.Name})
	})
	return sid, seat, err
}

// SeatOf checks a session at every request: expired, removed or a member of a company whose plan ended is out.
func (s *Service) SeatOf(sid string) (Seat, error) {
	var seat Seat
	var tid string
	var member sql.NullString
	var exp int64
	err := s.db.QueryRow("SELECT tenant_id, member_id, role, expires_at FROM sessions WHERE id_hash=?", HashKey(sid)).
		Scan(&tid, &member, &seat.Role, &exp)
	if err != nil || exp <= s.Now() {
		return seat, bad(401, "sign in again")
	}
	t, err := s.Tenant(tid)
	if err != nil {
		return seat, bad(401, "sign in again")
	}
	seat.Tenant = t
	if !member.Valid {
		seat.Name = t.Name + " (owner)"
		return seat, nil
	}
	seat.Member = member.String
	if err := s.db.QueryRow("SELECT name, role FROM members WHERE id=?", member.String).Scan(&seat.Name, &seat.Role); err != nil {
		return seat, bad(401, "sign in again")
	}
	if !s.entitled(t) {
		return seat, bad(402, "your company's plan has ended; ask the owner to renew")
	}
	return seat, nil
}

// SignOut ends a session.
func (s *Service) SignOut(sid string) error {
	_, err := s.db.Exec("DELETE FROM sessions WHERE id_hash=?", HashKey(sid))
	return err
}

// SourceSummary is one repo or cluster on the overview.
type SourceSummary struct {
	Source   string         `json:"source"`
	Commit   string         `json:"commit"`
	LastAt   int64          `json:"last_at"`
	ReportID string         `json:"report_id"`
	Counts   map[string]int `json:"counts"`
	Locked   int            `json:"locked"`
	Domains  []string       `json:"domains"` // areas the newest report covers (kubernetes, cicd, deps, host, network, aws, code, web)
	Trend    []TrendPoint   `json:"trend"`
}

// TrendPoint is one report's counts.
type TrendPoint struct {
	At       int64 `json:"at"`
	Critical int   `json:"critical"`
	High     int   `json:"high"`
	Medium   int   `json:"medium"`
	Low      int   `json:"low"`
}

// Overview of every source, newest first, each with its trend.
func (s *Service) Overview(tenantID string) ([]SourceSummary, error) {
	rows, err := s.db.Query(`SELECT id, source, commit_id, received_at, critical, high, medium, low, info, locked, domains
		FROM reports WHERE tenant_id=? ORDER BY source, received_at`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	by := map[string]*SourceSummary{}
	var order []string
	for rows.Next() {
		var id, src, commit string
		var at int64
		var c [5]int
		var locked int
		var domains string
		if err := rows.Scan(&id, &src, &commit, &at, &c[0], &c[1], &c[2], &c[3], &c[4], &locked, &domains); err != nil {
			return nil, err
		}
		x := by[src]
		if x == nil {
			x = &SourceSummary{Source: src, Trend: []TrendPoint{}}
			by[src] = x
			order = append(order, src)
		}
		x.Commit, x.LastAt, x.ReportID, x.Locked = commit, at, id, locked
		x.Domains = []string{}
		if domains != "" {
			x.Domains = strings.Split(domains, ",")
		}
		x.Counts = map[string]int{"critical": c[0], "high": c[1], "medium": c[2], "low": c[3], "info": c[4]}
		x.Trend = append(x.Trend, TrendPoint{at, c[0], c[1], c[2], c[3]})
	}
	out := []SourceSummary{}
	for _, src := range order {
		out = append(out, *by[src])
	}
	for i := 0; i < len(out); i++ { // newest report first
		for j := i + 1; j < len(out); j++ {
			if out[j].LastAt > out[i].LastAt {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out, rows.Err()
}

// ReportBody is one stored report of this company (never another's).
func (s *Service) ReportBody(tenantID, id string) (json.RawMessage, error) {
	var body string
	err := s.db.QueryRow("SELECT body FROM reports WHERE id=? AND tenant_id=?", id, tenantID).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, bad(404, "no such report")
	}
	return json.RawMessage(body), err
}

// Activity is one line of the company's history, in words a teammate understands.
type Activity struct {
	At   int64  `json:"at"`
	What string `json:"what"`
}

var activityWords = map[string]string{
	"tenant.created": "company key made", "plan.activated": "plan paid", "plan.revoked": "plan revoked",
	"report.received": "report received", "member.invited": "member invited", "member.removed": "member removed",
	"dashboard.signin": "signed in", "key.rotated": "company key replaced", "referral.paid": "sharing reward: +15 days",
	"referral.joined": "sharing reward: more capacity",
}

// ActivityOf: the newest 100 events, with only what a teammate needs (no payment ids or amounts).
func (s *Service) ActivityOf(tenantID string) ([]Activity, error) {
	rows, err := s.db.Query("SELECT at, action, detail FROM audit WHERE tenant_id=? ORDER BY at DESC, rowid DESC LIMIT 100", tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Activity{}
	for rows.Next() {
		var a Activity
		var action, detail string
		if err := rows.Scan(&a.At, &action, &detail); err != nil {
			return nil, err
		}
		w, ok := activityWords[action]
		if !ok {
			continue
		}
		var d map[string]any
		_ = json.Unmarshal([]byte(detail), &d)
		for _, k := range []string{"source", "name", "who", "plan"} {
			if v, ok := d[k].(string); ok && v != "" {
				w += ": " + v
				break
			}
		}
		a.What = w
		out = append(out, a)
	}
	return out, rows.Err()
}
