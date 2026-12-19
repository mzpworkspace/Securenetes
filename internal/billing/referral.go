package billing

import (
	"database/sql"
	"errors"

	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// Sharing: when a company that another company shared Securenetes with joins, the sharer gets +50% capacity for
// its current billing period (30 days if it is not on a paid plan yet); when that company pays for the first
// time, the sharer's paid period grows by 15 days. Each shared company rewards its sharer once for each.

func (s *Service) rewardJoin(t *sql.Tx, sharer, joined string) error {
	if sharer == joined {
		return bad(400, "a company cannot share with itself")
	}
	tn, err := tenantFrom(t, sharer)
	if err != nil {
		return err
	}
	now := s.Now()
	until := now + 30*86400
	if tn.Plan != "free" && tn.Status == "active" && tn.PeriodEnd > now {
		until = tn.PeriodEnd // the rest of the current billing period
	}
	if _, err := t.Exec("UPDATE tenants SET bonus_until=MAX(COALESCE(bonus_until,0), ?) WHERE id=?", until, sharer); err != nil {
		return err
	}
	return s.audit(t, sharer, "referral.joined", map[string]any{"company": joined, "bonus_until": until,
		"capacity_percent": plans.ReferralCapacityPercent})
}

// rewardSharer runs inside the first payment of a shared company.
func (s *Service) rewardSharer(t *sql.Tx, payer string) error {
	var sharer sql.NullString
	var paid int
	if err := t.QueryRow("SELECT referred_by, referral_paid FROM tenants WHERE id=?", payer).Scan(&sharer, &paid); err != nil {
		return err
	}
	if !sharer.Valid || paid != 0 {
		return nil
	}
	if _, err := t.Exec("UPDATE tenants SET referral_paid=1 WHERE id=?", payer); err != nil {
		return err
	}
	tn, err := tenantFrom(t, sharer.String)
	if err != nil {
		return err
	}
	extra := int64(plans.ReferralDays) * 86400
	if tn.Plan == "free" || tn.Status != "active" || tn.PeriodEnd <= s.Now() {
		// no paid period to extend yet: keep the evidence, no days are lost silently
		return s.audit(t, sharer.String, "referral.paid_no_active_plan", map[string]any{"company": payer, "days": plans.ReferralDays})
	}
	if _, err := t.Exec("UPDATE tenants SET period_end=period_end+? WHERE id=?", extra, sharer.String); err != nil {
		return err
	}
	return s.audit(t, sharer.String, "referral.paid", map[string]any{"company": payer, "days": plans.ReferralDays})
}

// Referral is a company's share code and what sharing has earned it.
type Referral struct {
	Code       string `json:"code"`
	Joined     int    `json:"joined"`
	Paid       int    `json:"paid"`
	BonusUntil int64  `json:"bonus_until"`
}

// ReferralOf returns (creating if needed) a company's share code and its results.
func (s *Service) ReferralOf(tenantID string) (Referral, error) {
	if _, err := s.Tenant(tenantID); err != nil {
		return Referral{}, err
	}
	var code sql.NullString
	var bonus sql.NullInt64
	if err := s.db.QueryRow("SELECT referral_code, bonus_until FROM tenants WHERE id=?", tenantID).Scan(&code, &bonus); err != nil {
		return Referral{}, err
	}
	if !code.Valid { // companies created before sharing existed
		c := "ref_" + randHex(5)
		if _, err := s.db.Exec("UPDATE tenants SET referral_code=? WHERE id=? AND referral_code IS NULL", c, tenantID); err != nil {
			return Referral{}, err
		}
		if err := s.db.QueryRow("SELECT referral_code FROM tenants WHERE id=?", tenantID).Scan(&code); err != nil {
			return Referral{}, err
		}
	}
	r := Referral{Code: code.String, BonusUntil: bonus.Int64}
	err := s.db.QueryRow("SELECT COUNT(*), COALESCE(SUM(referral_paid),0) FROM tenants WHERE referred_by=?", tenantID).Scan(&r.Joined, &r.Paid)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return r, err
}
