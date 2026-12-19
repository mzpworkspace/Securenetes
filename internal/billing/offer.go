package billing

import (
	"database/sql"
	"errors"

	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// Comeback offer: a new company that looked at a plan, left without paying and came back gets 50% off its
// first monthly payment, for a limited window. Companies that have ever paid never get it, and it is used once.
const (
	OfferPercent  = 50
	OfferCooldown = 30 * 60      // they must have left: an unpaid order at least this old
	OfferWindow   = 48 * 60 * 60 // the offer lasts this long from their return
	offerName     = "comeback-50"
)

// Offer is what the pay page shows.
type Offer struct {
	Active  bool                        `json:"active"`
	Percent int                         `json:"percent"`
	Until   int64                       `json:"until"`
	Prices  map[string]map[string]int64 `json:"prices"` // plan -> {"list", "offer"} (INR paise, monthly)
}

// offerPrice: half, rounded down to whole rupees (₹4,999 -> ₹2,499; ₹10,999 -> ₹5,499; ₹29,999 -> ₹14,999).
func offerPrice(paise int64) int64 { return paise * (100 - OfferPercent) / 100 / 100 * 100 }

// offer reports (and starts, on their return) the comeback offer for a tenant.
func (s *Service) offer(tenantID string) (bool, int64, error) {
	var x int
	err := s.db.QueryRow("SELECT 1 FROM payments WHERE tenant_id=? LIMIT 1", tenantID).Scan(&x)
	if err == nil {
		return false, 0, nil // an existing customer: never
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, 0, err
	}
	var started sql.NullInt64
	var used int
	if err := s.db.QueryRow("SELECT offer_started_at, offer_used FROM tenants WHERE id=?", tenantID).Scan(&started, &used); err != nil {
		return false, 0, err
	}
	now := s.Now()
	if used != 0 {
		return false, 0, nil
	}
	if started.Valid {
		until := started.Int64 + OfferWindow
		return now < until, until, nil
	}
	// did they leave? an unpaid order from at least OfferCooldown ago
	err = s.db.QueryRow("SELECT 1 FROM orders WHERE tenant_id=? AND status='created' AND created_at<=? LIMIT 1",
		tenantID, now-OfferCooldown).Scan(&x)
	if errors.Is(err, sql.ErrNoRows) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	if _, err := s.db.Exec("UPDATE tenants SET offer_started_at=? WHERE id=? AND offer_started_at IS NULL", now, tenantID); err != nil {
		return false, 0, err
	}
	return true, now + OfferWindow, nil
}

// CurrentOffer is the comeback offer for the pay page.
func (s *Service) CurrentOffer(tenantID string) (Offer, error) {
	if _, err := s.Tenant(tenantID); err != nil {
		return Offer{}, err
	}
	if plans.OpenAccess { // nothing is sold, so there is nothing to offer
		return Offer{Prices: map[string]map[string]int64{}}, nil
	}
	active, until, err := s.offer(tenantID)
	o := Offer{Active: active, Percent: OfferPercent, Until: until, Prices: map[string]map[string]int64{}}
	if !active || err != nil {
		return Offer{Prices: o.Prices}, err
	}
	for _, id := range plans.Order {
		p := plans.Plans[id]
		if list, ok := p.Prices["INR"]["monthly"]; ok && !p.Hidden {
			o.Prices[id] = map[string]int64{"list": list, "offer": offerPrice(list)}
		}
	}
	return o, nil
}
