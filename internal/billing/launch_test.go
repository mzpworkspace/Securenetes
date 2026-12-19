package billing

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// During the launch every new company gets a free month of Pro, with no card and no grace after it; buying adds
// the paid days after the free month; the AI budget of the free month is small; after the launch, sign-ups are Free.
func TestLaunchMonthIsFreeProThenFree(t *testing.T) {
	e := setup(t)
	start := *e.clock
	e.svc.launch = start + 30*day
	tn, key, err := e.svc.Signup("Launch Co", "ops@launch.example", "")
	if err != nil {
		t.Fatal(err)
	}
	st := e.svc.Status(tn)
	if tn.Plan != plans.LaunchPlan || st.State != "active" || !st.Trial || st.DaysRemaining != plans.LaunchDays ||
		!strings.Contains(st.Message, "free for the launch") {
		t.Fatalf("launch sign-up: %+v %+v", tn, st)
	}
	if tok, _ := e.svc.IssueLicense(tn.ID); tok == nil {
		t.Fatal("free month has no licence")
	} else if p := e.verify(t, tok); p["plan"] != "pro" || int64(p["exp"].(float64)) > start+30*day {
		t.Fatalf("licence: %v", p)
	}
	if b := e.svc.aiBudgetCents(tn, plans.Plans["pro"]); b != plans.LaunchAICents {
		t.Fatalf("AI budget in the free month: %d", b)
	}
	if _, _, err := e.svc.Invite(Seat{Tenant: tn, Role: RoleOwner}, "Dev", "dev@launch.example", RoleViewer); err != nil {
		t.Fatalf("team in the free month: %v", err)
	}
	if _, err := e.svc.TenantByKey(key); err != nil {
		t.Fatal(err)
	}

	// the free month ends: straight to Free, no grace
	*e.clock = start + 30*day + 1
	tn, _ = e.svc.Tenant(tn.ID)
	if st := e.svc.Status(tn); st.State != "expired" || st.Trial {
		t.Fatalf("after the free month: %+v", st)
	}
	if tok, _ := e.svc.IssueLicense(tn.ID); tok != nil {
		t.Fatal("licence after the free month without paying")
	}

	// buying during the free month: the paid days follow the free ones; the AI budget is the plan's
	*e.clock = start
	t2, _, _ := e.svc.Signup("Buyer Co", "ops@buyer.example", "")
	*e.clock = start + 10*day
	e.buy(t, t2.ID, "pro", "monthly")
	t2, _ = e.svc.Tenant(t2.ID)
	if st := e.svc.Status(t2); st.Trial || st.ExpiresAt != start+30*day+30*day {
		t.Fatalf("bought in the free month: %+v", st)
	}
	if b := e.svc.aiBudgetCents(t2, plans.Plans["pro"]); b != plans.Plans["pro"].AIMonthCents {
		t.Fatalf("AI budget after paying: %d", b)
	}

	// the launch is over: new sign-ups are Free
	*e.clock = start + 31*day
	t3, _, _ := e.svc.Signup("Late Co", "ops@late.example", "")
	if t3.Plan != "free" || e.svc.Status(t3).Trial {
		t.Fatalf("sign-up after the launch: %+v", t3)
	}
	if e.svc.LaunchInfo()["active"] != false {
		t.Fatal("launch still shown")
	}
}

func TestPlansSayTheLaunchOffer(t *testing.T) {
	e := setup(t)
	*e.clock = time.Now().Unix()
	e.svc.launch = *e.clock + day
	h, _ := Handler(e.svc, adminToken)
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/v1/plans")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var j struct {
		Launch map[string]any `json:"launch"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&j)
	if j.Launch["active"] != true || j.Launch["plan"] != "pro" || j.Launch["days"] != float64(30) {
		t.Fatalf("launch: %v", j.Launch)
	}
}

// A free month moved to another plan keeps its days one for one (free days are not priced up).
func TestLaunchDaysCarryDayForDay(t *testing.T) {
	e := setup(t)
	start := *e.clock
	e.svc.launch = start + 30*day
	tn, _, _ := e.svc.Signup("Small Co", "ops@small.example", "")
	*e.clock = start + 10*day
	e.buy(t, tn.ID, "starter", "monthly")
	tn, _ = e.svc.Tenant(tn.ID)
	if st := e.svc.Status(tn); st.Plan != "starter" || st.ExpiresAt != start+30*day+30*day {
		t.Fatalf("starter bought in the free month: %+v", st)
	}
}
