package license

import (
	"testing"

	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// In the free release, Free has every feature and no limits; Limited (the MCP group's) never changes.
func TestOpenReleaseFreeHasEverything(t *testing.T) {
	plans.OpenAccess = true
	t.Cleanup(func() { plans.OpenAccess = false })
	f := Free("")
	for _, x := range plans.Features {
		if err := f.Require(x); err != nil {
			t.Fatalf("free release: %s refused: %v", x, err)
		}
	}
	for k, v := range f.Limits {
		if v != 0 {
			t.Fatalf("free release limit %s = %d, want 0", k, v)
		}
	}
	if err := f.CheckLimit("max_resources", 1_000_000); err != nil {
		t.Fatal(err)
	}
	if err := f.AskQuota(); err != nil {
		t.Fatal(err)
	}
	l := Limited("")
	if l.Allows("gate") || l.Allows("lock") || l.Limits["max_resources"] != FreeLimits["max_resources"] {
		t.Fatalf("MCP's limited share must stay limited: %+v", l)
	}
}
