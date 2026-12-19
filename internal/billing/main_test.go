package billing

import (
	"os"
	"testing"

	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// TestMain runs the billing tests with the plans on sale: they check paid behaviour. open_test.go switches
// plans.OpenAccess on for the open release.
func TestMain(m *testing.M) {
	plans.OpenAccess = false
	os.Exit(m.Run())
}
