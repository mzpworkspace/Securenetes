package license

import (
	"os"
	"testing"

	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// TestMain runs the licence tests with the plans on sale; open_test.go checks the open release.
func TestMain(m *testing.M) {
	plans.OpenAccess = false
	os.Exit(m.Run())
}
