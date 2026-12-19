package license

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// ErrNotEntitled is returned when the plan does not include something (exit code 4).
type ErrNotEntitled struct{ Msg string }

func (e ErrNotEntitled) Error() string { return e.Msg }

// FreeLimits are the Free plan's limits (0 = unlimited).
var FreeLimits = map[string]int{"max_resources": 100, "max_clusters": 1, "max_repos": 1, "ask_per_day": 3,
	"max_members": 1, "history_days": 1}

// Paid reports whether a licence is in use.
func (e Entitlement) Paid() bool { return e.Plan != "free" }

// StillValid: a paid licence stays valid until it expires.
func (e Entitlement) StillValid(now time.Time) bool { return !e.Paid() || now.Unix() < e.ExpiresAt }

// Require explains (solution first) how to get a feature the plan lacks.
func (e Entitlement) Require(feature string) error {
	if e.Allows(feature) {
		return nil
	}
	plan := CheapestPlanWith(feature)
	why := ""
	if e.Problem != "" {
		why = " (" + e.Problem + ")"
	}
	return ErrNotEntitled{fmt.Sprintf("SOLUTION: buy %s or higher at %s, then run `securenetes license pull` and "+
		"`securenetes guard on PATH`.\n    problem:  '%s' is not in your %s plan%s.", plan, plans.PayURL(), feature, e.Plan, why)}
}

// CheckLimit refuses work over a plan limit.
func (e Entitlement) CheckLimit(name string, used int) error {
	if c := e.Limits[name]; c > 0 && used > c {
		return ErrNotEntitled{fmt.Sprintf("SOLUTION: split the scan into smaller folders, or get a bigger plan at %s.\n"+
			"    problem:  %d %s is over the %s limit of %d.", plans.PayURL(), used, strings.TrimPrefix(name, "max_"), e.Plan, c)}
	}
	return nil
}

// FeatureList returns the features, sorted.
func (e Entitlement) FeatureList() []string {
	var l []string
	for f := range e.Features {
		l = append(l, f)
	}
	sort.Strings(l)
	return l
}

// SaveToken verifies a token, then stores it (0600) where Load finds it.
func SaveToken(token, path string) (string, error) {
	if _, err := Verify(token, time.Now(), nil); err != nil {
		return "", err
	}
	if path == "" {
		path = defaultPath()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(strings.TrimSpace(token)+"\n"), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// keyRe is a company key: snk_ and 43 URL-safe base64 characters (32 random bytes).
var keyRe = regexp.MustCompile(`^snk_[A-Za-z0-9_-]{43}$`)

// ValidKey reports whether s looks like a company key.
func ValidKey(s string) bool { return keyRe.MatchString(strings.TrimSpace(s)) }

// KeyPath is where `securenetes license login` keeps the company key: beside the licence, readable only by you.
func KeyPath() string { return filepath.Join(filepath.Dir(defaultPath()), "api-key") }

// SaveKey stores the company key (0600, written whole: temp file, sync, rename).
func SaveKey(key string) (string, error) {
	key = strings.TrimSpace(key)
	if !ValidKey(key) {
		return "", errors.New("a company key is snk_ followed by 43 letters, digits, - or _")
	}
	p := KeyPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(filepath.Dir(p), ".api-key.*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name()) // gone after the rename
	if _, err := f.WriteString(key + "\n"); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Chmod(f.Name(), 0o600); err != nil {
		return "", err
	}
	return p, os.Rename(f.Name(), p)
}

// Key is the company key this machine uses: $SECURENETES_API_KEY, else the one `license login` saved.
func Key() string {
	if k := strings.TrimSpace(os.Getenv("SECURENETES_API_KEY")); k != "" {
		return k
	}
	b, err := os.ReadFile(KeyPath())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// AskQuota counts Free answers per day on this machine.
func (e Entitlement) AskQuota() error {
	c := e.Limits["ask_per_day"]
	if c == 0 {
		return nil
	}
	f := filepath.Join(filepath.Dir(defaultPath()), "ask-count")
	today := time.Now().Format("2006-01-02")
	used := 0
	if raw, err := os.ReadFile(f); err == nil {
		var day string
		var n int
		if _, err := fmt.Sscanf(string(raw), "%s %d", &day, &n); err == nil && day == today {
			used = n
		}
	}
	if used >= c {
		return ErrNotEntitled{fmt.Sprintf("SOLUTION: get unlimited answers with a plan at %s, or ask again tomorrow.\n"+
			"    problem:  the %s plan includes %d answers a day.", plans.PayURL(), e.Plan, c)}
	}
	_ = os.MkdirAll(filepath.Dir(f), 0o700)
	return os.WriteFile(f, []byte(fmt.Sprintf("%s %d\n", today, used+1)), 0o600)
}
