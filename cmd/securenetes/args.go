package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/heal"
	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
	"github.com/mzpworkspace/securenetes/pkg/license"
)

// Exit codes (same as the Python CLI it replaces).
const (
	exitOK          = 0
	exitFail        = 1 // a heal failed / the mirror refused
	exitFailOn      = 2 // --fail-on threshold reached, or bad usage
	exitRegression  = 3 // a locked rule came back
	exitNotEntitled = 4 // your plan does not include that (or a SOLUTION-first refusal)
)

var levels = []string{"info", "low", "medium", "high", "critical"}

// spec says which options a command takes. Lists take every following value up to the next option.
type spec struct {
	bools  []string
	strs   map[string]string // name -> default
	lists  []string
	choice map[string][]string
	short  map[string]string // "-o" -> "--out"
	minPos int
	usage  string
}

// opts are the parsed options.
type opts struct {
	pos   []string
	b     map[string]bool
	s     map[string]string
	l     map[string][]string
	given map[string]bool
}

func (o opts) str(n string) string { return o.s[n] }

func in(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// usageErr is a SOLUTION-first usage error (exit 2).
type usageErr string

func (u usageErr) Error() string { return string(u) }

// parse reads options anywhere among the positionals, like argparse.
func parse(sp spec, args []string, stopList func(name, v string) bool) (opts, error) {
	o := opts{b: map[string]bool{}, s: map[string]string{}, l: map[string][]string{}, given: map[string]bool{}}
	for k, v := range sp.strs {
		o.s[k] = v
	}
	onlyPos := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if onlyPos || a == "-" || !strings.HasPrefix(a, "-") {
			o.pos = append(o.pos, a)
			continue
		}
		if a == "--" {
			onlyPos = true
			continue
		}
		name, val, hasVal := a, "", false
		if j := strings.IndexByte(a, '='); j > 0 && strings.HasPrefix(a, "--") {
			name, val, hasVal = a[:j], a[j+1:], true
		}
		if long, ok := sp.short[name]; ok {
			name = long
		}
		n := strings.TrimPrefix(name, "--")
		switch {
		case in(sp.bools, n):
			if hasVal {
				return o, usageErr(fmt.Sprintf("--%s takes no value", n))
			}
			o.b[n] = true
		case in(sp.lists, n):
			if hasVal {
				o.l[n] = append(o.l[n], val)
			}
			for i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				if stopList != nil && stopList(n, args[i+1]) {
					break
				}
				o.l[n] = append(o.l[n], args[i+1])
				i++
			}
			if len(o.l[n]) == 0 {
				return o, usageErr(fmt.Sprintf("--%s needs at least one value", n))
			}
		default:
			if _, ok := sp.strs[n]; !ok {
				return o, usageErr(fmt.Sprintf("unknown option %s", name))
			}
			if !hasVal {
				if i+1 >= len(args) {
					return o, usageErr(fmt.Sprintf("--%s needs a value", n))
				}
				i++
				val = args[i]
			}
			if c := sp.choice[n]; c != nil && !in(c, val) {
				return o, usageErr(fmt.Sprintf("--%s must be one of %s, not %q", n, strings.Join(c, ", "), val))
			}
			o.s[n] = val
		}
		o.given[n] = true
	}
	if len(o.pos) < sp.minPos {
		return o, usageErr("missing arguments: " + sp.usage)
	}
	return o, nil
}

// ctx is one run of the CLI.
type ctx struct {
	ent            license.Entitlement
	lic            string // the --license value, for the guard to hand the licence to the cluster's gate
	lock           string
	stdout, stderr io.Writer
}

// loadDocs loads manifests and enforces the plan's resource limit.
func (c *ctx) loadDocs(paths []string) ([]k8s.Doc, error) {
	docs := k8s.Load(paths, c.stderr)
	if err := c.ent.CheckLimit("max_resources", len(docs)); err != nil {
		return nil, err
	}
	return docs, nil
}

func (c *ctx) printFindings(fs []rules.Finding, w io.Writer) {
	if w == nil {
		w = c.stdout
	}
	for _, f := range fs {
		fmt.Fprintf(w, "[%-8s] %s %s\n", strings.ToUpper(f.Severity), f.RuleID, f.Resource)
		fmt.Fprintf(w, "    SOLUTION: %s\n", f.Solution)
		fmt.Fprintf(w, "    problem:  %s\n", f.Detail)
		if x := f.InTheWild(); x != "" {
			fmt.Fprintf(w, "    attacks:  %s\n", x)
		}
	}
}

func (c *ctx) locked() map[string]bool { return heal.LoadLock(c.lock) }

func atOrAbove(fs []rules.Finding, level string) bool {
	if level == "" {
		return false
	}
	for _, f := range fs {
		if rules.SeverityOrder[f.Severity] >= rules.SeverityOrder[level] {
			return true
		}
	}
	return false
}

func failOn(fs []rules.Finding, level string) int {
	if atOrAbove(fs, level) {
		return exitFailOn
	}
	return exitOK
}

func refuse(solution, problem string) error {
	return license.ErrNotEntitled{Msg: "SOLUTION: " + solution + "\n    problem:  " + problem}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func nonNil[T any](l []T) []T {
	if l == nil {
		return []T{}
	}
	return l
}

// exitFor maps a command error to an exit code and prints it.
func exitFor(err error, stderr io.Writer) int {
	var ne license.ErrNotEntitled
	var ue usageErr
	switch {
	case errors.As(err, &ne):
		fmt.Fprintln(stderr, ne.Msg)
		return exitNotEntitled
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "SOLUTION: run `securenetes help` for the options.\n    problem:  %s\n", ue)
		return exitFailOn
	default:
		fmt.Fprintf(stderr, "SOLUTION: check the path and permissions, then run again.\n    problem:  %v\n", err)
		return exitFail
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
