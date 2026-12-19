// Command staticgate is the staticcheck baseline gate (T79), run by CI. It is a developer tool, not part of the
// securenetes binary.
//
// Usage: go run ./internal/devtools/staticgate BASELINE.txt FINDINGS.txt
//
// A finding line looks like:  path/file.go:12:34: message (CODE)
// Its baseline key is:        path/file.go: message (CODE)
// Line and column are ignored so unrelated edits do not churn the baseline.
//
// It fails (exit 1) on any finding that is not in the baseline. Baseline entries that no longer occur only warn:
// removing them is a cleanup for a human. Lines in the findings file that are not findings (tool download logs,
// toolchain switches) are ignored; the caller must still fail on tool or build errors separately. Exit 2 is a
// usage or read error.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

var finding = regexp.MustCompile(`^(.+?\.go):\d+:\d+:\s+(.*)$`)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, errw io.Writer) int {
	if len(args) != 2 {
		fmt.Fprintln(errw, "usage: staticgate BASELINE.txt FINDINGS.txt")
		return 2
	}
	base, err := keys(args[0], false)
	if err != nil {
		fmt.Fprintln(errw, "staticgate:", err)
		return 2
	}
	finds, err := keys(args[1], true)
	if err != nil {
		fmt.Fprintln(errw, "staticgate:", err)
		return 2
	}
	finds = dedupe(finds)
	baseSet := set(base)
	findSet := set(finds)
	var stale []string
	for k := range baseSet {
		if !findSet[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	for _, s := range stale {
		fmt.Fprintf(out, "WARN baseline entry no longer reported (remove it): %s\n", s)
	}
	var fresh []string
	for _, f := range finds {
		if !baseSet[f] {
			fresh = append(fresh, f)
		}
	}
	if len(fresh) > 0 {
		for _, f := range fresh {
			fmt.Fprintf(out, "NEW FINDING (not in %s): %s\n", args[0], f)
		}
		return 1
	}
	fmt.Fprintf(out, "PASS: %d staticcheck findings, all in baseline (%d entries)\n", len(finds), len(base))
	return 0
}

// keys reads a baseline (findings=false: every non-comment line is a key) or a findings file (findings=true:
// only finding lines count; the rest are tool logs).
func keys(path string, findings bool) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(strings.ToValidUTF8(sc.Text(), "\uFFFD"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := finding.FindStringSubmatch(line); m != nil {
			out = append(out, m[1]+": "+m[2])
		} else if !findings {
			out = append(out, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return out, nil
}

func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := in[:0:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func set(in []string) map[string]bool {
	m := make(map[string]bool, len(in))
	for _, s := range in {
		m[s] = true
	}
	return m
}
