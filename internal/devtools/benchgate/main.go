// Command benchgate is the benchmark regression gate (W0), run by CI. It is a developer tool, not part of the
// securenetes binary.
//
// Usage: go run ./internal/devtools/benchgate BASE.txt HEAD.txt [ZEROALLOC.txt] [COMPARE.txt]
//
// It fails (exit 1) when:
//
//   - any benchmark regresses by more than 20% in ns/op, or
//   - a benchmark listed in ZEROALLOC.txt has any allocation in the head run, or
//   - a benchmark present in the base run is missing from the head run.
//
// With COMPARE.txt (benchstat's two-file output) a regression counts only when it is also statistically
// significant there (delta over +20% with p < 0.05 in the sec/op section): a median swing inside runner noise,
// benchstat's "~", never fails the gate. Without COMPARE.txt (or with one that holds no sec/op rows) the median
// rule applies alone, which is the strict local check.
//
// A base run with no benchmarks at all (the run that introduces them) establishes the baseline instead of
// failing; zero-alloc checks still apply. New benchmarks in the head run are reported but never fail the gate.
// ZEROALLOC.txt lists benchmark names, '#' starts a comment. Exit 2 is a usage or read error.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	maxRegression = 1.20
	maxDeltaPct   = 20.0
	maxP          = 0.05
)

var (
	benchLine = regexp.MustCompile(`^(Benchmark\S+?)(?:-\d+)?\s+(\d+)\s+([\d.]+)\s+ns/op` +
		`(?:\s+([\d.]+)\s+B/op)?(?:\s+([\d.]+)\s+allocs/op)?\s*$`)
	compareLine = regexp.MustCompile(`^(\S+?)(?:-\d+)?\s+.*?\s([+-]?\d+(?:\.\d+)?%|~)\s*\(p=([\d.]+)`)
)

type samples struct{ ns, allocs []float64 }

type delta struct {
	pct         float64
	significant bool // false for benchstat's "~"
	p           float64
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, errw io.Writer) int {
	if len(args) < 2 || len(args) > 4 {
		fmt.Fprintln(errw, "usage: benchgate BASE.txt HEAD.txt [ZEROALLOC.txt] [COMPARE.txt]")
		return 2
	}
	base, err := parse(args[0])
	if err != nil {
		fmt.Fprintln(errw, "benchgate:", err)
		return 2
	}
	head, err := parse(args[1])
	if err != nil {
		fmt.Fprintln(errw, "benchgate:", err)
		return 2
	}
	var zero []string
	if len(args) > 2 {
		if zero, err = readZeroAlloc(args[2]); err != nil {
			fmt.Fprintln(errw, "benchgate:", err)
			return 2
		}
	}
	var compare map[string]delta // nil: median mode
	if len(args) > 3 {
		c, err := parseCompare(args[3])
		if err != nil {
			fmt.Fprintln(errw, "benchgate:", err)
			return 2
		}
		if len(c) > 0 {
			compare = c
		}
	}
	if len(head) == 0 {
		fmt.Fprintln(out, "FAIL: head bench output missing or empty (head=0 benchmarks)")
		return 1
	}
	if len(base) == 0 {
		fmt.Fprintf(out, "baseline established: base run had no benchmarks, head run has %d\n", len(head))
	}

	var failures []string
	for _, name := range sortedKeys(base) {
		h, ok := head[name]
		if !ok {
			failures = append(failures, name+": present in base run, missing in head run")
			continue
		}
		if compare != nil {
			if d, ok := compare[name]; ok {
				if d.significant && d.pct > maxDeltaPct && d.p < maxP {
					failures = append(failures, fmt.Sprintf(
						"%s: ns/op regressed %.1f%% with benchstat p=%.3f (gate: over +20%% and p < %.2f)",
						name, d.pct, d.p, maxP))
				}
				continue
			}
		}
		b, hn := median(base[name].ns), median(h.ns)
		if hn > b*maxRegression {
			failures = append(failures, fmt.Sprintf("%s: ns/op regressed %.1f%% (base %.0f -> head %.0f, gate +20%%)",
				name, (hn/b-1.0)*100.0, b, hn))
		}
	}
	for _, name := range zero {
		e, ok := head[name]
		switch {
		case !ok:
			failures = append(failures, name+": zero-alloc benchmark missing from head run")
		case len(e.allocs) == 0:
			failures = append(failures, name+": zero-alloc benchmark ran without -benchmem, allocations unverifiable")
		default:
			if a := median(e.allocs); a != 0 {
				failures = append(failures, fmt.Sprintf("%s: zero-alloc path now allocates (%.0f allocs/op)", name, a))
			}
		}
	}
	for _, name := range sortedKeys(head) {
		if _, ok := base[name]; !ok {
			fmt.Fprintf(out, "new benchmark (not gated): %s\n", name)
		}
	}
	if len(failures) > 0 {
		for _, f := range failures {
			fmt.Fprintln(out, "FAIL:", f)
		}
		return 1
	}
	mode := "median"
	if compare != nil {
		mode = "benchstat-significant"
	}
	fmt.Fprintf(out, "PASS: %d benchmarks compared (%s), none regressed over 20%% ns/op, %d zero-alloc paths clean\n",
		len(base), mode, len(zero))
	return 0
}

func lines(path string, each func(string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		each(strings.TrimSpace(strings.ToValidUTF8(sc.Text(), "\uFFFD")))
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return nil
}

// parse reads `go test -bench` output: benchmark name -> its ns/op and allocs/op samples.
func parse(path string) (map[string]*samples, error) {
	out := map[string]*samples{}
	var bad error
	err := lines(path, func(line string) {
		m := benchLine.FindStringSubmatch(line)
		if m == nil || bad != nil {
			return
		}
		ns, err := strconv.ParseFloat(m[3], 64)
		if err != nil {
			bad = fmt.Errorf("%s: bad ns/op %q in %q", path, m[3], line)
			return
		}
		e := out[m[1]]
		if e == nil {
			e = &samples{}
			out[m[1]] = e
		}
		e.ns = append(e.ns, ns)
		if m[5] != "" {
			a, err := strconv.ParseFloat(m[5], 64)
			if err != nil {
				bad = fmt.Errorf("%s: bad allocs/op %q in %q", path, m[5], line)
				return
			}
			e.allocs = append(e.allocs, a)
		}
	})
	if err != nil {
		return nil, err
	}
	return out, bad
}

// parseCompare reads benchstat's two-file output: BenchmarkName -> delta, from the sec/op section only.
func parseCompare(path string) (map[string]delta, error) {
	out := map[string]delta{}
	section := ""
	var bad error
	err := lines(path, func(line string) {
		if bad != nil {
			return
		}
		if strings.Contains(line, "vs base") {
			switch {
			case strings.Contains(line, "allocs/op"):
				section = "allocs"
				return
			case strings.Contains(line, "sec/op"):
				section = "sec"
				return
			case strings.Contains(line, "B/op"):
				section = "bop"
				return
			}
		}
		if section != "sec" {
			return
		}
		m := compareLine.FindStringSubmatch(line)
		if m == nil || m[1] == "geomean" {
			return
		}
		p, err := strconv.ParseFloat(m[3], 64)
		if err != nil {
			bad = fmt.Errorf("%s: bad p value %q in %q", path, m[3], line)
			return
		}
		d := delta{p: p}
		if m[2] != "~" {
			pct, err := strconv.ParseFloat(strings.TrimSuffix(m[2], "%"), 64)
			if err != nil {
				bad = fmt.Errorf("%s: bad delta %q in %q", path, m[2], line)
				return
			}
			d.pct, d.significant = pct, true
		}
		out["Benchmark"+m[1]] = d
	})
	if err != nil {
		return nil, err
	}
	return out, bad
}

func readZeroAlloc(path string) ([]string, error) {
	var names []string
	err := lines(path, func(line string) {
		name, _, _ := strings.Cut(line, "#")
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, name)
		}
	})
	return names, err
}

// median matches Python's statistics.median: the middle sample, or the mean of the two middle samples.
func median(xs []float64) float64 {
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for name := range m {
		k = append(k, name)
	}
	sort.Strings(k)
	return k
}
