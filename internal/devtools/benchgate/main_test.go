package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func gate(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errw bytes.Buffer
	rc := run(args, &out, &errw)
	return rc, out.String() + errw.String()
}

const base = `goos: linux
BenchmarkA-2   	 1000	  100.0 ns/op	  0 B/op	 0 allocs/op
BenchmarkA-2   	 1000	  110.0 ns/op	  0 B/op	 0 allocs/op
BenchmarkB-2   	 500	  2000 ns/op	  64 B/op	 2 allocs/op
BenchmarkC-2   	 500	  50 ns/op
PASS
`

func TestMedianRule(t *testing.T) {
	b := write(t, "base.txt", base)
	ok := write(t, "ok.txt", "BenchmarkA-2 1000 125.0 ns/op\nBenchmarkB-2 1 2000 ns/op\nBenchmarkC-2 1 50 ns/op\n")
	if rc, out := gate(t, b, ok); rc != 0 || !strings.Contains(out, "PASS: 3 benchmarks compared (median)") {
		t.Fatalf("+19%% over the base median 105 must pass: rc=%d %s", rc, out)
	}
	slow := write(t, "slow.txt", "BenchmarkA-2 1000 127.0 ns/op\nBenchmarkB-2 1 2000 ns/op\nBenchmarkC-2 1 50 ns/op\n")
	rc, out := gate(t, b, slow)
	if rc != 1 || !strings.Contains(out, "FAIL: BenchmarkA: ns/op regressed 21.0% (base 105 -> head 127, gate +20%)") {
		t.Fatalf("+21%% must fail with the exact line: rc=%d %s", rc, out)
	}
}

func TestMissingAndNew(t *testing.T) {
	b := write(t, "base.txt", base)
	h := write(t, "head.txt", "BenchmarkA-2 1 100 ns/op\nBenchmarkB-2 1 2000 ns/op\nBenchmarkNew-2 1 9 ns/op\n")
	rc, out := gate(t, b, h)
	if rc != 1 || !strings.Contains(out, "FAIL: BenchmarkC: present in base run, missing in head run") ||
		!strings.Contains(out, "new benchmark (not gated): BenchmarkNew") {
		t.Fatalf("rc=%d %s", rc, out)
	}
}

func TestZeroAlloc(t *testing.T) {
	b := write(t, "base.txt", base)
	z := write(t, "zero.txt", "BenchmarkA # hot path\n# comment\n\nBenchmarkB\nBenchmarkC\nBenchmarkX\n")
	h := write(t, "head.txt", "BenchmarkA-2 1 100 ns/op 0 B/op 0 allocs/op\nBenchmarkB-2 1 2000 ns/op 64 B/op 1 allocs/op\nBenchmarkC-2 1 50 ns/op\n")
	rc, out := gate(t, b, h, z)
	for _, want := range []string{
		"FAIL: BenchmarkB: zero-alloc path now allocates (1 allocs/op)",
		"FAIL: BenchmarkC: zero-alloc benchmark ran without -benchmem, allocations unverifiable",
		"FAIL: BenchmarkX: zero-alloc benchmark missing from head run",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if rc != 1 || strings.Contains(out, "BenchmarkA: zero-alloc") {
		t.Fatalf("rc=%d %s", rc, out)
	}
}

const compare = `       │ bench-base.txt │           bench-head.txt            │
       │     sec/op     │    sec/op     vs base               │
A-2        105.0n ± 5%   130.5n ± 1%  +24.29% (p=0.090 n=6)
B-2        2.000µ ± 0%   2.100µ ± 0%        ~ (p=0.180 n=6)
C-2        50n ± 5%   70n ± 1%  +40.00% (p=0.001 n=6)
geomean    458.3n        523.5n       +14.2%
       │      B/op      │   B/op    vs base   │
C-2          0.0 ± 0%     9.0 ± 0%  +900.00% (p=0.001 n=6)
`

func TestBenchstatSignificance(t *testing.T) {
	b := write(t, "base.txt", base)
	h := write(t, "head.txt", "BenchmarkA-2 1 200 ns/op\nBenchmarkB-2 1 9000 ns/op\nBenchmarkC-2 1 70 ns/op\n")
	c := write(t, "cmp.txt", compare)
	rc, out := gate(t, b, h, write(t, "z.txt", ""), c)
	if rc != 1 || !strings.Contains(out, "FAIL: BenchmarkC: ns/op regressed 40.0% with benchstat p=0.001") {
		t.Fatalf("significant +40%% must fail: rc=%d %s", rc, out)
	}
	if strings.Contains(out, "BenchmarkA:") || strings.Contains(out, "BenchmarkB:") {
		t.Fatalf("p=0.09 and ~ are noise, never a failure, even when the median rule would fail: %s", out)
	}
}

func TestEmptyCompareFallsBackToMedian(t *testing.T) {
	b := write(t, "base.txt", base)
	h := write(t, "head.txt", "BenchmarkA-2 1 200 ns/op\nBenchmarkB-2 1 2000 ns/op\nBenchmarkC-2 1 50 ns/op\n")
	rc, out := gate(t, b, h, write(t, "z.txt", ""), write(t, "cmp.txt", "no rows here\n"))
	if rc != 1 || !strings.Contains(out, "FAIL: BenchmarkA: ns/op regressed") {
		t.Fatalf("rc=%d %s", rc, out)
	}
}

func TestBaselineAndEmptyHead(t *testing.T) {
	empty := write(t, "empty.txt", "")
	h := write(t, "head.txt", "BenchmarkA-2 1 200 ns/op\n")
	if rc, out := gate(t, empty, h); rc != 0 || !strings.Contains(out, "baseline established: base run had no benchmarks, head run has 1") {
		t.Fatalf("rc=%d %s", rc, out)
	}
	if rc, out := gate(t, write(t, "base.txt", base), empty); rc != 1 || !strings.Contains(out, "FAIL: head bench output missing or empty") {
		t.Fatalf("rc=%d %s", rc, out)
	}
}

func TestUsageAndReadErrors(t *testing.T) {
	if rc, _ := gate(t, "one"); rc != 2 {
		t.Fatalf("one argument: rc=%d", rc)
	}
	if rc, _ := gate(t, "a", "b", "c", "d", "e"); rc != 2 {
		t.Fatalf("five arguments: rc=%d", rc)
	}
	if rc, out := gate(t, filepath.Join(t.TempDir(), "nope"), "x"); rc != 2 || !strings.Contains(out, "benchgate:") {
		t.Fatalf("missing file: rc=%d %s", rc, out)
	}
}

func TestMedian(t *testing.T) {
	for _, c := range []struct {
		in   []float64
		want float64
	}{{[]float64{3}, 3}, {[]float64{4, 1, 2}, 2}, {[]float64{100, 110}, 105}, {[]float64{9, 1, 5, 3}, 4}} {
		if got := median(c.in); got != c.want {
			t.Errorf("median(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}
