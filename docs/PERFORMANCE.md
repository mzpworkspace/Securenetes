# Performance: benchmarks, fuzz targets, and the regression gate

Securenetes makes no speed claim without a benchmark behind it (benchstat before/after). This page is the
measurement baseline: what is measured, how to run it, how to read it, and the numbers first measured when the
benchmarks landed (W0).

## What is measured

Benchmarks live next to the code (`internal/scanners/bench_test.go`, `internal/rules/bench_test.go`,
`internal/graph/bench_test.go`, `internal/live/bench_test.go`) and run **offline on committed fixtures only** —
no Docker, no network. Scanner-parse benchmarks read the fixtures in `testdata/bench/` (2,000-result SARIF
reports for trivy, grype and semgrep shapes; 2,000 nuclei JSON lines; a ZAP report with 200 alerts × 10
instances). The 10,000-object cluster benchmarks build their docs deterministically in setup, before the timer
starts. Correlation runs over 20,000 generated findings; the live-hub benchmark publishes to the maximum
200 subscribers.

| Benchmark | Path measured |
|---|---|
| `BenchmarkParseTrivySARIF` | SARIF parse (trivy-shaped fixture) |
| `BenchmarkParseGrypeSARIF` | SARIF parse (grype-shaped fixture) |
| `BenchmarkParseSemgrepSARIF` | SARIF parse (semgrep-shaped fixture) |
| `BenchmarkParseNuclei` | nuclei JSONL parse |
| `BenchmarkParseZAP` | ZAP JSON parse |
| `BenchmarkCorrelate20000` | finding correlation over 20,000 findings |
| `BenchmarkRuleScanExamples` | rule evaluation over `examples/vulnerable` |
| `BenchmarkRuleScanGenerated10k` | rule evaluation over a generated 10,000-object cluster |
| `BenchmarkGraphBuild10k` | attack-graph build over a generated ~10,000-object cluster |
| `BenchmarkChokePoints10k` | choke points (min cut) over the same cluster |
| `BenchmarkLivePublish200Subscribers` | live hub publish with 200 subscribers |

Fuzz targets cover every parser that reads untrusted bytes: each scanner output parser (SARIF, nuclei, ZAP,
wapiti, nikto, sqlmap, nmap, swarm, and the YAML field-map reader for any other JSON report), the crawler's
request reader, the AI claim parser and tool-input handling in `internal/agent`, the GitHub webhook signature and
body parsers in `internal/api`, the SSE `Last-Event-ID` parser in `internal/billing`, and the host and AWS
snapshot readers. Seed corpora are committed in `<package>/testdata/fuzz/<Target>/` (next to the test, the only
place Go reads them) and inline via `f.Add`; `go test` runs the seeds as unit tests. A fuzz target must never
panic, must stay inside the parser's size caps, and anything it cannot parse is an error (fail closed).

## How to run

```sh
# Benchmarks (all, with allocations — the same flags CI uses):
go test -run '^$' -bench . -benchmem -benchtime 1s -count 6 \
  ./internal/scanners/ ./internal/rules/ ./internal/graph/ ./internal/live/

# One benchmark, more samples for a stable median:
go test -run '^$' -bench BenchmarkParseSARIF -benchmem -benchtime 10x -count 10 ./internal/scanners/

# Compare two runs with benchstat (base first, head second):
go run golang.org/x/perf/cmd/benchstat@latest old.txt new.txt

# The regression gate CI enforces (also runnable locally):
go run golang.org/x/perf/cmd/benchstat@latest old.txt new.txt > compare.txt
go run ./internal/devtools/benchgate old.txt new.txt tools/zeroalloc.txt compare.txt

# Fuzz one target (30s here; CI runs 30s on PRs and 10m nightly):
go test ./internal/scanners/ -run '^$' -fuzz '^FuzzParseSARIF$' -fuzztime 30s
```

## How to read benchstat output

benchstat prints, per benchmark, the **median** across your `-count` samples with a `±` range (the spread of the
samples), for `sec/op`, `B/op` and `allocs/op`. When you pass two files it adds a delta column: `+15.00%` means
the head run is 15% slower (or bigger) than the base, and the right-hand column is a p-value — only trust a
delta when p is small (< 0.05). A wide `±` range means the machine was noisy or the sample count is small:
raise `-count` before believing a small delta. The `geomean` row summarises a package logarithmically, so one
huge benchmark cannot hide behind many small ones.

The CI gate (`internal/devtools/benchgate`, in `.github/workflows/benchmarks.yml`) **fails when any benchmark regresses
more than 20% in ns/op with benchstat significance (p < 0.05)**, when a base benchmark disappears, or when a
benchmark listed in `tools/zeroalloc.txt` allocates at all. The significance clause matters: on shared runners a
median can swing over 20% on a microsecond benchmark from noise alone (benchstat prints `~` for it), and a gate
that fails on noise trains everyone to ignore it. That list is empty today; a path joins it when its code is
marked `// zero-alloc` (M4 introduces the first markers).

## First baseline (measured 2026-12-19)

Machine: Akamai Cloud VM, AMD EPYC 7713 (8 vCPU allocated), 16 GB RAM, Linux amd64, Go 1.24.7.
Command: `go test -run '^$' -bench . -benchmem -benchtime 3x -count 6` over the four benchmark packages;
figures are benchstat medians from that run (the `±` spread benchstat reported).

| Benchmark | sec/op | B/op | allocs/op |
|---|---|---|---|
| ParseTrivySARIF (2,000 results) | 60.12m ± 63% | 7.273 MiB | 142.2k |
| ParseGrypeSARIF (2,000 results) | 53.79m ± 12% | 5.587 MiB | 138.2k |
| ParseSemgrepSARIF (2,000 results) | 62.16m ± 14% | 8.598 MiB | 148.2k |
| ParseNuclei (2,000 lines) | 22.95m ± 20% | 5.731 MiB | 97.48k |
| ParseZAP (200 alerts × 10 instances) | 3.702m ± 84% | 684.8 KiB | 13.63k |
| Correlate20000 (20,000 findings) | 39.33m ± 21% | 18.40 MiB | 130.1k |
| RuleScanExamples | 502.5µ ± 75% | 155.6 KiB | 1.574k |
| RuleScanGenerated10k | 739.9m ± 40% | 227.0 MiB | 1.757M |
| GraphBuild10k | 1.231s ± 1% | 22.46 MiB | 480.5k |
| ChokePoints10k | 297.3m ± 2% | 129.3 MiB | 966.7k |
| LivePublish200Subscribers | 10.96µ ± 16% | 96 B | 1 |

Reading notes, honestly: the very small benchmarks (RuleScanExamples, ParseZAP) show wide spreads at
`-benchtime 3x -count 6` because a handful of iterations is dominated by first-run effects — raise `-count`
before optimising them. The two 10k-object paths are the expensive ones by design (every service is matched
against every workload when the graph is built; every rule walks every document), and they are the first
targets for the performance programme (M4) if real-cluster numbers say they matter.

CI runs `-benchtime 1s -count 6` (changed from `3x` after two false positives: a +21.6% median swing on the
~10µs live-publish benchmark and a +20.0% `p=0.026` swing on RuleScanExamples, both pure runner noise at
3 iterations per sample). Duration-based benchtime gives microsecond benchmarks thousands of iterations per
sample, which is what makes the gate's percentages meaningful. The baseline table above was measured at `3x`;
its medians are the same quantities, just noisier for the smallest benchmarks.

CI interleaves the two sides: six rounds of `-count 1`, head then base in each round, so drift on the runner
during the job falls on both sides instead of one. Before this, all six head runs came first and all six base
runs after; on main `5cd8e15` that order alone gave GraphBuild10k +76% (`p=0.002`) although the `internal/graph`
test binary was byte-identical on both sides.
