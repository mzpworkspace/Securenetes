# 0005: The right language for each job (the binary stays Go)

- Status: Accepted (2026-12-19)
- Decider: the founder

## Context

Until now the house rule was "Go only" (CLAUDE.md, ARCHITECTURE.md). It kept the product as one static binary that
installs anywhere, and it pushed every open tool into an adapter. But "Go only" also blocked the language that is
plainly best for some jobs: C for eBPF programs, Rust for memory-safe sandbox drivers, Ruby for Metasploit
modules, TypeScript for a browser extension, the SIEM's own query language for SIEM content.

The founder decided on 2026-12-19: **Python, Ruby, Go, Rust and others are all allowed, and the securenetes binary
stays Go.** He also set the rule for choosing: never pick a language because an agent knows it best (an AI model
writes Python most easily); pick the one that is strongest *for that job*, and say why.

## Decision

1. **The product binary is Go**: `cmd/securenetes`, and every package it links, is Go with `CGO_ENABLED=0`,
   one static file. Nothing written in another language is linked into it. The Enterprise binary follows the same
   rule (it imports the core as a Go module).
2. **Everything around the binary uses the best language for its job**, chosen from the table below. A job that is
   not in the table picks by the same three questions, in this order:
   1. **What does the platform or ecosystem require?** (the kernel verifier wants restricted C; Metasploit modules
      are Ruby; a SIEM reads its own query language)
   2. **What is safest for the risk?** (memory-unsafe code never handles untrusted input when a memory-safe option
      exists; Rust over C for new low-level code outside the kernel)
   3. **What fits how it runs?** (a CI gate in this repository is Go, so it shares the toolchain, the tests and the
      reviewers; a tool that runs in a container can be anything)
3. **Never by habit.** A PR that adds a language writes one line on why that language wins for that job, against
   the table. "It was quicker to write" is not a reason.
4. **Other languages run beside the binary, never inside it**: as an adapter in a pinned container, a separate
   sidecar binary called over a pipe, socket or HTTP, a kernel program loaded from Go, a WebAssembly module, or a
   separate repository.

### The best language for each job

| Job | Language | Why it wins here |
|---|---|---|
| The product binary: CLI, plane, API, gate, mirror orchestration, heals, billing | **Go** | one static binary on every OS and CPU, strong concurrency, fast builds, one toolchain |
| CI gates and dev tools in this repository (`internal/devtools/`) | **Go** | same toolchain, typed, unit-tested next to the code they guard |
| Small CI glue (under ~50 lines, no logic worth testing) | **POSIX shell** | already on every runner; anything larger becomes Go |
| eBPF kernel programs (ADR 0004 §1, Later) | **C** (restricted, clang to BPF) | what the verifier, libbpf and `bpf2go` are built around; loaded from Go with `cilium/ebpf` |
| MicroVM and sandbox drivers, untrusted-input parsers that need native speed (ADR 0004 §2) | **Rust** | memory safety without a garbage collector; Firecracker itself is Rust; built as a separate binary |
| Fuzz harnesses (ADR 0004 §3) | **the target's language** | libFuzzer/AFL++ harnesses in C/C++, `go test -fuzz` for Go, `cargo fuzz` for Rust |
| Exploit and emulation modules | **Ruby** for Metasploit, **Python** for Caldera abilities and Impacket-based steps | each framework's own language; they run in containers on the mirror only |
| Machine learning: model training, evaluation, classifiers | **Python** | PyTorch, scikit-learn and the evaluation ecosystem live there; runs as a service or offline job, never in the binary |
| Data-class recognisers shared by the core and the browser guard (T72) | **Go, compiled to WebAssembly for the guard** | one implementation, so the dashboard and the guard always agree; decided finally in the guard's ADR |
| Browser extension shell (securenetes-guard) | **TypeScript** | the browser's platform language; Manifest V3 |
| Dashboard and website front end (embedded in the binary) | **TypeScript / JavaScript, HTML, CSS** | runs in the browser; built to static files the Go binary embeds |
| Kubernetes admission and policy rules | **YAML** (Kyverno), **Rego** (Gatekeeper/OPA) | what each engine reads |
| Code-fix rules (ADR 0004 §4) | **Semgrep / ast-grep YAML**, **Coccinelle SmPL** for C, **Go `go/ast`** for Go | each tool's own rule language |
| SIEM content (securenetes-siem) | **KQL** (Sentinel), **SPL** (Splunk), **EQL / ES\|QL** (Elastic) | each SIEM's query language |
| Packs: tools, techniques, heals, adapters | **YAML** | data, not code: the core's gate validates it |
| Adapters (open-source scanners and attack tools) | **whatever the tool is written in** | it runs in its own pinned container; the core reads its output |
| A measured hotspot Go cannot meet (with benchmark proof) | **Rust sidecar binary** | keeps the main binary static; never cgo |

## Consequences

- The binary keeps every property users rely on: one file, no runtime to install, `CGO_ENABLED=0`, cross-compiled.
- Each new language brings its own CI: a Rust sidecar needs `cargo clippy` with `-D warnings` and `cargo test`; C
  for eBPF needs the verifier test on the kernel matrix; Python needs a pinned lock file and `ruff`; TypeScript
  needs `tsc --strict`. The language comes with its gate in the same PR, or it does not land.
- The old Python engine stays deleted: it was replaced at parity (3,719 findings, golden files), and its job
  (the product) is Go's job in the table. The Go ports of `benchgate` and `staticgate` (PR 83) stay, because a CI
  gate in this repository is Go's job too.
- T61 (language ADR, Later) is replaced by this ADR for the language rule; the eBPF toolchain itself still waits
  for ADR 0004 §1's conditions.
- NOT RUN: no code in a language other than Go, shell, YAML and the embedded front end exists in this repository yet.

## Alternatives considered

- **Keep "Go only".** Rejected by the founder: it forced the wrong tool on jobs whose platform demands another
  language, and pushed good work out of reach.
- **Allow any language inside the binary (cgo, embedded interpreters).** Rejected: it breaks the static binary and
  the one-command install, which is a core promise.
- **Let each author pick freely.** Rejected: languages would follow habit (most often Python, which AI models write
  most easily) rather than the job; the table and the three questions make the choice reviewable.
