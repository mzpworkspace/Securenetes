# 0004: Runtime, isolation, proof and patch-verification primitives

- Status: Proposed
- Decider: the founder

## Context

Most security products read cloud APIs and data stores, list what is wrong, and stop at a ticket or a policy
change. Securenetes is built for the opposite loop: **attack > defence > heal** on a mirror, then the same fix on the
real company, then live defence beside it (CLAUDE.md, "The core"). That loop needs four groups of primitives that a
read-only posture scanner never needs:

1. **Kernel and runtime enforcement**: see and stop an exploit where it executes (syscalls, files, sockets).
2. **Isolation for the mirror**: run a duplicate of the company, and real attacks against it, with no way out.
3. **Offensive proof**: produce the attack, not only a rule match: templates, fuzzing, adversary emulation.
4. **Zero-regression patching with signed evidence**: rewrite code or config, prove nothing else broke, sign it.

This ADR records what exists today for each group, what is missing, and how each missing part is added without
breaking the rules of the core: one static Go binary (`CGO_ENABLED=0`), adapters for every open tool (pinned digest,
licence allow-list, real recorded run, outcome heal|jail|plan), attacks only on the mirror, destructive responses
only with approval, honesty (anything not run says NOT RUN).

### What exists on main today (checked 2026-12-19, after PR 82)

| Group | Built | Partial | Missing |
|---|---|---|---|
| 1. Runtime | `internal/respond` writes KubeArmor (LSM) and Tetragon (eBPF) policies, NetworkPolicy, Coraza/SafeLine WAF rules, a quarantine and a respawn plan; `verify`/`respond --twin-context` has a real API server judge every policy (`tools/mirror-plane.sh`) | Policies are written but their **events are never read** (T11); quarantine covers Kubernetes pods only (N11) | Own kernel sensor (Later: T62–T66); Falco/Tracee event input; enforcement on a real cluster (T19, NOT RUN) |
| 2. Isolation | Kubernetes twin: real etcd + kube-apiserver, Pod Security "restricted", no kubelet; Docker mirror on `--internal` networks with an egress proxy and host:port allow-list (A1); host twins rebuilt on the same OS release, routers and an attacker per segment; AWS API twin (LocalStack 4.14.0, no network) | The mirror shares the host kernel: a container escape in a detonation reaches the machine that runs Securenetes | A kernel boundary per mirror (gVisor, Firecracker microVM); sandboxed hosted jobs (T10) |
| 3. Proof | nuclei (quick, DAST, full), semgrep, ZAP, sqlmap, dalfox, wapiti, nikto, katana, naabu, nmap-vuln and more through the adapter gate; canary-proven AI hunters; `prove` re-attacks after every heal; Go native fuzzing of Securenetes' own parsers in CI | `internal/purple` runs 7 harmless ATT&CK emulations (T54 seed); Metasploit appears only as an ATT&CK mapping in the intel catalogue | Coverage-guided fuzzing of the **customer's** services in the mirror; Caldera / Atomic Red Team campaigns; post-exploitation chains (N7) |
| 4. Patching | Heals for Kubernetes, hosts, AWS, CI/CD, dependencies (same-major bumps) and WAF virtual patches, each re-attacked on the mirror; Ed25519 signing (licences, SNC1 certificates, T03 envelopes in PR 79) | Health gate checks that the business flow still answers, not how fast | AST-level source patches for JS/PHP/Python/Go; latency and error-rate regression gate; a signed attestation per heal; cosign verification of images (T41) |

## Decision (proposed)

### 1. Runtime: consume enforcers first, own sensor later

1. **Tetragon, KubeArmor, Falco and Tracee are adapters**, both ways: Securenetes writes their policies (built for
   Tetragon and KubeArmor) and reads their event streams as input (T11). Falco and Tracee join as event sources
   under the A1 contract (Falco is already approved; Tracee is Apache-2.0 and goes through the same licence gate).
2. **Block-only containment runs automatically; anything destructive needs approval** (unchanged rule). The first
   policies to ship are the ones `internal/respond` already writes: kill on `setns`/`init_module`, block escape
   tools, raw sockets and package installs, audit shells and token reads.
3. **Securenetes does not load its own eBPF programs yet.** T62–T66 stay Later. They come back only when T11 reads
   real events from a real cluster (T19) and a measured gap remains that the enforcers cannot close. When that day
   comes the loader is `github.com/cilium/ebpf` (MIT, pure Go, keeps `CGO_ENABLED=0`, `bpf2go` for the C programs),
   which is a new dependency and needs the founder's written yes plus the language ADR (T61).

### 2. Isolation: four mirror tiers, the strongest the machine allows

| Tier | Boundary | Used for | Status |
|---|---|---|---|
| 0 | API-server twin (no kubelet, nothing runs) | judging manifests, policies and heals | Built |
| 1 | Docker container on an `--internal` network, egress proxy | databases, web apps, adapters | Built |
| 2 | Same container under **gVisor** (`docker run --runtime=runsc`) | any detonation or untrusted attack tool | NOT BUILT |
| 3 | **Firecracker microVM** (own guest kernel, KVM) | host twins, kernel-level exploits, malware detonation | NOT BUILT |

1. Securenetes detects what the machine offers (`/dev/kvm`, a `runsc` runtime in `docker info`) and runs each job in
   the **strongest tier available**, never silently weaker than the job requires: a job that needs tier 3 on a
   machine without KVM is refused with the reason, not run in a container.
2. Tier 2 needs no new Go dependency: it is one Docker flag and a check in the adapter runner. gVisor is
   Apache-2.0.
3. Tier 3 drives Firecracker (Apache-2.0) through its HTTP API on a Unix socket with the standard library: no new
   Go dependency. The guest has **no network interface by default**, a read-only root filesystem, a jailer with an
   unprivileged uid/gid, and token-bucket disk and network limits. Images are pinned by digest like adapters.
   QEMU/KVM is the fallback for guests Firecracker cannot boot (other kernels, Windows twins for T23).
4. The mirror's existing rule is unchanged: any context with "prod" is refused, at every tier.

### 3. Proof: generate the attack, then prove it

1. **Fuzzing of the customer's services runs in the mirror, through adapters**: AFL++ (Apache-2.0) and honggfuzz
   (Apache-2.0) for native code, libFuzzer harnesses where the project already has them, Go native fuzzing for Go
   modules. A crash counts as a finding only when it reproduces on a fresh mirror with the saved input (the same
   "proof or it does not count" rule as the canary). Every crash ends in heal, jail or plan.
2. **Adversary emulation**: Atomic Red Team (MIT) and MITRE Caldera (Apache-2.0) campaigns in the mirror (T54),
   mapped to the ATT&CK techniques the intel layer already holds, so each campaign step has its heal layers.
   Metasploit Framework (BSD-3-Clause) may run exploit modules against tier 2 or tier 3 mirrors only. Sliver is
   GPL-3.0: it runs only as a separate container, never linked, and only after the licence allow-list accepts it.
3. Nuclei and Semgrep stay as they are (built) and keep growing through packs, not code.

### 4. Patching: rewrite, prove no regression, sign

1. **Source patches by syntax tree, through adapters**: ast-grep (MIT, built on tree-sitter) and Semgrep autofix for
   JS/TS/PHP/Python, Coccinelle (GPL-2.0, separate container) for C, and Go's own `go/ast` for Go. tree-sitter is
   never linked into the binary: its Go bindings need cgo (see T37).
2. **Zero-regression gate on the mirror**: before and after every heal the mirror measures the business flows
   (latency p50/p95, error rate, throughput) through each service's own Prometheus endpoint or an OpenTelemetry
   collector in the mirror. A heal that closes the hole but makes a flow slower than a stated bound, or adds
   errors, does not ship. Securenetes exports its own metrics in Prometheus format (M1); it parses scrapes with the
   standard library.
3. **Every heal carries a signed attestation**: what was found, the proof, the patch digest, the three gate results
   (attack, re-attack, health and regression), signed with the T03 server key (Ed25519, already built). The Mirror
   Proof Certificate (`certify`) is built from these attestations. Container image signatures are verified with
   cosign (Apache-2.0) as an adapter (T41); Sigstore keyless signing of Securenetes' own heal bundles is a later
   option, not part of this decision.

## Consequences

- Every primitive above is an adapter or a standard-library call: the binary stays one static Go file with no new
  dependency, except the future eBPF loader, which needs its own yes.
- The mirror gains a real kernel boundary (tiers 2 and 3), which is what makes running real exploits and fuzzers
  against a duplicate of a customer safe enough to automate.
- Heals become measurable (regression gate) and auditable (signed attestations), which the certificate and an
  enterprise buyer both need.
- Harder: tier 3 needs KVM, which GitHub's standard runners do not always expose; CI must prove tier 3 on a runner
  with `/dev/kvm` or say NOT RUN for it. Fuzzing and emulation are slow: they run in `deep` and `ultra` modes, not
  `normal`.
- New tasks this ADR asks for (IDs continue the N series; each needs its own PR with a real recorded run):
  - **N13 Mirror tiers 2 and 3**: tier detection, gVisor runtime, Firecracker driver, refusal when a tier is missing.
  - **N14 Fuzzing in the mirror**: AFL++, honggfuzz, Go fuzz adapters, crash reproduction gate, outcome mapping.
  - **N15 Zero-regression heal gate and heal attestations**: flow metrics before and after, signed attestation per
    heal, `certify` built on them.
- Existing tasks this ADR feeds: T11 (events in), N11 (jail beyond pods), T54 (Caldera, Atomic Red Team), T37
  (ast-grep, Coccinelle), T41 (cosign), M1 (Prometheus export), T10 (gVisor for hosted jobs), T61–T66 (stay Later).
- NOT RUN: none of the missing primitives exists in code yet. Licences above are as each project states them on
  2026-12-19 and must be re-read from the pinned tag when each adapter lands.

## Alternatives considered

- **Write our own kernel sensor now.** Rejected for now: Tetragon and KubeArmor already enforce in the kernel, our
  policies for them exist and are judged on the twin, and an own sensor means kernel-version matrices, root, and a
  new dependency before a single event has been read from a real cluster.
- **Containers only for the mirror.** Rejected: a container shares the host kernel, and real exploits, fuzzers and
  malware detonation are exactly the jobs that try to escape it.
- **Link tree-sitter, libbpf or QEMU libraries into the binary.** Rejected: each needs cgo and breaks the static
  binary; the same tools run as pinned adapters with no loss.
- **Verify heals only by re-attacking.** Rejected: a heal can close the hole and still break or slow the business;
  the regression gate catches that before the real company sees it.
