# Securenetes: read this first

This file is the standing brief from the founder (Mhdali Palsaniya). Every change must follow it.
Do not ask him to repeat these points.

## What Securenetes is

- A cyber-security intelligence product for the **whole world's infrastructure**, not only Kubernetes: startups up
  to large infra companies, Kubernetes, CI/CD, code and dependencies (JS, PHP, Python), databases, containers, cloud,
  Windows / Active Directory, Linux and Windows hosts, email and people, physical, IoT.
- Loop: **attack > defence > heal**. Find the hole, prove it, heal it with a tested fix, lock it so it
  never comes back. On every new code or config change it re-checks and fixes automatically.

## Two jobs, always both

- **Bind the holes:** find every hole in the customer's infra, heal it with a tested fix, lock it.
- **Fight back live:** while an attack is happening, Securenetes fights it at runtime, not only
  reports it: WAF (Coraza/SafeLine) on the edge, RASP in the app, eBPF enforcement and quarantine
  (Tetragon/KubeArmor), moving-target defence, live patching (kpatch/Copacetic), respawning a
  compromised workload from a clean image (MicroVM/pod), and evidence capture (Velociraptor).
  Destructive responses need approval; containment that only blocks can run automatically.
- The goal is the world's most capable form of this product. Never settle for an MVP version.

## The core (never change this shape)

1. **One core, many packs, one plugin.** All packs (startup to infra) ship inside one plugin.
   When it is switched on it **auto-switches**: it detects what kind of infra and business this is
   (`securenetes auto <path>`, `internal/pack`) and turns on the packs that fit.
   Wherever it is placed, it must fit there and perform without manual setup.
   The core is the skeleton (this shape), not a feature; packs are the features it switches on. Beside it, never
   mixed in: the **MCP group** (`internal/mcp`, `mcp/`) only relays what the core says to AI agents (Claude, Cursor,
   Gemini, others); it is the open door, Free and limited (no plan, no licence through MCP), no logic of its own,
   never applies; `boundary_test.go` keeps them apart.
2. **Map the company -> build a mirror (duplicate) -> test attack and heal in the mirror -> apply the
   same fix to the real company -> lock it.** Never test attacks on the real/prod system; the mirror
   refuses any context with "prod".
   The founder's rule, in his words: the mirror always sits in the middle. Attacks only ever hit the
   duplicate (same to same, down to the small details), never the live network. After the attack, the
   heal fills the holes in the original, and Securenetes stays active beside the original to keep
   confidentiality, integrity and availability, defending and fighting back.
3. **Intelligence layer**: every red-team tool (A-poc/RedTeam-Tools, 133 tools) maps to ATT&CK
   techniques, and every technique has heal layers (close -> lock -> contain -> shield -> detect ->
   respond). New tools or techniques must keep this true; tests enforce it.
4. **Knowledge grows every day, many tools at once.** New packs (`internal/intel/catalog/*.yaml` or `$SECURENETES_CATALOG`)
   add attack tools, techniques and heal tools with no code change; a pack is refused if any tool or technique would be
   left without a heal plan (and a prevent layer). `securenetes intel --tool A B C ...`: one heal plan against them all.
   CISA KEV + FIRST EPSS (`internal/exploited`, refreshed daily) mark every CVE finding; exploited ones go first.
5. **Honesty**: a domain Securenetes cannot read yet is shown as "collector needed" with its heal plan, never covered.
6. Every message to the user leads with **SOLUTION:** first.

## What really runs today (tested on real systems, in CI on every PR)

- **`securenetes on <path>`: the core in one switch** (one Go binary, full loop incl. the real mirror): analyze ->
  select packs -> scan -> heal (to a copy) -> defend -> mirror (API-server twin + Docker attack/heal) -> lock -> apply
  (`--apply`, only after the mirror passed). Free runs it once; `guard on <path>` (a plan's) fits the guard: CI check,
  lock, live defence + gate with `--apply --context` (real cluster NOT RUN yet). Locked stages name `plans.PayURL`.
- `securenetes prove`: real containers duplicate the company's databases and web apps on an isolated Docker network;
  attack -> heal -> re-attack -> health. A heal ships only when all three gates pass.
- Linux hosts and their network: `collect host` reads a host read-only (no hashes or keys; addresses, sockets, flows,
  firewall). `prove DIR` rebuilds each host on the same OS release and the network (same subnets, a router, an
  attacker per segment), attacks, runs the real heal scripts inside, attacks again, checks health and business flows
  (`internal/host`, `prove/host.go`, `network.go`; CI: Ubuntu, Debian, Amazon Linux, Rocky, Alpine). Live hosts change
  only with `--apply`; routers between segments are not read; a heal may change only what it declares.
- AWS (`internal/aws`, `prove/aws.go`): `collect aws` reads an account read-only (no secrets), 17 rules; `prove` rebuilds
  it in an AWS API twin (LocalStack 4.14.0, no network), runs the real heal script (AWS CLI), reads it back with the same
  collector, integrity gate. Config-level proof; live account NOT RUN yet. Not yet: GCP, Azure, AD, Windows hosts.
- `normal|deep|ultra PATH` (`on --mode`, 15m/1h/6h): mirror-only scanners, crawl rounds, canary proof, WAF heal re-attacked.
- AI hunters (`hunt`, `on`; `pkg/agent`, Securenetes AI) and outside agents (Pentest-Swarm, `scanners/agent.go`):
  mirror only, model-only egress; a claim counts only if the canary shows; heal, re-attack, model-free replay. Live NOT RUN.
- `verify`/`respond --twin-context sn-mirror`: a real API server (`tools/mirror-plane.sh`, Pod Security "restricted",
  Tetragon/KubeArmor CRDs) judges every fix and runtime policy; `respond` also quarantines, WAFs and plans respawns.
  Anything not yet tested on a real system must say so; never claim it works.

## Plans

- **Right now Securenetes is free for everyone** (`plans.OpenAccess = true`, the founder's decision, Dec 2026, until
  it is well known): Free has every feature and no limits, nothing is sold (/pay gives a free key or sign-in by
  email; checkout and UPI answer 410), the team and the certificate need no payment. Securenetes AI stays at
  Free's budget (0): the AI hunters run on the AI the user connects. MCP stays Free **and limited**
  (`license.Limited`). The plans below stay in the code, unsold; switching `OpenAccess` off brings them back.
- **Open core: this repository is Apache-2.0; Securenetes Enterprise is private** (the founder's decision, Dec 19
  2026; `docs/adr/0001-open-core.md`). This public repository is the open core under the Apache License 2.0 (LICENSE,
  NOTICE); v0.1.0 and v0.1.1 stay AGPL-3.0. The commercial edition lives in the private repository
  `Ideolect/securenetes-enterprise`, builds on this core as a Go module, and is never copied here. This repository
  never imports private code, and it must keep working fully on its own. Contributions come in under Apache-2.0,
  with a licence to the owner for the commercial edition (CLA.md). Securenetes is no longer described as
  non-profit. Which features belong to the open core and which to Enterprise is decided per feature in an ADR.

- Free = the whole loop once on the company's machine (holes in detail, heal, mirror proof, apply, report); never metered.
- Starter ₹4,999 / Pro ₹10,999 / Enterprise ₹29,999 per month; yearly is always 20% off 12 months. A plan keeps
  Securenetes on guard inside the company while it pays: lock, gate (pehra), live defence and fight-back for
  availability, integrity, consistency, AI hunters, certificate. Plans differ only in limits (`plans/plans.go`); never
  name or compare other companies. Prices include 18% GST: each payment a GST invoice, a refund a credit note (Enterprise `internal/server/invoice.go`).
- Comeback offer (Enterprise `internal/server/offer.go`): a company that left unpaid and came back gets 50% off its first month
  (₹2,499 / ₹5,499 / ₹14,999) for 48 hours, never an existing customer. Paid-plan gift: **Mirror Proof Certificate**
  (`certify`: every heal proven on the mirror, signed SNC1, public `/c/<id>`, `certificate verify`; tests ran company-side).
- Prepaid company key (Enterprise `internal/server/keys.go`): anyone gets a Free `snk_` key on /pay (one per email); paying adds
  exactly the days bought (30 / 365) to the same key, renewing stacks, a plan change carries the paid time at the new
  price; after the days + grace it fails closed to Free. `license login` keeps it; CI: SECURENETES_API_KEY. Team dashboard
  `/app` (Enterprise `internal/server/team.go`, core `pkg/dash`) fed by `report --push` (findings + graph only); seats/history by plan. Launch
  (`SN_LAUNCH_UNTIL`): every sign-up in the window gets Pro free for 30 days, no card, $5 AI, no grace, then Free.
- Sharing (`securenetes-enterprise referral`): when a shared company joins the sharer gets +50% capacity for its period, when it buys
  any plan +15 days (once each); a self sign-up joins at its first payment; the shared gets nothing. (While
  OpenAccess is on, nothing is sold, so there is nothing to share yet.)

## Working rules

- **The binary is Go; around it, the best language for each job** (founder, 2026-12-19; `docs/adr/0005-language-per-job.md`).
  One plugin = one static Go binary (`cmd/`, `internal/`, `go.mod`, `CGO_ENABLED=0`; `ARCHITECTURE.md`): nothing in
  another language is linked into it. Python, Ruby, Rust, C, TypeScript and others are allowed beside it (adapters,
  sidecars, eBPF, the guard, ML, SIEM content), chosen from ADR 0005's table, never by habit (not Python just because an
  AI writes it easily); each new language lands with its own CI gate. The old Python engine stays deleted (ported at
  parity: 3,719 findings, golden files). Every domain is a pack
  (`internal/pack`); gate, control-plane API and the Action's PR comment are the same binary. The hosted server (key server, website,
  payments, GST invoices, team dashboard, AI gateway) is the Enterprise edition's (`securenetes-enterprise`, ADR 0003);
  the core is its client and must never import it. `pkg/` is the public surface it builds on.
- Reply to the founder in Hinglish (short in chat, never short in the work). Product depth comes before the trademark. Auto-fix only when safe (e.g. same-major dependency bumps); destructive actions need approval.
- Run `gofmt -l cmd internal pkg` (must be empty), `go vet ./...` and `go test ./...` before every push; CI must be
  green. Real mirror: `tools/mirror-plane.sh start` then `SN_MIRROR_CONTEXT=sn-mirror SN_DOCKER_MIRROR=1 go test ./...`.

## Decisions and repositories

- Architecture decisions live in `docs/adr/` (process and index in `docs/adr/README.md`). Read the accepted ADRs
  before a change they touch; a change that needs a new decision starts with a new ADR.
- The repository map and how repositories connect: `docs/REPOS.md`.
