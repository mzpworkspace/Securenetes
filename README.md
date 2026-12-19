<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
  <img alt="Securenetes — Every risk proven. Every fix verified. Then enforced." src="docs/assets/banner-light.svg" width="100%">
</picture>

<br>

[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-5fd0b4?style=for-the-badge&labelColor=07090a)](LICENSE)
[![Open-source core · free](https://img.shields.io/badge/open--source_core-free-5fd0b4?style=for-the-badge&labelColor=07090a)](#-free-for-everyone)
[![Go 1.27](https://img.shields.io/badge/go-1.27-00ADD8?style=for-the-badge&logo=go&logoColor=white&labelColor=07090a)](go.mod)
[![One binary](https://img.shields.io/badge/one_static_binary-24_MB_image-eef2f0?style=for-the-badge&labelColor=07090a)](#-install-and-run)

[![OWASP K8s Top 10](https://img.shields.io/badge/OWASP_K8s_Top_10-10%2F10-0b7a65?style=flat-square)](#-every-command)
[![ATT&CK](https://img.shields.io/badge/ATT%26CK-133_red--team_tools_mapped-0b7a65?style=flat-square)](#-every-command)
[![CISA KEV + EPSS](https://img.shields.io/badge/CISA_KEV_%2B_EPSS-exploited_first-ff7a45?style=flat-square)](#-every-command)
[![MCP](https://img.shields.io/badge/MCP-Claude_·_Cursor_·_Gemini-8a9691?style=flat-square)](#-use-it-from-an-ai-agent-mcp)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-5fd0b4?style=flat-square)](CONTRIBUTING.md)

**[Start here](#-start-here-people-and-ai-agents)** &nbsp;·&nbsp; **[Install and run](#-install-and-run)** &nbsp;·&nbsp; **[See it run](#-see-it-run)** &nbsp;·&nbsp; **[Every command](#-every-command)** &nbsp;·&nbsp; **[Architecture](#-architecture)** &nbsp;·&nbsp; **[MCP](#-use-it-from-an-ai-agent-mcp)** &nbsp;·&nbsp; **[Website](https://securenetes.storive.in)**

</div>

---

> [!TIP]
> **SOLUTION:** run `securenetes on <folder>`. It reads your configuration, turns on the checks that fit, validates
> every finding and its fix in an isolated sandbox that never touches production, and gives you one command to apply
> only what passed.

**Proof-driven security for the whole infrastructure stack.** Scanners report what *might* be wrong. Securenetes
proves what *is* exploitable, ships the fix together with the evidence that it works, and enforces it so the
exposure cannot return. Every finding leads with its **solution**.

Under the hood: an attack-path graph across your systems, min-cut analysis that finds the fewest changes closing
every path, validation in short-lived isolated sandboxes (a real Kubernetes API server, hardened containers on
internal-only networks, removed after each run), Ed25519-signed evidence, and runtime enforcement at the edge and
in the kernel. Nothing in production changes until you say `--apply`.

<table>
<tr>
<td width="25%" valign="top">

### 🔍 Discover
Kubernetes, CI/CD, dependencies, databases, Linux hosts and their network, AWS and web apps. Every exposure with
its fix first, exploited-in-the-wild CVEs (CISA KEV, EPSS) on top.

</td>
<td width="25%" valign="top">

### 🧪 Prove
Every finding and every fix is validated in an **isolated sandbox**, never against production. A fix ships only
when the exposure is confirmed, the fix closes it, and the service stays healthy.

</td>
<td width="25%" valign="top">

### 🔒 Enforce
Verified fixes reach production only with `--apply`, and every later change is checked against them, so a closed
exposure stays closed.

</td>
<td width="25%" valign="top">

### 🛡️ Defend live
During an active attack: edge WAF, kernel-level enforcement, quarantine, clean respawn. Anything that could
interrupt traffic waits for approval.

</td>
</tr>
</table>

## 🧭 Start here: people and AI agents

Read this section, then [`CLAUDE.md`](CLAUDE.md) (the binding rules), then the ADRs in [`docs/adr/`](docs/adr/README.md).
That is enough to change this repository well.

**The strategy in five lines**

1. **Prove, do not list.** A finding counts only when an attack worked on the mirror; a heal ships only when the
   re-attack fails and the service stays healthy. That proof is the product.
2. **Validation is isolated.** Exploits run only in short-lived, isolated sandboxes (the "mirror" in the code); any
   context named "prod" is refused. Only the verified fix reaches production, and live defence stays beside it.
3. **One core, many packs.** The core is the loop; every domain (Kubernetes, hosts, AWS, CI/CD, code, data) is a pack
   that `securenetes auto` switches on. Knowledge grows through YAML packs, not code.
4. **Adapters, not copies.** Every open tool runs as a pinned container through the catalogue gate (licence
   allow-list, digest, a real recorded run, outcome heal|jail|plan). We never re-write what an open tool does well.
5. **One static Go binary, the right language around it.** The binary is Go (`CGO_ENABLED=0`, no new dependency
   without the founder's written yes). Everything beside it uses the language that is strongest for its job, from
   the table in [ADR 0005](docs/adr/0005-language-per-job.md) (C for eBPF, Rust for sandboxes, TypeScript for the
   browser, the SIEM's own query language, ...), never by habit.

**Where a change goes**

| You want to add | Put it in | Gate that checks it |
|---|---|---|
| an attack tool, technique or heal plan | a YAML pack: `internal/intel/catalog/` (built in) or [`securenetes-packs`](https://github.com/Ideolect/securenetes-packs) | a pack with any tool or technique left without a heal plan is refused |
| an open-source scanner | an entry in `internal/scanners/catalog/scanners.yaml` | `securenetes catalogue`, licence allow-list, pinned digest, recorded output in `testdata/adapters/` |
| a new domain (cloud, OS, data store) | a pack in `internal/pack` with its collector, rules and heals | the mirror proves every heal; until a collector exists the domain shows "collector needed" |
| a runtime defence | `internal/respond` (policies for Tetragon, KubeArmor, WAF) | the twin API server judges every policy |
| an architecture decision | a new ADR in `docs/adr/` before the code | the founder accepts it |
| hosted-service config, Enterprise features, SIEM content, benchmarks | the right repository in [`docs/REPOS.md`](docs/REPOS.md), never here | this repository never imports private code |

**Build and check (the same as CI)**

```bash
CGO_ENABLED=0 go build ./cmd/securenetes
test -z "$(gofmt -l cmd internal)" && go vet ./... && go test ./...
tools/mirror-plane.sh start && SN_MIRROR_CONTEXT=sn-mirror SN_DOCKER_MIRROR=1 go test ./...   # the real mirror
```

**What is next** is decided, not guessed: the build order and the task files live in the strategy repository, and
the open architecture decisions are [ADR 0002](docs/adr/0002-storage-postgres.md) (PostgreSQL for the hosted plane)
and [ADR 0004](docs/adr/0004-runtime-isolation-proof-primitives.md) (kernel enforcement, microVM mirror tiers,
fuzzing and emulation in the mirror, zero-regression heals with signed attestations). Anything not run on a real
system says **NOT RUN**.

## 💚 Free for everyone

> [!NOTE]
> **The open-source core is free, under the Apache License 2.0:** every feature in this repository, no limits, nothing to pay
> (`plans.OpenAccess` in `internal/plans`). The plan, payment and invoice parts below are kept in the code, unsold, for later. The AI
> hunters run on the AI you connect with `securenetes ai connect`.

## 🚀 Install and run

```bash
# 1. build the one binary (Go 1.27.5+)
git clone https://github.com/Ideolect/Securenetes && cd Securenetes
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o securenetes ./cmd/securenetes
sudo install securenetes /usr/local/bin/

# 2. get a free company key at https://securenetes.storive.in/pay, then once per machine
securenetes license login

# 3. the whole loop on your infra folder (heal goes to a copy, nothing real changes)
securenetes on ./infra

# 4. optional: start the mirror (a real Kubernetes API server + Docker), run again, then apply
tools/mirror-plane.sh start
securenetes on ./infra --apply
```

Or in Docker: `docker build -t securenetes .` (24 MB distroless image, non-root).

| Step | What you see |
|---|---|
| `securenetes on .` | `OK` for each stage; `--` for a stage that cannot run here, with the reason and the fix |
| exit `0` | ok |
| exit `1` | a heal or the mirror failed |
| exit `2` | `--fail-on` hit (or `kev`: a CVE is exploited in the wild) |
| exit `3` | a locked hole came back |
| exit `4` | your plan does not include that |

<p align="center"><img src="docs/screenshots/terminal-on.png" alt="securenetes on . — analyze, select, scan, heal, defend, mirror, lock, apply" width="92%"></p>

<sub>A real run of the binary on <code>examples/vulnerable</code>, on a machine with no Docker: the mirror stage says so
instead of pretending, and <code>apply</code> waits for it.</sub>

## 📸 See it run

Every picture below is a real run on this repo's own test infrastructure (a demo company, demo keys, the test app
`testdata/sweep/vuln-app` with nine planted holes); nothing is mocked. Remake them with the same commands.

<table>
<tr>
<td width="50%" valign="top">

**What fits, and the fewest fixes that cut every path**<br>
`securenetes auto .` · `securenetes chokepoints .`

<img src="docs/screenshots/terminal-auto.png" alt="auto and chokepoints">

</td>
<td width="50%" valign="top">

**One heal plan against several attack tools**<br>
`securenetes intel --tool mimikatz bloodhound`

<img src="docs/screenshots/terminal-intel.png" alt="intel heal plan">

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Holes, solution first**<br>
`securenetes scan .` · `securenetes cicd ./examples/cicd`

<img src="docs/screenshots/terminal-scan.png" alt="scan and cicd">

</td>
<td width="50%" valign="top">

**OWASP Kubernetes Top 10: 10/10**<br>
`securenetes coverage`

<img src="docs/screenshots/terminal-coverage.png" alt="coverage scoreboard">

</td>
</tr>
</table>

**Three checks, one switch each**: the whole loop with a 15-minute, 1-hour or 6-hour check.

![normal, deep, ultra](docs/screenshots/commands.png)

**`securenetes deep ./infra`**: holes found, nine proven on the mirror by Securenetes's own attack, all nine healed there
by a virtual patch (the same attacks fail through it, the app's 17 requests answer the same), Kubernetes heal judged
by a real API server, runtime defences accepted, the healed rules locked.

![securenetes deep: the whole loop](docs/screenshots/run-deep.png)

**The report**: solution first, what each scanner did round by round (the crawl finds a page seven links deep in round
3), every proven hole with its proof and fix.

![the deep check's report](docs/screenshots/sweep-report.png)

**The virtual patch**: one rule per proven page, field and kind; written only after it passed on the mirror.

![the virtual patch](docs/screenshots/heal-patch.png)

**Team dashboard** (`/app`, fed by `--push`): where you stand, the attack graph with the cut that breaks the most paths,
every bug with its solution and whether the mirror proved it.

| | |
|---|---|
| ![overview](docs/screenshots/app-overview.png) | ![attack graph](docs/screenshots/app-graph.png) |
| ![bugs](docs/screenshots/app-bugs.png) | ![team](docs/screenshots/app-team.png) |
| ![setup guide](docs/screenshots/app-setup.png) | ![ask Securenetes](docs/screenshots/app-assist.png) |
| ![activity](docs/screenshots/app-activity.png) | ![sign in](docs/screenshots/app-signin.png) |

**Ask Securenetes**: a corner assistant on the website and the dashboard. Ask anything (English or Hinglish);
it answers solution first from the Securenetes guide, every rule and every ATT&CK technique (`internal/assist`). With an
Anthropic or Bedrock key on the billing server the model writes the answer from those passages only; without one the
best guide passage is the answer; when nothing matches it names a person to write to, so a customer is never stuck.
`SN_ASSIST_MODEL=off` keeps the model out. Its eval (`go test ./internal/assist -run TestEval -v`): 31 real customer
questions, 29 answered first, all 31 in the top three. The dashboard's **Setup guide** walks a company through eight
steps and ticks the ones it can see done.

![ask Securenetes on the website](docs/screenshots/website-assist.png)

**The Mirror Proof Certificate** (public, signed, checkable offline):

![certificate](docs/screenshots/certificate.png)

**The website** ([securenetes.storive.in](https://securenetes.storive.in)) and the free key page:

| | |
|---|---|
| ![website](docs/screenshots/website-home.png) | ![free key](docs/screenshots/website-key.png) |

## 🧭 Every command

`securenetes help` prints them all; every command answers with **SOLUTION:** first.

<details>
<summary><b>Show <code>securenetes help</code></b></summary>
<br>
<img src="docs/screenshots/terminal-help.png" alt="securenetes help">
</details>

### The loop

| Command | What it does |
|---|---|
| `securenetes on PATH... [--apply]` | analyze, select packs, scan, heal, defend, mirror, lock, apply |
| `securenetes normal PATH... [--parallel auto\|N]` | the whole loop with the 15-minute check: holes, proof on the mirror, heal, lock |
| `securenetes deep PATH... [--parallel auto\|N]` | the same with the 1-hour check: crawl each app, fuzz every request, round after round |
| `securenetes ultra PATH... [--parallel auto\|N]` | the same with the 6-hour check: every tool, the deepest crawl, until nothing new |
| `securenetes guard on PATH... [--apply --context C --image I]` | on guard: lock, the check on every change, live defence and the admission gate |
| `securenetes guard status PATH` | what is switched on |
| `securenetes auto PATH...` | which packs fit this infra, and what each finds |

### Find

| Command | What it does |
|---|---|
| `securenetes scan PATH... [--json --fail-on L --cve]` | Kubernetes holes + attack paths, solution first |
| `securenetes cicd PATH... [--fix]` | CI/CD holes: GitHub Actions, GitLab CI, Jenkins, Azure, Bitbucket, Drone |
| `securenetes deps PATH... [--fix --offline]` | vulnerable npm / composer / pip packages (OSV) |
| `securenetes kev update\|status\|CVE...` | which CVEs attackers use: CISA KEV + FIRST EPSS (exit 2: one is exploited) |
| `securenetes sweep PATH... [--mode M] [--app IMAGE=PORT] [--plan]` | open-source scanners in turn; web apps rebuilt in the mirror and attacked only there |
| `securenetes collect host [--out DIR] [--role R]` | read this Linux host (and its network) into a snapshot, read-only |
| `securenetes collect aws [--region R\|all] [--profile P] [--out DIR]` | read one AWS account into a snapshot, read-only |

### Understand

| Command | What it does |
|---|---|
| `securenetes graph PATH...` | infra graph + attack paths (JSON) |
| `securenetes chokepoints PATH...` | fewest fixes that cut every attack path |
| `securenetes viz PATH... [-o FILE]` | HTML attack graph |
| `securenetes intel PATH... [--tool A B C \| --tools \| --heal]` | ATT&CK view and the heal plan |
| `securenetes coverage [--cicd]` | OWASP Kubernetes / CI/CD Top 10 scoreboard |
| `securenetes knowledge build [--scan P --import F]` | build the knowledge index |
| `securenetes ask "QUESTION"` | answer from the index, fixes first |

### Heal, prove, lock

| Command | What it does |
|---|---|
| `securenetes fix PATH... [-o OUT --in-place]` | healed manifests + regression lock |
| `securenetes mirror PATH... [-o OUT]` | canaried copy of the manifests for the twin |
| `securenetes verify PATH... [--twin-context C]` | dual-gate check of the heal before it ships |
| `securenetes prove PATH...` | attack, heal and re-attack real duplicates in Docker (apps, databases, hosts, AWS) |
| `securenetes hunt HOST.snhost.json...` | parallel AI hunters attack the mirror on their own |
| `securenetes switch OLD NEW` | what a change added, removed or brought back |
| `securenetes lock BEFORE AFTER` | lock rules that a fix removed completely |
| `securenetes certify PATH...` | Mirror Proof Certificate: proven heals, signed, public link |
| `securenetes certificate verify FILE` | check a certificate offline |

### Fight back live

| Command | What it does |
|---|---|
| `securenetes respond PATH... [--compromised W]` | runtime defences, quarantine, respawn |
| `securenetes purple CONTAINER [--start-falco]` | ATT&CK emulations in a mirror container while Falco watches: blocked, seen or missed per technique |
| `securenetes gate [--port --cert --key]` | admission webhook server |

### Report, CI and AI

| Command | What it does |
|---|---|
| `securenetes report --k8s P --cicd P --deps P [--hosts P --aws P] [--push]` | Markdown PR report, solution first; `--push` fills the team dashboard |
| `securenetes comment REPORT.md` | create / update the one Securenetes PR comment (GitHub Action) |
| `securenetes ai status\|connect\|disconnect` | pick the AI for the hunters: Claude, ChatGPT, Gemini, DeepSeek, Securenetes AI |
| `securenetes mcp [--http 127.0.0.1:PORT]` | serve the tools to AI agents (Model Context Protocol) |
| `securenetes license status\|activate\|pull` / `license login` | the key and plan this machine is on |
| `securenetes version` | version |

### Your own server

| Command | What it does |
|---|---|
| `securenetes api serve` | control plane: GitHub App webhooks, install binding, reports |
| `securenetes billing keygen\|serve\|tenant-create\|record-payment\|revoke\|license` | the key server and website ([deploy](deploy/billing/README.md)) |

Global flags: `--license TOKEN|FILE`, `--lock FILE`.

## 🏗️ Architecture

```mermaid
flowchart LR
  A["🔍 Discover"] --> M["🧪 Validate in an isolated sandbox"]
  M --> H["🩹 Verified fix + signed evidence"]
  H --> AP["✅ Apply (only what passed)"]
  AP --> L["🔒 Enforce"]
  L --> F["🛡️ Defend live"]
  F -. every new change .-> A
```


```mermaid
flowchart LR
  subgraph plugin["securenetes (one static Go binary)"]
    A[analyze] --> S[select packs that fit]
    S --> SC[scan]
    SC --> H[heal a copy]
    H --> D[defend: runtime policies]
    D --> M[mirror: API-server twin + Docker attack/heal]
    M --> L[lock]
    L --> AP[apply real files, only if the mirror passed]
  end
  subgraph packs
    K[kubernetes] --- DB[databases] --- CI[cicd] --- DP[deps] --- HO[Linux hosts] --- AW[AWS]
    C[containers / GCP / Azure / windows-ad / iot: collector needed]
  end
  S -.-> packs
  plugin --> G[admission gate]
  plugin --> R[PR report + comment]
  API[control plane: GitHub App] --> plugin
  B[billing: UPI, Razorpay, Stripe, PayPal -> signed licence] --> plugin
```

## 🧩 What it does (all in Go, tested on real systems)

<details>
<summary><b>Every capability in detail</b></summary>

| Capability | Command |
|---|---|
| Switch everything on: analyze, select packs, scan, heal, defend, mirror, lock, apply | `securenetes on PATH [--apply]` |
| Stay on guard after buying a plan, in one command: the loop, then what fits this repo: the check on every change (`.securenetes/guard.sh` for any CI, plus a GitHub workflow that comments the report), the lock once the heal is applied, live defence (block/watch policies only) and the admission gate on the cluster with `--apply --context`, only after the mirror passed. Never overwrites a file it did not write | `guard on PATH [--apply --context C --image I]`, `guard status PATH` |
| Kubernetes: 42 rules (all OWASP K8s Top 10, databases), attack graph, choke points | `scan`, `graph`, `chokepoints`, `viz` |
| CI/CD: 13 rules (9/10 OWASP CI/CD Top 10) for GitHub Actions, GitLab CI, Jenkins, Azure Pipelines, Bitbucket Pipelines and Drone, with safe fixes (the Jenkins credential-interpolation fix is proven by running the Jenkinsfile in Groovy) | `cicd PATH [--fix]` |
| Dependencies: npm, composer, pip, poetry, pipenv via OSV; same-major safe bumps | `deps PATH [--fix]` |
| Which CVEs attackers really use: every finding that names a CVE (dependencies, image CVEs, scanner leads) is marked with CISA's Known Exploited Vulnerabilities catalog (exploited in the wild, used by ransomware) and FIRST's EPSS (chance of exploitation in the next 30 days). Those go first in every report and are proved first on the mirror. Both feeds are downloaded whole, so no CVE of the company leaves the machine; runs that go online refresh them daily; with no copy nothing is claimed either way. Exit 2 from a lookup means a CVE is exploited | `kev update [--kev-file F --epss-file F]`, `kev status`, `kev CVE-…` |
| ATT&CK intel: 133 red-team tools + growing YAML catalog (IoT pack), heal plan per tool / many tools | `intel PATH`, `intel --tool A B C` |
| Mirror: real API server judges heals and runtime defences; Docker attack → heal → re-attack | `verify`, `prove`, `mirror` |
| Linux hosts: read-only snapshot (no hashes or keys), 5 rules (root SSH password, empty passwords, sudo NOPASSWD, GTFOBins setuid, world-writable system files); a same-OS mirror (Ubuntu, Debian, Amazon Linux, Rocky/RHEL, Alma, Fedora, Alpine) is attacked, healed by the real heal script, attacked again | `collect host`, `prove HOST.snhost.json`, `on` |
| Connect a model once: `ai connect` asks like any terminal tool, by number: which AI (Claude Opus 5.5 recommended, ChatGPT, Gemini, DeepSeek, Securenetes AI), then how: **1** your subscription (Claude Pro/Max/Ultra/Team/Enterprise in Claude Code, a ChatGPT plan in Codex): Securenetes joins that app as its tools (Free and limited) and the app signs you in with its own sign-in, which Securenetes never sees; **2** an API key, saved for this user only (0600, typed hidden) and used by the AI hunters in `deep` and `ultra`; **3** Securenetes AI, part of every paid plan (`license login`). A variable set for one run wins over a saved key; `--with subscription\|key\|plan` and `--key-file` skip the questions in scripts. Whichever model answers, the hunters bring the same playbook, tools, mirror and budget on every request. A model of your own organisation keeps its settings, e.g. reduced cyber safeguards for a verified security team | `ai connect [NAME]`, `ai status`, `ai disconnect NAME\|all\|claude-code\|codex` |
| AI agent adapters in the check (`deep`: Pentest-Swarm; `ultra`: its swarm mode): an outside agent runs as it is in its own container (built once from a pinned commit when it publishes no image), on the mirror's network only; its one way out is Securenetes's egress proxy, which lets it reach its model and refuses everything else (the report says where it went). Every hole it claims is a lead until Securenetes proves it on the mirror | `deep PATH`, `ultra PATH` (with a model key) |
| AI hunters: parallel LLM attackers (access, privilege, files, services) attack the mirror on their own with nmap, hydra, sqlmap, nikto, headless Chromium and more; Securenetes re-runs every claim and counts it only if the planted canary shows; confirmed attacks are healed, re-attacked, and replayed on every later run with no model | `hunt HOST.snhost.json`, `on` (with `ANTHROPIC_API_KEY`) |
| Network between segments: addresses, listening sockets, live flows and host firewall in each snapshot; 3 rules (management and database ports across segments, no default deny); mirror with the same subnets and addresses, a router at the hosts' gateway and an attacker per segment; per-host firewall heal (nftables or iptables) keeps the flows the business uses | `collect host [--role foothold\|admin]`, `prove DIR`, `on` |
| AWS: read-only account snapshot (IAM, S3, security groups, instances, EBS defaults, CloudTrail; no secret, password or token; SecurityAudit is enough), 17 rules mapped to ATT&CK (root keys and MFA, console users without MFA, idle and old keys, idle console sign-ins, admin users, privilege escalation through IAM write rights, roles anyone or any GitHub repo can assume, public buckets, account Block Public Access, world-open admin and database ports, open default security group, IMDSv1, no multi-region trail, EBS encryption off, weak passwords); 7 heal automatically through a script (dry run by default, `--apply` checks the account first) that is first run on an AWS API twin (LocalStack in Docker, no network) rebuilt from the snapshot, read back by the same collector, and integrity-checked (the heal may change only what it declares). Not run yet against a live AWS account | `collect aws`, `prove ACCOUNT.snaws.json`, `on` |
| Open-source scanners in three modes, one after another inside a time budget: **normal** (up to 15 min: Trivy, Gitleaks, Semgrep, ZAP baseline, nuclei exposures/misconfig/default logins, then a daily pool that turns by one place a day: Checkov, KICS, kube-linter, gosec, OSV-Scanner, Grype, TruffleHog (keys, read only: nothing is verified online), zizmor (GitHub Actions workflows), mobsfscan (Android and iOS app code)), **deep** (up to 1 hour: + katana crawl, nuclei DAST on every crawled request (forms sent by POST included), nuclei full HTTP set, ZAP active scan, Wapiti, sqlmap with crawl and forms, Nikto, dalfox (reflected, stored and DOM XSS on every parameter)), **ultra** (up to 6 hours: + a deeper katana crawl, nuclei DAST at high aggression, ZAP with the AJAX spider, sqlmap level 5 / risk 3, Wapiti with every module, Nmap on every port with its vuln scripts). Every image pinned by digest, every web scanner only on the mirror's internal network against the company's apps rebuilt there, keys never kept. **Web leads are proven on the mirror**: Securenetes attacks the same parameter again with its own payloads and an oracle the scanner never saw (a canary planted only in the app's mirror copy for file and command bugs, a fresh marker for XSS, a host that exists nowhere for redirects, its own SQL query's answer for injection); what it cannot prove stays a lead; query (GET) and form (POST) fields are both replayed. Every app is proved at the same time (each app's mirror copy takes one proof at a time), the riskiest leads first (exploited CVEs, then command, SQL, file, XSS, redirect), within one budget of 100 proofs per check; leads past it stay leads and the log says how many. **The check goes on by itself while time is left**: crawlers map each app first (only addresses on that app reach an attacking scanner), then each next round crawls on from what the last one found and the fuzzers attack only what is new, until a round finds nothing new (at most 8 rounds). **Then it heals on the mirror**: a virtual patch (one ModSecurity rule per proven page, field and kind, on the OWASP Core Rule Set) goes in front of the app's mirror copy, Securenetes's own attack on every proven hole is replayed through it and must fail, and every request the crawl saw the app answer is replayed with and without it and must answer the same; only then is it written to apply in front of the real app (`--heal-out DIR`, `on`: `OUT/web-heal`), with how to apply it. `--parallel` is `auto` by default: as many scanners at once as the Docker host's memory and CPUs hold (one at a time when Docker does not say); `--parallel N` sets it (results read the same as one after another). **It learns this machine**: how long each scanner took is kept between checks, the time budget is planned with it, and with several at once the longest start first (core scanners before the daily pool). **Databases are fetched once**: Trivy's and Grype's vulnerability databases are fetched by their own pinned images and kept for 6 hours (a check with no internet uses the kept copy and says how old it is); every run reads its own copy, so runs at once never wait on one database. **One bug, one finding**: when several scanners report the same hole the mirror proved, or the same advisory at the same file or address (also when one names the CVE and another the GHSA), it shows once and names every scanner that saw it. A new scanner is one YAML entry (`$SECURENETES_SCANNERS`): SARIF and the formats above are read as they are, and any other JSON report through the entry's `fields` map (where the id, level, file or URL, CWE and other advisory ids are), with no code | `normal PATH`, `deep PATH`, `ultra PATH` (the whole loop with that check: `on PATH --mode M`); the check alone: `sweep PATH [--mode normal\|deep\|ultra] [--app IMAGE=PORT] [--parallel auto\|N] [--only NAME...] [--plan] [--push]` |
| Fight back live: KubeArmor / Tetragon / NetworkPolicy quarantine / OWASP CRS WAF / respawn | `respond PATH [--compromised W]` |
| Check the defence (purple): technique emulations run in a mirror container with Falco watching, each marked blocked, seen or missed from the engine's own alerts | `purple CONTAINER [--start-falco]` |
| Admission gate (ValidatingWebhook) | `gate --cert --key` |
| Knowledge index (SQLite FTS5, Hinglish words), answers fixes first | `knowledge build`, `ask "..."` |
| PR report + one PR comment, GitHub Action | `report`, `comment`, [`action/`](action/) |
| Control plane (GitHub App webhooks, install binding, tenant isolation) | `api serve` |
| Billing: UPI direct, Razorpay, Stripe, PayPal (USD); signed Ed25519 licences; [VPS deploy](deploy/billing/README.md) | `billing ...` |
| GST tax invoice for every payment (SAC 997331, 18% included in the price; CGST+SGST in the seller's state, IGST across states, export zero-rated under LUT), gapless numbers per financial year, credit note on refund; the buyer adds GSTIN/state on `/app` → Invoices and opens each invoice there (print to PDF); monthly CSV for GSTR-1 | `billing invoices --month YYYY-MM` |

</details>

A domain Securenetes cannot read yet is shown as **collector needed** with its heal plan, never as covered.

## ⚡ Quick start

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o securenetes ./cmd/securenetes
./securenetes on examples/vulnerable            # Free: the whole loop once (heal, mirror), then --apply
./securenetes scan examples/vulnerable --json
tools/mirror-plane.sh start                     # real API-server mirror (context sn-mirror)
./securenetes --license TOKEN on . --apply      # paid: heal passes the mirror, then the real files
sudo ./securenetes collect host                 # on a Linux host: read-only snapshot <hostname>.snhost.json
./securenetes --license TOKEN prove web-01.snhost.json   # same-OS mirror: attack, heal script, re-attack, health
./securenetes --license TOKEN prove examples/network     # 3 segments: lateral movement, firewall heal, re-attack, flows still work
./securenetes collect aws --region ap-south-1   # read-only AWS snapshot aws-<account>.snaws.json (any AWS credentials)
./securenetes --license TOKEN prove aws-123456789012.snaws.json   # AWS API twin: rebuild, heal script, read back, integrity
docker build -t securenetes .                   # 24 MB distroless image, non-root
```

Exit codes: `0` ok, `1` a heal or the mirror failed, `2` `--fail-on` hit, `3` a locked hole came back,
`4` your plan does not include that.

### Your company key

Get a key at [securenetes.storive.in/pay](https://securenetes.storive.in/pay): a new company gives its name and work email and
gets a `snk_` key on the spot (Free, one per email; shown once, stored only as a hash). Paying adds exactly the
days bought to the same key (30 monthly, 365 yearly); renewing before the end stacks the new days; moving to
another plan carries the paid time at the new price. After the paid days and the grace days the key falls back
to Free on its own (no licence, AI hunters or certificate), and renewing brings it back with nothing to change.

```bash
securenetes license login     # paste the key (read from stdin, kept 0600); pulls the licence
securenetes license pull      # renews the licence (35 days at most at a time) while the plan is paid
securenetes license status    # plan, days left, and a reminder from 3 days before the end
```

In CI, set the secret `SECURENETES_API_KEY` (the guard's `.securenetes/guard.sh` pulls a fresh licence with it).

**Already have a key, lost it, or on a new machine?** On the pay page choose **Sign in with email**: a 6-digit
code goes to the email the key was made with (works once, for 10 minutes, 5 tries; at most 5 codes an hour). It
opens the dashboard, where the owner can **make a new company key** (the old one stops at once). The page answers
the same whether or not an email has a key. The billing server needs `SN_SMTP_*` for this (Amazon SES SMTP works).

### Team dashboard

`https://securenetes.storive.in/app`: sign in with the company key (owner) or a team token (`snm_…`) the owner or an
admin gives out. It shows where every repo and cluster stands (open bugs by severity and their trend), the attack
graph from the internet to your data with the cut that breaks the most paths, every bug with its solution, ATT&CK
technique and lock (Kubernetes, CI/CD, dependencies, Linux hosts, the network between them and AWS, a page at a
time, nothing hidden), the team, and the activity. Each check fills it:

```bash
securenetes report --k8s . --cicd . --deps . --push            # the guard's CI does this on every change
securenetes report --hosts collected/ --aws collected/ --push   # hosts, their network and AWS from `collect`
securenetes report --k8s . --push-dry-run                       # print exactly what would be sent, send nothing
```

A check sends up to 5,000 bugs, most severe first; past that the CLI says how many it left out (all stay in the
Markdown report). The server must run this version before a client sends host, network or AWS bugs to it.

Only findings, the graph, choke points, techniques and locks travel, never a file or a value from one. Free shows
the owner a day of history; Starter adds 5 seats and 30 days, Pro 25 seats and 180 days, Enterprise unlimited seats
and 365 days. Members stop the moment the plan's days end; the session is an httpOnly `__Host-` cookie, and the
page runs only its own scripts.

### Environment

<details>
<summary><b>Every environment variable</b></summary>

| Variable | Used by | What |
|---|---|---|
| `SECURENETES_LICENSE` / `SECURENETES_LICENSE_FILE` | CLI, gate | licence token / file (default `~/.config/securenetes/license`) |
| `SECURENETES_API_KEY` (else the key `license login` saved), `SECURENETES_BILLING_URL` (default `https://securenetes.storive.in`) | `license pull` | the company key and where to fetch its licence |
| `SN_DOCKER` | `prove`, `on` | docker command, e.g. `sudo docker` |
| `SN_MIRROR_BUILD_NETWORK`, `SN_MIRROR_CA` (+ standard `HTTPS_PROXY`) | host mirror builds | build network (e.g. `host` for a proxy on localhost) and a proxy CA certificate to trust |
| `ANTHROPIC_API_KEY`, `SN_AGENT_MODEL` (default `claude-opus-5-5`), `ANTHROPIC_BASE_URL` | `hunt`, `on` | turns the AI hunters on; without a key they stay off and `on` says so |
| `SN_KEV_DIR`, `SN_KEV_URL`, `SN_EPSS_URL`, `SN_KEV_UPDATE=off` | `kev`, `deps`, `report`, `scan --cve`, `sweep`, `normal`/`deep`/`ultra`, `on --online` | where the copy of CISA KEV and FIRST EPSS lives (default: beside the scanner cache), your own copies of the two feeds for a network that cannot reach cisa.gov / epss.empiricalsecurity.com, and no automatic refresh |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `DEEPSEEK_API_KEY`, `SN_AGENT_MODEL`; `SN_EGRESS_PARENT=host:port` | `deep`, `ultra`, `sweep`, `hunt`, `on` | the model (or `securenetes ai connect NAME` once): Claude (Opus by default), ChatGPT (GPT-5.5), Gemini (gemini-3.8-flash), DeepSeek (deepseek-flash), in that order; `SN_AGENT_MODEL` names another of its models. The key reaches an agent through Docker's environment, never a command line; with none the agents are skipped, not failed. `SN_EGRESS_PARENT`: a company proxy the egress proxy goes through |
| `AWS_BEARER_TOKEN_BEDROCK` (Amazon Bedrock API key), `AWS_REGION` (default `ap-south-1`) | `hunt`, `on` | the same hunters through Amazon Bedrock (default `global.anthropic.claude-opus-5-5`); an Anthropic key wins if both are set |
| `SECURENETES_API_KEY` + `SECURENETES_BILLING_URL` | `hunt`, `on` | Securenetes AI: the hunters reach the model through the Securenetes gateway, inside the plan's monthly AI budget (Starter $10, Pro $22, Enterprise $60 of model cost); when it is used up they stop with an upgrade message, never a weaker model |
| `SN_AI_USD_PER_MTOK_IN`, `SN_AI_USD_PER_MTOK_OUT` | `billing serve` | the gateway's model prices (default Claude Opus 5.5: $4 / $20); the gateway is on when the billing server has an Anthropic or Bedrock key |
| `SN_SIGNING_KEY`, `SN_SIGNING_KID`, `SN_ADMIN_TOKEN`, `SN_DB` | `billing` | licence signing key (from `billing keygen`), admin token (32+), database |
| `SN_SMTP_ADDR` (host:587), `SN_SMTP_FROM`, `SN_SMTP_USER` + `SN_SMTP_PASS` | `billing` | sends sign-in codes by email (STARTTLS required, never plain); without it sign-in by email says it is off |
| `SN_PUBLIC_URL`, `SN_UPI_VPA`, `SN_UPI_NAME`, `SN_ENABLE_TEST_PLAN` | `billing` | return URL for Stripe/PayPal; direct UPI to your UPI ID; hidden ₹1/$1 test plan |
| `RAZORPAY_*`, `STRIPE_SECRET_KEY` + `STRIPE_WEBHOOK_SECRET`, `PAYPAL_CLIENT_ID` + `PAYPAL_CLIENT_SECRET` + `PAYPAL_WEBHOOK_ID` (+ `PAYPAL_LIVE=1`) | `billing` | each payment provider is on only when its keys are set; see [deploy/billing](deploy/billing/README.md) |
| `SN_GST_GSTIN`, `SN_GST_NAME`, `SN_GST_ADDRESS` (+ `SN_GST_LEGAL`, `SN_GST_PHONE`, `SN_GST_EMAIL`, `SN_GST_PREFIX` default `SN`, `SN_GST_LUT`) | `billing` | the seller on every GST invoice; with no GSTIN no invoice is issued; a bad GSTIN stops the server |
| `GITHUB_WEBHOOK_SECRET`, `SN_STATE_SECRET`, `SN_ADMIN_TOKEN`, `GITHUB_APP_SLUG`, `SN_API_DB` | `api serve` | GitHub App control plane (secrets 32+ chars) |
| `SECURENETES_CATALOG` | `intel` | extra catalog folders (new tools/techniques with no code change) |

</details>

## 🔁 Use it in a repo

```yaml
# .github/workflows/securenetes.yml in the customer's repo
name: securenetes
on: [pull_request]
permissions:
  contents: read
  pull-requests: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262   # v4
      - uses: mzpworkspace/securenetes/action@main
        with:
          k8s-path: k8s
          cicd-path: .github
          deps-path: .
          license: ${{ secrets.SECURENETES_LICENSE }}
```

The code never leaves the customer's CI: the runner sends only findings to the API.

## 🤖 Use it from an AI agent (MCP)

The MCP group sits beside the core: `securenetes mcp` serves every core command as tools over the Model Context
Protocol (stdio), so any MCP agent runs Securenetes. Install the `securenetes` binary on PATH first. MCP is the open door:
Free and limited, nothing to sign in to; the guard that stays on comes with a plan, inside your infrastructure.

```bash
/plugin install securenetes --marketplace mzpworkspace/securenetes          # Claude Code: MCP tools + skill
claude mcp add --transport stdio securenetes -- securenetes mcp            # Claude Code: only the server
gemini extensions install https://github.com/mzpworkspace/Securenetes     # Gemini CLI
securenetes mcp config cursor                                             # Cursor (also a one-click link)
securenetes mcp config                                                    # every agent: Claude Desktop, VS Code, Codex, Windsurf, ...
securenetes mcp --http 127.0.0.1:7777                                      # agents that take a URL: http://127.0.0.1:7777/mcp (this machine only)
```

Claude Desktop installs in one click from `securenetes-<os>-<arch>.mcpb` (binary and logo inside) on the
[latest release](https://github.com/mzpworkspace/Securenetes/releases/latest); a `v*` tag builds the binaries and
bundles for Linux, macOS and Windows. Everything about the group: [`mcp/README.md`](mcp/README.md).

The public door, with no install: `securenetes mcp --http 127.0.0.1:7777 --hosted` behind HTTPS
([`deploy/mcp/`](deploy/mcp/README.md), planned at `https://mcp.storive.in/mcp`, not live until deployed). It offers
only the tools that read no file (`securenetes_intel` heal plans against attack tools, `securenetes_coverage`); a
company's own holes are found on its own machine, so its code never leaves it.

| Tool | What it does |
|---|---|
| `securenetes_auto` | which packs fit the folder, holes per pack, which need a collector |
| `securenetes_scan`, `securenetes_cicd`, `securenetes_deps` | holes with the solution first (read-only) |
| `securenetes_intel` | ATT&CK view and the heal plan, also one plan against several attack tools together |
| `securenetes_on` | the whole loop into a copy (heal, defend, mirror, lock) |
| `securenetes_prove` | attack, heal and re-attack the duplicates in Docker |
| `securenetes_collect` | read a Linux host or an AWS account into a snapshot, read-only |
| `securenetes_coverage` | coverage scoreboard |

No tool applies anything to real files or live systems, and arguments outside a tool's schema are refused: the
agent gives the person the `--apply` command. Plans and limits are the same as on the CLI.

## 📁 Project structure

```
cmd/securenetes/     the one binary: every command (on, scan, ..., gate, api, billing)
internal/pack/       the plugin: packs say from the files whether they fit
internal/rules/      Kubernetes rules + fixes          internal/cicd/  internal/deps/
internal/graph/      attack graph, choke points        internal/intel/ ATT&CK, tools, heal layers, catalog
internal/heal/       heal a copy, switch, lock         internal/mirror/ API-server twin, canaries, CRDs
internal/prove/      Docker attack/heal mirror (apps, databases, Linux hosts)   internal/respond/ runtime defences
internal/purple/     ATT&CK emulations vs Falco: blocked, seen or missed
internal/host/       Linux host + network snapshot (read-only), rules, heal scripts
internal/agent/      AI hunters: model client, bounded tool loop, parallel hunters, canary check
internal/scanners/   open-source scanners: catalog (pinned images, modes), runner with a time budget, SARIF/nuclei/ZAP parsers, a field-map reader for any JSON report, parallel proving
internal/gate/       admission webhook                 internal/report/ PR Markdown
internal/knowledge/  SQLite FTS5 index                 internal/visualize/ HTML attack graph
internal/license/    Ed25519 licences, plans gating    internal/plans/  prices (paise)
internal/billing/    UPI/Razorpay/Stripe/PayPal           internal/api/   control plane
action/  GitHub Action    deploy/  admission gate    examples/  test companies    testdata/  edge cases + golden
schemas/ contracts        tools/mirror-plane.sh      internal/billing/app/  team dashboard (/app)
internal/orchestra/  plane store, run engine, events, audit chain    internal/live/  live event hub
internal/devtools/   CI-only gates (benchgate, staticgate): never part of the binary
```

## 🧪 Tests

```bash
go test ./...                                                      # everything
SN_MIRROR_CONTEXT=sn-mirror SN_DOCKER_MIRROR=1 go test ./... -run 'Real|Defence|OurFix'   # real mirror
SN_GOAT=/tmp/kubernetes-goat go test ./internal/rules -run TestGoat -v                   # Goat score
SN_DOCKER_MIRROR=1 SN_SCANNER_E2E=1 go test ./cmd/securenetes -run 'TestSweep.*RealDocker' -v  # scanners + mirror proof on Docker
cd web && npm run build
```

## 📜 Licence

Securenetes is open source under the **Apache License, Version 2.0** (`Apache-2.0`). See [LICENSE](LICENSE) and
[NOTICE](NOTICE). Anyone may use, study, change and share it, including in their own products. Releases before the
change (v0.1.0, v0.1.1) were published under the GNU AGPL v3.0 and stay available under it. Securenetes Enterprise,
the commercial edition built on this core, is a separate product under its own licence. Contributions come in under
Apache-2.0, with a licence to the owner for the commercial edition ([CLA](CLA.md)).

Use Securenetes only on systems you own or are allowed to test.

"Kubernetes" is a registered trademark of The Linux Foundation. Securenetes is not affiliated with or endorsed by
The Linux Foundation or the CNCF.

## ✉️ Contact

Built by **Mhdali Palsaniya** at [Ideolect](https://www.storive.in).

[![Email](https://img.shields.io/badge/mhdali@storive.in-07090a?style=for-the-badge&logo=gmail&logoColor=5fd0b4)](mailto:mhdali@storive.in)
[![Email](https://img.shields.io/badge/ruwadenterprisess@gmail.com-07090a?style=for-the-badge&logo=gmail&logoColor=5fd0b4)](mailto:ruwadenterprisess@gmail.com)
[![X](https://img.shields.io/badge/@mhdali__140-07090a?style=for-the-badge&logo=x&logoColor=white)](https://x.com/mhdali_140)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-07090a?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/mhdali-palsaniya-68233923b)

<div align="center"><br><img src="docs/assets/logo.svg" width="72" alt="Securenetes logo"><br><sub>Every risk proven. Every fix verified. Then enforced.</sub></div>
