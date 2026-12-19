# Securenetes architecture

**One plugin, many packs.** The plugin is one static Go binary. Inside it every domain is a pack.
Switched on, it analyzes the folder or system, each pack says whether it fits, and only the packs that
fit run: scan -> heal (a copy) -> defend -> mirror (test attack and heal on a duplicate) -> lock -> apply.

```
 securenetes on <path>                         (one Go binary = the plugin)
 ┌──────────────────────────────────────────────────────────────────────────┐
 │ analyze ─▶ every pack: "do I fit?"  (internal/pack: Match)               │
 │ select  ─▶ packs that fit switch on                                      │
 │   kubernetes  databases  cicd  deps | containers  cloud  hosts  AD  iot   │
 │   (ready ..........................)  (collector needed, heal plan ready) │
 │ scan    ─▶ each pack's rules           heal ─▶ healed copy, re-scanned   │
 │ defend  ─▶ KubeArmor / Tetragon / NetworkPolicy / WAF, by autonomy       │
 │ mirror  ─▶ API-server twin + Docker attack/heal    lock ─▶ never again   │
 │ apply   ─▶ real files only after the mirror passed                       │
 └──────────────────────────────────────────────────────────────────────────┘
   same binary: gate (admission) · api (GitHub App) · comment (Action)
   hosted server (licences, website, /app dashboard): Enterprise edition, built on pkg/ (ADR 0003)

 securenetes mcp                               (the MCP group, beside the core)
 ┌──────────────────────────────────────────────────────────────────────────┐
 │ Claude Code · Claude Desktop · Cursor · Gemini CLI · VS Code · Codex ... │
 │        │ MCP (stdio, JSON-RPC)                                           │
 │ internal/mcp ─▶ tools = core commands run in-process (no logic of its own)│
 │ mcp/ + .claude-plugin/ + gemini-extension.json ─▶ how each agent adds it │
 └──────────────────────────────────────────────────────────────────────────┘
```

**The core is the skeleton, not a feature.** It is the shape above: one plugin, analyze, packs that say whether
they fit, and the loop scan -> heal -> defend -> mirror -> lock -> apply with the mirror always in the middle. The
packs are the features it switches on, from a startup to a large infra company. **Beside it, never mixed in**, the
**MCP group** (`internal/mcp`, `mcp/`) only relays what the core says to AI agents: each tool is one core command,
no tool can `--apply`, and a test (`internal/mcp/boundary_test.go`) fails if the core or a pack ever imports the
MCP group, or the MCP group imports any of them. `cmd/securenetes/mcpcmd.go` is the one door between them.

## Rules of the house

1. **The binary is Go.** The whole product binary is one Go module at the repo root, `CGO_ENABLED=0`. Around it,
   each job uses its best language (ADR 0005: C for eBPF, Rust for sandbox drivers, TypeScript for the browser,
   adapters in any language in their own container); nothing is linked into the binary. The Python engine was
   retired after every piece matched it (see "Port record" below).
2. **A pack is a plug**: `Match` (does it fit, from the files), `Scan`, `Heal` (copy + re-scan + `Apply`).
   Adding a domain = adding a pack; the plugin picks it up with no other change.
3. **Contracts**: `schemas/` holds the shapes every part reads and writes (ScanResult v1; a Go test checks it).
4. **Licences** are verified offline (Ed25519). The key server (Enterprise edition) signs them; `PublicKeys` in
   `pkg/license` lists the keys a build trusts (never read from the environment).
5. **Honesty**: a domain that needs a collector says which one and shows its heal plan. Never shown as covered.
6. **Mirror first**: nothing touches real files until the heal passed the mirror; the mirror refuses any
   context with "prod".

## Where things are

| Part | Folder |
|---|---|
| Plugin (Go binary), every command | `cmd/securenetes/` |
| Packs, rules, graph, intel, heal, mirror, prove, respond, gate, report, knowledge, visualize | `internal/` |
| Licences, certificates, plans, control plane API | `pkg/license`, `pkg/plans`, `internal/api` (the key server is in the Enterprise edition) |
| CI integration | `action/` (builds the binary, `securenetes report` + `securenetes comment`) |
| MCP group: server for AI agents, and how each agent adds it | `internal/mcp/`, `mcp/`, `.claude-plugin/marketplace.json`, `gemini-extension.json` |
| Real mirror control plane | `tools/mirror-plane.sh` (etcd + kube-apiserver); CRDs embedded in the binary |
| What the team dashboard receives (`report --push`) | `pkg/dash/` (the dashboard itself is in the Enterprise edition) |
| Open-source scanners (`sweep`, `on --mode`): catalog, time-budgeted runner, parsers | `internal/scanners/` (catalog in `internal/scanners/catalog/*.yaml`) |
| Contracts | `schemas/` |

## Port record (Python -> Go, finished)

Every piece was ported at parity against the Python engine before the Python code was deleted:

| piece | proof |
|---|---|
| 42 Kubernetes rules + fixes, YAML loader (PyYAML-identical) | 3,719 real-world findings identical (Kubernetes Goat 240, kubernetes/examples 1,009, microservices-demo 183, Argo CD 1,965), plus `testdata/` edge cases |
| graph, choke points, intel (133 tools, catalog), coverage, cicd, deps, report, respond | golden files in `testdata/golden/` generated by the Python engine |
| knowledge index answers, HTML page | same fixes / byte-identical page |
| CLI | 23 commands: same text output, same JSON data, same exit codes |
| billing, control plane API | every Python test ported (forged signatures, underpay, replay, cross-tenant, refunds, install hijack, state expiry) |
| mirror, prove, respond, `on --apply` | pass against a real kube-apiserver and real Docker (CI job `mirror`) |
| Kubernetes Goat benchmark | 7/13 caught fully, 3 partly (same as Python; may only go up) |

Bugs the parity work found and fixed: a templated (non-mapping) container entry crashed the Python scan; a
`roleRef` with a null name crashed SN021; UTF-16 manifests were silently skipped by Python (an attacker could
hide a manifest by re-encoding it).

## Build and run

```sh
go test ./...
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o securenetes ./cmd/securenetes
./securenetes on examples/vulnerable
```

Measured on 8,370 real manifest files, all 42 rules, same 37,470 findings:
Python 69.4 s, Go 3.7 s (18x; 2 CPUs; parsing runs on every core, cross-object rules use a per-scan index).
