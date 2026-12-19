# Repositories and how they connect

Securenetes is one public core plus a few repositories around it. Each exists for one reason. They connect only
through published contracts: no repository imports another's code, except Enterprise, which imports the public
core as a Go module.

| Repository | Visibility | Licence | What it holds | Connects through |
|---|---|---|---|---|
| `Ideolect/Securenetes` | public | Apache-2.0 | The core: engine, adapters catalogue, mirror, proof, heal, plane, agent, CLI, local console | Releases (signed checksums), `/v1` API, catalogue schema |
| `Ideolect/securenetes-enterprise` | private | proprietary | The commercial edition: hosted multi-tenant console, SSO/SCIM, compliance packs, HA plane | Imports the core's public Go packages (ADR 0003); builds `securenetes-enterprise` |
| `Ideolect/securenetes-ops` | private | none (config) | Deploy configuration and runbooks for the hosted service | Installs releases by checksum; no product code, no secrets |
| `Ideolect/ideolect-strategy` | private | none (docs) | Plans, handoff packs, roadmaps, funding documents | Nothing: people read it |

Later, when their task needs them:

| Repository | Visibility | When | Why separate |
|---|---|---|---|
| `Ideolect/securenetes-bench` | public | with N3 | Benchmark apps and answer keys are large; the core CI pulls a pinned commit |
| `Ideolect/securenetes-bench-holdout` | private | with N3 | Hidden answer keys, so scores cannot be tuned to the test |
| `Ideolect/securenetes-packs` | public | when the catalogue passes about 50 adapters | Adapter YAML released on its own schedule, signed; loaded through `$SECURENETES_SCANNERS` |
| `Ideolect/securenetes-guard` | public or private (ADR first) | after T72 | A browser extension that stops sensitive data being pasted into AI tools; JavaScript, distributed through browser stores |

## Rules

1. **Secrets live in no repository.** Use GitHub Actions secrets and the server's secret store.
2. **Customer data lives in no repository.** Reports and findings stay on the server that received them.
3. **Unfixed vulnerabilities** go through GitHub private vulnerability reporting (SECURITY.md), and are published
   after the fix.
4. **The public core never depends on a private repository**, and it is built, tested and released on its own.
5. **A new repository needs a reason in this file**, and an ADR when it changes licensing or the product split.
