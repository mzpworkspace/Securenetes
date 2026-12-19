# Repositories and how they connect

Securenetes is one public core plus a few repositories around it. Each exists for one reason. They connect only
through published contracts: no repository imports another's code, except Enterprise, which imports the public
core as a Go module.

| Repository | Visibility | Licence | What it holds | Connects through |
|---|---|---|---|---|
| `Ideolect/Securenetes` | public | Apache-2.0 | The core: engine, adapters catalogue, mirror, proof, heal, plane, agent, CLI, local console | Releases (checksums), `/v1` API, catalogue and intel schemas |
| `Ideolect/securenetes-packs` | public | Apache-2.0 | Adapter and intel packs (YAML only), released on their own schedule | `SECURENETES_SCANNERS`, `SECURENETES_CATALOG`; its CI builds the core from `main` and loads every pack through the core's gate |
| `Ideolect/securenetes-bench` | public | Apache-2.0 | Benchmark targets and answer keys (N3) | The core's CI pulls a pinned commit |
| `Ideolect/securenetes-siem` | public | Apache-2.0 | Content for Sentinel, Splunk and Elastic that reads Securenetes' OCSF events | The OCSF export (T46) |
| `Ideolect/securenetes-guard` | public (an ADR decides before code lands) | Apache-2.0 | Browser guard that keeps sensitive data out of AI tools; recognisers run locally | The plane's policy and `/v1` API |
| `Ideolect/.github` | public | Apache-2.0 | Organisation profile and default security, contributing, conduct and support files, issue forms, PR template | GitHub applies it to every repository that has none of its own |
| `Ideolect/Securenetes-Enterprise` | internal | proprietary | The commercial edition | Imports the core's public Go packages (ADR 0003); builds `securenetes-enterprise` |
| `Ideolect/Securenetes-ops` | internal | internal | Deploy configuration and runbooks for the hosted service (the `mcp.storive.in` and billing-server runbooks, signing-key ceremony and repository controls, moved from core `deploy/` and `docs/OPERATIONS.md`); CI runs gitleaks | Installs releases by checksum; no product code, no secrets |
| `Ideolect/Ideolect-Starategy` | internal | internal | Plans, business decisions, handoff packs, team lanes | Nothing: people read it |

Still to make when N3 needs it: a private holdout set of answer keys, so scores cannot be tuned to the test.

Every satellite repository carries the `Ideolect · Securenetes` header on every file, and its CI fails a file
without it (`tools/check-mark.sh`). The core does not carry the header yet.

## Rules

1. **Secrets live in no repository.** Use GitHub Actions secrets and the server's secret store.
2. **Customer data lives in no repository.** Reports and findings stay on the server that received them.
3. **Unfixed vulnerabilities** go through GitHub private vulnerability reporting (SECURITY.md), and are published
   after the fix.
4. **The public core never depends on a private repository**, and it is built, tested and released on its own.
5. **A new repository needs a reason in this file**, and an ADR when it changes licensing or the product split.
