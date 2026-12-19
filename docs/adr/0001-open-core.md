# 0001: Open core: Apache-2.0 public repository, private Enterprise edition

- Status: Accepted (2026-12-19)
- Decider: the founder (Mahammadali Palsaniya)

## Context

Until this ADR, Securenetes was described as non-profit and released under AGPL-3.0-only, with every feature free
(`plans.OpenAccess = true`). The founder now wants an open core that anyone may use and build on, and a commercial
edition that funds the work. Every commit on `main` so far was written by the founder (or by Claude on his behalf),
so he holds the copyright and may relicense future versions.

## Decision

1. **The public repository `Ideolect/Securenetes` is licensed under the Apache License 2.0** from this change on.
   v0.1.0 and v0.1.1 were released under AGPL-3.0 and stay available under it.
2. **Securenetes Enterprise lives in the private repository `Ideolect/securenetes-enterprise`**, under its own
   proprietary licence. It imports the public core as a Go module and builds its own binary.
3. **The dependency only goes one way.** The public repository never imports, embeds or calls private code, and it
   must keep working fully on its own. Enterprise code is never copied into the public repository.
4. **Securenetes is no longer described as non-profit.** The public site, README, NOTICE, CLA and funding manifest
   say "open source under Apache-2.0".
5. **Contributions** come in under Apache-2.0, with a licence to the owner for use in the commercial edition (CLA.md).
6. **Which feature goes where is decided per feature, in its own ADR.** The starting rule: what a company runs on its
   own systems (engine, adapters, mirror, proof, heal, CLI, agent, local console) is open. What Ideolect runs as a
   service, or what only large companies need (hosted multi-tenant console, SSO and SCIM, compliance evidence packs,
   high-availability plane, managed attack-agent budgets), may be Enterprise.

## Consequences

- **Easier.** Anyone can build on the core, including companies that avoid AGPL. A commercial edition can fund the
  work without closing the core.
- **Harder: Go's `internal/` rule.** A Go module cannot import another module's `internal/` packages, and almost all
  of Securenetes lives under `internal/`. Enterprise needs public extension points: interfaces and registration
  hooks in a small public `pkg/` surface. That is a separate, planned refactor (ADR 0003, to be written before it
  starts). Until then Enterprise can only wrap the released binary and its `/v1` API.
- **Must change now.** LICENSE, NOTICE, CLA.md, CONTRIBUTING.md, README, the public pages, both `funding.json` files,
  the MCP bundle manifest and CLAUDE.md. All of these are changed in the same PR as this ADR.
- **Unchanged for now.** `plans.OpenAccess = true` stays as it is: the open core stays free with no limits. Paid
  features arrive only in Enterprise, never as a gate in the public code.
- **Adapters.** Third-party tools still run unmodified in their own containers (AGPL tools such as TruffleHog
  included). The licence allow-list in the catalogue is unchanged.
- **Funding manifest.** FLOSS/fund lists the project as Apache-2.0 after this change; the founder re-submits the
  manifest if the fund asks.
- **Not legal advice.** The licence texts are the standard ones; the CLA wording should be checked by a lawyer before
  outside contributions are accepted.

## Alternatives considered

- **Stay AGPL, everything public.** Rejected: it does not fund the work, and some companies avoid AGPL entirely.
- **AGPL core plus commercial licence (dual licensing).** Rejected for now: it keeps the AGPL barrier for adopters.
- **Business Source Licence or similar.** Rejected: not an open-source licence, so it loses community trust and the
  open-source funds.
- **Everything private.** Rejected: a security product nobody can read is harder to trust.
