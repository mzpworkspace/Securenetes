# 0003: Public `pkg/` surface, and the hosted server leaves the open core

- Status: Accepted (2026-12-20)
- Decider: the founder

## Context

The founder's direction (2026-12-20): everything in the core that belongs somewhere else moves to its own
repository and is deleted from the core. The small items have moved (PR 83, PR 85: CI tools rewritten in Go, the
hosted MCP and billing runbooks, the signing-key ceremony and repository controls now in `Securenetes-ops`).

One large part is still in the core: **Ideolect's hosted server**, `internal/billing` (7,613 lines, 56 files):
payments (UPI, Razorpay, Stripe, PayPal), GST invoices and credit notes, prepaid company keys, referral and
comeback offers, the website (`home.html`, `free.html`, `pay.html`), the team dashboard (`/app`), the AI gateway,
the live stream to the dashboard, the public certificate page, `install.sh` serving and `funding.json`. It is the
commercial service, so by ADR 0001 it belongs in the private Enterprise repository.

It cannot simply be moved: it imports `internal/agent`, `internal/assist`, `internal/dash`, `internal/license`,
`internal/live` and `internal/plans`, and Go forbids another module from importing a package under `internal/`.

## Decision (proposed)

1. **Public packages first.** Move the packages the server needs, and that are stable contracts, from `internal/`
   to `pkg/` in the core, unchanged in behaviour, with their tests:
   - `pkg/license`: licence and certificate formats, Ed25519 verify (and sign, used only by a server)
   - `pkg/plans`: plan names, limits and prices
   - `pkg/report`: the findings and graph a dashboard receives (today `internal/dash`)
   - `pkg/live`: the live event hub
   - `pkg/assist`, `pkg/agent/model`: the assistant and the model client the AI gateway wraps
   Everything else stays under `internal/`. A `pkg/` package is a promise: changing it needs a note in the release.
2. **The certificate format stays in the core** (`pkg/license`): `securenetes certify` and
   `securenetes certificate verify` keep working for everyone; only the public `/c/<id>` page moves with the server.
3. **The server moves to `Ideolect/securenetes-enterprise`** as `internal/server` (renamed from billing), with its
   tests, and is deleted from the core in the same release. Its command, `securenetes billing …`, becomes
   `securenetes-enterprise serve …`.
4. **What the open core keeps**: the whole loop on the company's machine, `license login` / `status` (a client of a
   key server, configured by URL), plan limits, certificates, `report --push` to any server that speaks the
   documented API. Free and open stays complete: nothing the loop needs leaves.
5. **The website** (the HTML pages) moves with the server. The README's screenshots of the hosted dashboard and
   website stay as product pictures.

## Consequences

- The open core becomes smaller and clearly the product; the money-making service is private, as ADR 0001 says.
- Enterprise can import the core (`go get github.com/mzpworkspace/securenetes/pkg/...`), so ADR 0001's one-way rule
  becomes real.
- Work: about 40 import paths change in the core (mechanical, compiler-checked), archtest rules move with them, the
  server's 7,613 lines and their tests move, the deploy runbook already sits in `Securenetes-ops`. Three PRs: (1)
  `pkg/` in the core, (2) the server lands in Enterprise and its CI passes against the core's `main`, (3) the core
  deletes `internal/billing` and the `billing` command. The hosted service is redeployed from the Enterprise binary
  between (2) and (3), so `securenetes.storive.in` never goes down.
- NOT RUN: none of this exists yet.

## Alternatives considered

- **Copy the shared code into Enterprise.** Rejected: two copies of licence verification drift, and ADR 0001 forbids
  copying core code into Enterprise.
- **Keep the server in the open core.** Rejected by the founder's direction and ADR 0001: payments, invoices and the
  hosted dashboard are the commercial service.
- **Make every package public.** Rejected: a public package is a promise to keep it stable; only the six above are
  needed.
