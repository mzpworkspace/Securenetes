# Architecture decision records (ADR)

A decision that changes how Securenetes is built, licensed or run gets one short file here before the code changes.
Each file says what was decided, why, what else was considered, and what the decision costs.

## How to write one

1. Copy the template below to `docs/adr/NNNN-short-name.md`, with the next free number.
2. Open a PR with the ADR alone (or with the first change it allows). Status starts as **Proposed**.
3. The founder approves: status becomes **Accepted**, with the date. A later ADR can mark it **Superseded by NNNN**.
4. Code that follows an ADR names it in its PR ("per ADR 0001").

Never edit the decision of an accepted ADR. Write a new ADR that supersedes it.

## Template

```
# NNNN: Title

- Status: Proposed | Accepted (YYYY-MM-DD) | Superseded by NNNN
- Decider: the founder

## Context
What is true today, and what forces a decision.

## Decision
What we will do, in plain words.

## Consequences
What gets easier, what gets harder, what must change now, and what is NOT RUN or not decided yet.

## Alternatives considered
Each with the reason it lost.
```

## Index

| ADR | Title | Status |
|---|---|---|
| [0001](0001-open-core.md) | Open core: Apache-2.0 public repository, private Enterprise edition | Accepted (2026-12-19) |
| [0002](0002-storage-postgres.md) | Storage: SQLite on one machine, PostgreSQL for the hosted plane | Proposed |
| [0003](0003-public-pkg-and-hosted-server-split.md) | Public `pkg/` surface, and the hosted server leaves the open core | Accepted (2026-12-20) |
| [0004](0004-runtime-isolation-proof-primitives.md) | Runtime, isolation, proof and patch-verification primitives | Proposed |
| [0005](0005-language-per-job.md) | The right language for each job (the binary stays Go) | Accepted (2026-12-19) |
