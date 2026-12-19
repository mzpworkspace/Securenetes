# 0002: Storage: SQLite on one machine, PostgreSQL for the hosted plane

- Status: Proposed
- Decider: the founder

## Context

The plane store (`internal/orchestra`) uses SQLite through `modernc.org/sqlite`: pure Go, `CGO_ENABLED=0`, WAL,
versioned migrations. That fits one machine and a company running Securenetes itself. A hosted, multi-tenant plane
with several replicas needs one shared database, point-in-time backups and cross-replica events (task T13, then T16).

## Decision (proposed)

1. **Keep SQLite as the default** for a single machine and for the open core.
2. **Add PostgreSQL as a second backend** behind the same store interface, chosen by `SN_ORCH_DB=postgres://…`.
   Same migrations, same tests, run against both backends in CI.
3. **Driver:** `github.com/jackc/pgx/v5` (MIT, pure Go, keeps `CGO_ENABLED=0`). This is a new Go dependency and needs
   the founder's written yes before T13 starts.
4. **Cross-replica live events** use PostgreSQL `LISTEN/NOTIFY`, feeding the same `Changed()` signal T04 uses.
5. **Where it runs, and backups** (managed PostgreSQL or own server, backup schedule, restore drill) are decided in
   T13 and T16.

## Consequences

- One code path, two backends: every store test runs on both, so they cannot drift.
- New dependency (`pgx`), new CI service container, and a restore drill as acceptance.
- NOT RUN: no PostgreSQL code exists yet.

## Alternatives considered

- **PostgreSQL only.** Rejected: a company running Securenetes on one machine should not need a database server.
- **SQLite only, with replication tools.** Rejected: hosted multi-replica writes need a real shared database.
