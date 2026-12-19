# Orchestration key rotation

The orchestration signing helpers load the current key from the path passed to `LoadOrCreateServerKey`.
Agent-enrolment tokens carry the SHA-256 fingerprint of that server public key.

The key, envelope, request-signing and rotation-announcement primitives are implemented in
`internal/orchestra`. Poll/heartbeat HTTP wiring and persistent agent-side key pinning are not present yet; those
belong to the API and agent integration tasks. The runbook below describes the required sequence, not a claim that
the end-to-end service rotation has been exercised.

## Rotate

1. Generate a next Ed25519 keypair in a `0600` key file and set `SN_ORCH_KEY_NEXT` to that file's path.
   The server loads it with `LoadNextServerKey`; an unset variable means rotation is not in progress.
2. Start the server with the current key and the next key. The server signs new envelopes with the
   current key and includes a signed `next_public_key` announcement in poll and heartbeat replies.
3. Agents verify the announcement with the key they already pinned. They pin the announced key only
   after signature verification.
4. Keep both public keys pinned and accept envelopes from both for at least one lease and approval
   timeout (`Lease + 60 s`, plus any in-flight HTTP retry).
5. Remove the old key only after every agent has completed or re-polled under the next key. Remove
   `SN_ORCH_KEY_NEXT`; promote it to the current key and enrolment requires no server restart dance.

Never put a private key into logs, audit details, HTTP bodies, or error strings. Key files must be
mode `0600`. If a key file is mode `0644`, Securenetes refuses to start.

# Events, audit and the live stream

Every change in the plane writes one event in the same transaction as the change (`internal/orchestra/events.go`).
A rolled-back change leaves no event and no webhook delivery. Events are numbered by one global `seq`, so a tenant's
events arrive strictly in order.

- **Read:** `Events(tenant, after, limit)` returns at most 1000 at a time.
- **Stream:** `Stream(ctx, tenant, after, send, ping)` sends the backlog, then each new event as it commits. It
  pings every 15 s while idle and ends after 10 minutes (`ErrStreamDone`); the client reconnects with the last seq
  it saw. It takes the change signal before each read, so an event committed between a read and the wait is never
  missed.
- **Live dashboard:** `Bridge(ctx, from, publish)` hands every committed event, in order, to the dashboard's live hub
  (`internal/live`, which accepts the plane's types in `live.PlaneTypes`; a test keeps the two lists equal). Events
  go to the hub room of the plane's tenant id; the dashboard shows them once the plane and the dashboard share one
  tenant id (T09).
- **Retention:** `PruneEvents(30 days)` deletes old events, except one that still has a pending webhook delivery.

The audit log is append-only and is never pruned. It grows by about 300 bytes per action. Each line holds the
SHA-256 of the line before it, with length-prefixed fields. `VerifyAudit()` walks the whole chain and names the
exact line where it breaks: a changed line, a line that does not follow the one before it, and the sequence numbers
of removed lines.

The chain alone cannot catch someone who can write the store and recomputes every later hash. To catch that, record
`AuditHead()` (seq and hash) outside the store, for example in a report or on another machine, and check it later
with `CheckAuditHead(seq, hash)`.
