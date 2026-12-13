# Architecture

Bastion is a replicated key-value store: every node holds a full copy of the
data, and the Raft consensus protocol keeps the copies identical. A write is
acknowledged once a majority of nodes have it on disk, so the cluster survives
the loss of any minority of nodes without losing acknowledged data.

```
cmd/bastion            CLI and process entry points
  internal/node        assembles one node: TLS, transport, storage, kv server, API
    internal/api       HTTP API: routing, authentication, limits, headers, metrics
    internal/kv        replicated state machine (FSM) and the server that drives it
      internal/raft    consensus core, node driver, message codec
      internal/storage encrypted write-ahead log and snapshots
    internal/transport peer-to-peer messages over mutual TLS
```

## The Raft core

[`internal/raft`](../internal/raft) implements Raft as a pure state machine in
the style of etcd/raft. It never reads the clock, touches the disk or opens a
socket. Its inputs are:

- `Tick()`, called every 20 ms by the driver;
- `Step(msg)`, for every message received from a peer;
- `Propose`/`ProposeBatch`, to append commands;
- `ReadIndex`, to start a linearizable read.

Its output is a `Ready` value describing work for the driver: the term and vote
to persist, new log entries to persist, a snapshot to install, messages to send
and committed entries to apply. The driver calls `Advance()` when that work is
done. The simulator drives the same core with a simulated clock and network.

### Leader election

- A follower that hears nothing from a leader for a randomized election
  timeout (15–30 ticks, 300–600 ms) starts an election. Leaders send
  heartbeats every 3 ticks (60 ms).
- **PreVote.** Before incrementing its term, a would-be candidate asks whether
  peers would vote for it. Peers that still hear from a healthy leader refuse.
  Without this, a node cut off by a partition keeps bumping its term, and when
  it rejoins its high term forces the healthy leader to step down. The
  integration test `TestPartitionedLeaderRejoinsWithoutDisruption` and the
  unit test `TestWithoutPreVoteTermsInflate` show both sides.
- **CheckQuorum.** A leader that has not heard from a majority within an
  election timeout steps down. A partitioned leader therefore stops serving
  instead of answering reads with stale data.
- On election the leader appends an empty entry in its new term. Committing it
  commits everything before it (Raft §5.4.2) and proves the leader's commit
  index is current, which ReadIndex relies on.

### Replication and flow control

The leader keeps a `Progress` record per follower in one of three states:

| State | Meaning |
|---|---|
| probe | the follower's log position is unknown; send one append at a time until it matches |
| replicate | the follower is caught up; stream appends optimistically, up to 256 unacknowledged messages of at most 1 MiB each |
| snapshot | the follower needs entries already compacted away; send a snapshot, then resume from it |

When a follower rejects an append, it returns a hint (its last index, and the
term of the conflicting entry) so the leader can skip back a whole term at a
time instead of one entry per round trip.

The leader bounds the bytes of proposals it holds that are not yet committed
(64 MiB). Beyond that, proposals are refused (`503` at the API) rather than
growing memory without bound while a quorum is unavailable.

### Group commit

The server collects concurrent proposals and hands them to Raft as one batch.
One batch becomes one disk write, one fsync and one append message per
follower, so throughput grows with concurrency while latency stays near one
fsync plus one round trip.

## The node driver

[`raft.Node`](../internal/raft/node.go) runs the core on a goroutine and
processes each `Ready` strictly in this order:

1. **Persist** the term, vote, new entries and any snapshot, then fsync.
2. **Send** messages to peers.
3. **Apply** committed entries to the state machine.
4. `Advance()`.

Persisting before sending is what makes a vote or an append acknowledgement
durable: a node never tells a peer something it could forget in a crash.

## Storage

[`internal/storage`](../internal/storage) holds the Raft log in 64 MiB segment
files plus the latest snapshot.

**File header (40 bytes):** magic, format version, flags, a random 16-byte
salt and an 8-byte key ID. The key ID identifies the master key, so starting a
node with the wrong key fails with a clear error instead of a wall of
"corruption" messages.

**Records:** `length (4) | CRC32C (4) | payload`. When encryption is on (it
must be, unless explicitly disabled), the payload is `nonce (12) | AES-256-GCM
ciphertext | tag (16)`.

**Keys:** each file has its own AES key, derived with HKDF-SHA256 from the
node's master key and the file's salt (`info = "bastion/wal/v1"` or
`"bastion/snapshot/v1"`). Every record uses a fresh random nonce.

**Chained authentication.** The associated data of record *n* in segment *s*
is `s | n | tag(n-1)`, where the first record chains from the SHA-256 of the
segment header. Flipping a bit fails the tag check. So does moving a record,
copying one in from another segment or file, or deleting one from the middle
of the log: the chain no longer lines up. The storage tests do each of these
to real files.

**Recovery.** On start the node replays the snapshot and every segment. An
incomplete record at the very end of the last segment is a torn write from a
crash and is truncated. A bad record anywhere else is damage, and the node
refuses to start rather than silently dropping acknowledged data.

**Snapshots** are written to a temporary file, fsynced, renamed into place and
the directory fsynced; only then are older segments deleted. A crash at any
point leaves either the old state or the new one.

## The state machine

[`kv.FSM`](../internal/kv/fsm.go) is the replicated state. Every replica applies
the same commands in the same order and must reach the same state, so
everything it does is deterministic: no clocks (the leader stamps time into
commands), no randomness, no map iteration order in outputs.

- **Tenants and keys.** Keys are up to 512 bytes, values up to 1 MiB. A key's
  version is the index of the log entry that last wrote it. Versions are
  therefore unique and increase across the whole store, and they double as
  HTTP `ETag`s.
- **Conditions.** A write can require a key's version (compare-and-swap) or its
  existence or absence.
- **Transactions.** Up to 64 conditions and 64 writes, applied atomically: all
  or nothing.
- **Exactly-once sessions.** A client may tag a write with a client ID and a
  sequence number. The FSM remembers, per principal and client ID, the last
  sequence applied and its result. A retry of that sequence gets the original
  result without being applied again; an older sequence is refused. Retries
  after a timeout or a leader change are therefore safe.
- **Quotas** (keys, bytes, value size, sessions) travel inside each command, so
  every replica enforces identical limits even if nodes are configured
  differently.
- **Playground tenants** for demo visitors expire after a period without
  writes and are capped in number (the least recently written is evicted); the leader removes them by proposing commands, so removal
  is replicated like any other write.
- **Faults** for the demo (crash a node, isolate a node) are commands too. At
  most one is active, with a cooldown, and every replica agrees when it starts
  and ends.
- **Digest.** The FSM keeps a rolling SHA-256 over every state change and
  records checkpoints of it at fixed log indexes. Replicas that applied the
  same entries have the same checkpoints; the dashboard and `bastion verify`
  compare them to prove the replicas agree.
- **Snapshots** serialize the state in sorted order, so equal states produce
  identical bytes.

Commands use a compact binary encoding ([`internal/wire`](../internal/wire)).
Every length is checked against limits before allocation, and decoders are
fuzzed.

## Request paths

**Write.** The API validates and authorizes the request and builds a command.
On the leader, the command joins the next proposal batch and the request waits
until it is applied. On a follower, the command is forwarded over the peer
transport to the leader, which proposes it and returns the result. The client
can talk to any node.

Failures are classified so clients know whether a retry is safe:

| Outcome | Status | Safe to retry? |
|---|---|---|
| no leader reachable | 503 `no-leader` | yes: nothing was proposed |
| leader changed before the write committed | 503 `proposal-lost` | yes: it was not applied |
| connection lost after proposing | 504 `outcome-unknown` | only with the same `Bastion-Client-Id` and `Bastion-Seq` |

The server retries internally whenever it knows the command was not
proposed, and after an ambiguous failure only when the request carries a
session.

**Linearizable read** (the default). The node asks the leader for its commit
index (ReadIndex). The leader confirms it is still leader with a round of
heartbeats acknowledged by a majority, the node waits until it has applied up
to that index, then reads its local state. Reads never go through the log, and
followers serve them, which spreads read load. No clock assumptions are
involved, unlike leader leases.

**Stale read** (`?consistency=stale`): served immediately from the local
state; may lag behind the leader.

## Peer transport

[`internal/transport`](../internal/transport) carries Raft messages over HTTPS
(HTTP/2) with mutual TLS 1.3:

| Endpoint | Purpose |
|---|---|
| `POST /raft/v1/messages` | batches of Raft messages |
| `POST /raft/v1/snapshot` | streamed snapshot for `InstallSnapshot` |
| `POST /raft/v1/forward` | a follower forwarding a client command to the leader |
| `GET /raft/v1/status` | node status for the aggregated cluster view |

Each peer has a sender goroutine with a bounded queue that batches outgoing
messages; when the queue is full, messages are dropped, which Raft tolerates.

**Identity.** Every node certificate carries a SPIFFE ID,
`spiffe://bastion.internal/node/<id>`, and is verified against the cluster CA
in both directions. The receiver accepts a batch only if every message is
**from** the node the certificate proves, **to** the receiving node, and of a
type that may cross the network. A node with a valid certificate therefore
cannot impersonate another node, and no one can inject local-only messages
such as "start an election now".

## API

| Route | Who |
|---|---|
| `GET /healthz`, `GET /readyz` | anyone (liveness; readiness = replica running and a leader known) |
| `GET /v1/whoami` | any authenticated principal |
| `GET /v1/cluster` | readers and above, demo visitors |
| `GET /v1/tenants/{t}/keys?prefix=&after=&limit=` | read access to tenant `t` (paginated listing) |
| `GET /v1/tenants/{t}/keys/{key}` | read access to `t`; `?consistency=stale` for a local read |
| `PUT /v1/tenants/{t}/keys/{key}` | write access to `t`; `If-Match` / `If-None-Match: *` for conditions |
| `DELETE /v1/tenants/{t}/keys/{key}` | write access to `t` |
| `POST /v1/tenants/{t}/txn` | write access to `t` |
| `GET /metrics` | admins (Prometheus text format) |
| `POST /v1/demo/session` | anyone, rate limited (demo mode) |
| `POST /v1/chaos` | admins and demo visitors (demo mode) |
| `GET /v1/demo/bank` | any authenticated principal (demo mode) |

Responses carry `Bastion-Index` (the log index the response reflects) and, for
keys, `ETag`. Errors are RFC 9457 `application/problem+json` documents with a
stable `type` (`urn:bastion:problem:<name>`):

| Status | When |
|---|---|
| 400 | malformed input: bad key or tenant name, bad header, unknown JSON field |
| 401 / 403 | missing or invalid credentials / not permitted |
| 409 | a session sequence number older than the last one applied |
| 412 | a condition failed; the body includes `current_version` |
| 413 | value or body too large |
| 421 | `Host` header not in the allow-list |
| 429 | rate limited; `Retry-After` says when to come back |
| 503 / 504 | see the table under Request paths |
| 507 | tenant quota exhausted |

Transaction body:

```json
{
  "if":   [{"key": "a", "version": 42}, {"key": "b", "exists": false}],
  "then": [{"op": "put", "key": "b", "value": "aGVsbG8="}, {"op": "delete", "key": "a"}]
}
```

Values are base64. The response is `{"succeeded": true|false, "index": N}`:
when a condition fails, nothing is written.

## The demo

- **Bank workload** ([`internal/demo`](../internal/demo)): eight accounts start
  with 1,000 each. The leader moves random amounts between random accounts.
  Each transfer is one transaction that checks both balances' versions and
  updates both, plus a transfer counter. The invariant: the total is always
  8,000. Transfers use exactly-once sessions, so retries across leader changes
  never apply a transfer twice.
- **Dashboard** ([`web/static`](../web/static)): plain DOM code, no framework
  and no inline script or style (it runs under `require-trusted-types-for
  'script'`). It polls the cluster view and the bank once a second and shows
  each node's role, term, commit and apply indexes, whether the replicas'
  digests agree, the bank's balances and the event timeline.
- **Visitors** get a signed session on first load. It lets them read the bank,
  trigger one fault at a time (rate limited) and use a private playground
  tenant with small quotas.
