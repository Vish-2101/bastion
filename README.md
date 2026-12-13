# Bastion

**A fault-tolerant, encrypted key-value store built from first principles in Go.**
Raft consensus written from scratch, an authenticated-encryption write-ahead log,
linearizable reads and exactly-once writes — verified by a deterministic cluster
simulator with a linearizability checker, and hardened to run on the public
internet with a live fault-injection demo.

[![CI](https://github.com/Vish-2101/bastion/actions/workflows/ci.yml/badge.svg)](https://github.com/Vish-2101/bastion/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Vish-2101/bastion/actions/workflows/codeql.yml/badge.svg)](https://github.com/Vish-2101/bastion/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Vish-2101/bastion/badge)](https://scorecard.dev/viewer/?uri=github.com/Vish-2101/bastion)

> **Live demo:** `https://bastion.example.com` — crash or partition the leader
> from your browser and watch the cluster elect a new one while a bank-transfer
> workload keeps running and its invariant (money is never created or lost)
> holds.

- **Zero third-party Go dependencies.** Consensus, storage, the linearizability
  checker and the HTTP API use only the standard library.
- **~12,000 lines of Go plus ~2,600 lines of tests**, one static binary, one
  distroless container image.

## What's inside

| Area | What it does |
|---|---|
| **Raft** ([`internal/raft`](internal/raft)) | Deterministic core in the etcd style (`Ready`/`Advance`): leader election with **PreVote** and **CheckQuorum**, log replication with per-follower flow control (probe / replicate / snapshot states, inflight windows), fast log backtracking, leader no-op on election, **ReadIndex** reads (served by followers too), snapshots and `InstallSnapshot`, log compaction, bounded uncommitted log, batched proposals (group commit). |
| **Storage** ([`internal/storage`](internal/storage)) | Segmented write-ahead log, **AES-256-GCM** with a per-file key derived by HKDF-SHA256; each record's authentication covers its position and the previous record's tag, so reordered, deleted or spliced records are detected, not just flipped bits. CRC32C, torn-write repair on recovery, atomic snapshots. |
| **State machine** ([`internal/kv`](internal/kv)) | Multi-tenant keys whose version is the Raft log index (exposed as an HTTP `ETag`), compare-and-swap, multi-key atomic transactions, **exactly-once** client sessions, per-tenant quotas, a rolling SHA-256 digest of the state for cross-replica verification, deterministic snapshots. |
| **API** ([`internal/api`](internal/api)) | REST over HTTPS: `PUT`/`GET`/`DELETE` keys, conditional writes with `If-Match`/`If-None-Match`, transactions, linearizable (default) or stale reads, RFC 9457 problem responses, Prometheus metrics. Writes are forwarded to the leader from any node. |
| **Security** | Mutual TLS 1.3 between nodes with SPIFFE identities bound to Raft sender IDs, hashed bearer tokens with role-based access, signed visitor sessions, layered rate limits, strict CSP with Trusted Types, encryption at rest, fail-closed startup, secret-free audit logs. See the [threat model](docs/threat-model.md). |
| **Demo** ([`internal/demo`](internal/demo), [`web`](web)) | A dashboard showing every replica's term, log and state digest, a bank-transfer workload checked for consistency, and buttons that crash or partition the leader. Faults go through the Raft log, so every node agrees on them. |
| **Verification** ([`internal/sim`](internal/sim), [`internal/linearizability`](internal/linearizability)) | Deterministic simulation of whole clusters under crashes, partitions, message loss, duplication and reordering, with online safety checks and a linearizability check of every client history. Mutation tests prove the checker catches injected bugs. |

## Try it in 30 seconds

```sh
go run ./cmd/bastion dev --plaintext
```

This starts three nodes in one process (real mutual TLS between them, encrypted
storage in `.bastion-dev/`). Open <http://127.0.0.1:8441/>, press **Crash
leader** and watch a new leader take over; the crashed node restarts from its
encrypted log 15 seconds later and catches up.

Then check the cluster end to end from another terminal — TLS, headers,
authentication, read-your-writes, failover, recovery and replica agreement:

```sh
go run ./cmd/bastion verify --url http://127.0.0.1:8441
```

## Architecture

```mermaid
flowchart LR
    U[Browser or API client] -- HTTPS --> C[Caddy<br/>public TLS, load balancing,<br/>health checks]
    subgraph backend [internal network, no route to the internet]
        C -- HTTPS, cluster CA --> N1[node1]
        C --> N2[node2]
        C --> N3[node3]
        N1 <-- mTLS + SPIFFE IDs --> N2
        N2 <-- mTLS --> N3
        N1 <-- mTLS --> N3
    end
```

Inside each node:

```mermaid
flowchart TB
    A[HTTP API<br/>auth, RBAC, rate limits,<br/>validation, audit log] --> K[kv.Server<br/>proposals, leader forwarding,<br/>ReadIndex reads]
    K --> R[Raft core<br/>pure, deterministic]
    R -- Ready --> D[node driver]
    D -- 1 persist --> W[(encrypted WAL<br/>and snapshots)]
    D -- 2 send --> T[peer transport<br/>mutual TLS]
    D -- 3 apply --> F[state machine<br/>tenants, versions, txns,<br/>sessions, digest]
```

The Raft core never touches the clock, disk or network: it consumes messages
and ticks and emits what to persist, send and apply. The same core runs in
production and in the simulator. Details: [docs/architecture.md](docs/architecture.md).

## How correctness is checked

| Layer | Technique |
|---|---|
| Whole-cluster behaviour | [Deterministic simulation](internal/sim): 3–5 Raft nodes, their state machines and concurrent clients in one goroutine on a simulated clock and network. One seed drives every random choice — message delay, drop and duplication, partitions, leader isolation, crashes with restart from disk, election timing — so a failing seed replays exactly. Each run checks **election safety** and **state-machine safety** online and **linearizability** of the full client history at the end. 180 seeded runs per `go test`; thousands with `BASTION_SIM_SEEDS`. |
| The checker itself | [Mutation tests](internal/sim/mutation_test.go) inject a stale-read bug and a duplicate-write bug and require the simulator to catch them. |
| Raft | [Unit tests](internal/raft/raft_test.go) for elections, log repair, minority partitions, PreVote, ReadIndex and flow control. |
| Storage | [Crash and tamper tests](internal/storage/wal_test.go): torn tails, bit flips, record reordering, deletion and splicing, wrong keys, crashes during compaction and snapshot install. |
| Decoders | Native Go fuzzing of every byte format reachable from the network or disk (Raft messages, commands, snapshots, the WAL). |
| Real clusters | [Integration tests](internal/node/cluster_test.go) start TLS clusters on loopback: no acknowledged write is lost when the leader crashes under concurrent load, PreVote keeps a partitioned leader from disrupting the cluster, forged and foreign peer traffic is refused. |
| Deployment | CI builds the image, starts the compose stack behind Caddy and runs `bastion verify` through it, including a leader crash. |

More in [docs/testing.md](docs/testing.md).

## Performance

Three nodes on one desktop (AMD Ryzen 5 7500F, NVMe SSD, Windows 11), **fsync
on every commit**, mutual TLS between nodes, HTTPS API:

| Workload | Throughput | p50 | p99 |
|---|---:|---:|---:|
| Writes, 128 clients | 20,600 writes/s | 5.6 ms | 11.0 ms |
| Linearizable reads, 64 clients | 38,800 reads/s | 1.0 ms | 3.7 ms |
| 50/50 mix, 64 clients | 16,300 ops/s | 3.6 ms / 1.5 ms | 17.6 ms / 14.6 ms |
| Replicated writes, in-process (no HTTP) | ~157,000 writes/s | | |
| Follower ReadIndex reads, in-process | ~198,000 reads/s | | |

Group commit turns many concurrent proposals into one fsync and one replication
round; concurrent reads share ReadIndex heartbeat rounds. All nodes
share one CPU and disk, so these are not distributed-network numbers.
Methodology and caveats: [docs/benchmarks.md](docs/benchmarks.md).

## Security

Designed to sit on the public internet with anonymous visitors pressing fault
buttons:

- **Node to node:** mutual TLS 1.3 only; each node's certificate carries a
  SPIFFE ID, and every Raft message must claim the sender its certificate
  proves. Local-only message types are refused from the network.
- **Clients:** bearer tokens (256-bit, stored as SHA-256 hashes, revocable
  without restart) with `admin`/`writer`/`reader` roles scoped to tenants;
  anonymous visitors get HMAC-signed, expiring sessions confined to a private
  playground with small quotas.
- **Abuse:** token-bucket limits per client IP (IPv6 per /64), per principal,
  for session creation and for fault injection, plus a global budget for
  visitor writes; request size limits; server timeouts.
- **Browser:** strict CSP (no inline code, Trusted Types), framing denied,
  HSTS, COOP/COEP/CORP, cross-origin write protection, Host allow-list against
  DNS rebinding.
- **Data:** AES-256-GCM at rest with per-node keys; startup fails closed if
  encryption, peer TLS or a matching certificate identity is missing.
- **Supply chain:** no dependencies, actions pinned to commit SHAs, digest-pinned
  base images, CodeQL, gosec, staticcheck, govulncheck, Trivy, OpenSSF
  Scorecard, signed releases with SLSA provenance and SBOMs.

[Threat model (STRIDE)](docs/threat-model.md) ·
[Control checklist (OWASP ASVS / API Top 10)](docs/security-checklist.md) ·
[Reporting vulnerabilities](SECURITY.md)

## Deploy

Any Linux host with Docker and a DNS name:

```sh
git clone https://github.com/Vish-2101/bastion && cd bastion/deploy
bash setup.sh bastion.example.com you@example.com   # image, CA, certificates, keys, admin token
docker compose up -d --wait                          # three nodes behind Caddy, HTTPS via Let's Encrypt
bastion verify --url https://bastion.example.com     # from anywhere
```

Every container runs unprivileged with a read-only root filesystem and no
capabilities; the nodes have no route to the internet. Operations (tokens,
backups, upgrades, certificate rotation, monitoring):
[docs/deployment.md](docs/deployment.md).

## API in brief

```sh
export BASTION_TOKEN=bst_...    # from "bastion token create" or deploy/secrets/admin.token
H="Authorization: Bearer $BASTION_TOKEN"

curl -X PUT  -H "$H" --data 'hello' https://HOST/v1/tenants/acme/keys/greeting     # → ETag: "42"
curl         -H "$H"                https://HOST/v1/tenants/acme/keys/greeting     # linearizable read
curl -X PUT  -H "$H" -H 'If-Match: "42"' --data 'hi' https://HOST/v1/tenants/acme/keys/greeting   # compare-and-swap
curl -X POST -H "$H" -H 'Content-Type: application/json' https://HOST/v1/tenants/acme/txn \
  --data '{"if":[{"key":"a","version":42}],"then":[{"op":"put","key":"b","value":"aGk="},{"op":"delete","key":"a"}]}'
```

Retries are safe with `Bastion-Client-Id` and `Bastion-Seq` headers: the cluster
applies each sequence number once and replays the original result. The
`bastion kv`, `bastion bench` and `bastion verify` commands wrap the API.
Reference: [docs/architecture.md#api](docs/architecture.md#api).

## Repository layout

```
cmd/bastion/            the single binary: server, dev, certs, keygen, token, kv, bench, verify
internal/raft/          Raft consensus core, log, flow control, ReadIndex, node driver, codec
internal/storage/       encrypted write-ahead log and snapshots
internal/kv/            replicated state machine, server, leader forwarding, chaos
internal/transport/     peer transport over mutual TLS
internal/api/           HTTP API, auth middleware, rate limits, security headers, metrics
internal/auth/          tokens, roles, demo sessions
internal/ratelimit/     token buckets, client IP resolution behind proxies
internal/tlsutil, pki/  certificate loading, hot reload, SPIFFE identities, CA tooling
internal/demo/          bank-transfer workload and its invariant
internal/sim/           deterministic cluster simulator
internal/linearizability/  linearizability checker
internal/node/          wires a node together; integration tests and benchmarks
web/                    dashboard (no frameworks, no inline code)
deploy/                 compose stack, Caddyfile, setup and admin scripts
docs/                   architecture, testing, benchmarks, deployment, threat model
```

## Development

```sh
go test ./...                                    # everything (about 20 s)
go test -race ./...                              # needs cgo; CI runs it on Linux
BASTION_SIM_SEEDS=1000 go test ./internal/sim/   # a longer simulation campaign
go test -run '^$' -fuzz FuzzReplay ./internal/storage/
go test -run '^$' -bench . ./internal/node/
```

## Design decisions and limits

- **Raft from scratch, shaped like etcd/raft.** A pure state machine separates
  the protocol from I/O, which is what makes deterministic simulation possible.
- **ReadIndex, not leader leases:** linearizable reads never depend on bounded
  clock drift.
- **The version of a key is the log index that wrote it,** so versions are
  globally ordered and compare-and-swap needs no extra state.
- **Faults are commands in the Raft log:** every replica agrees when a fault
  starts and ends, and the demo cannot be driven into inconsistent states.
- **Limits:** static membership (no joint consensus yet); one Raft group (no
  sharding); the state machine is in memory and snapshots are full copies, so
  the dataset must fit in RAM.

## License

[MIT](LICENSE)
