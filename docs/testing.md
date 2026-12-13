# Testing

Distributed systems fail in the interleavings nobody thought to write a test
for. Bastion's strategy is to generate those interleavings, check the results
against precise correctness conditions, and make every failure replayable.

## Layers

| Layer | Where | What it establishes |
|---|---|---|
| Deterministic simulation | `internal/sim` | Raft safety and linearizability under crashes, partitions and message faults |
| Checker mutation tests | `internal/sim/mutation_test.go` | the simulation can actually detect bugs |
| Linearizability checker tests | `internal/linearizability` | the checker accepts legal and rejects illegal histories |
| Raft unit tests | `internal/raft` | elections, PreVote, log repair, minority partitions, ReadIndex, flow control |
| State machine tests | `internal/kv` | conditions, transactions, sessions, quotas, snapshots, fault guardrails |
| Storage tests | `internal/storage` | crash recovery, tamper detection, compaction, snapshot install |
| Fuzzing | every decoder | no panic or unbounded allocation on hostile bytes |
| Security unit tests | `internal/auth`, `internal/ratelimit`, `internal/pki` | tokens, sessions, RBAC matrix, rate limits, proxy handling, certificates |
| API tests | `internal/api` | headers, authentication, authorization, validation, limits, logs |
| Integration tests | `internal/node` | real TLS clusters: failover without data loss, partitions, peer security, fail-closed startup |
| Deployment test | CI `deploy` job | the compose stack behind Caddy, verified with `bastion verify` before and after a certificate rotation |

## Deterministic simulation

[`internal/sim`](../internal/sim) runs a whole cluster in one goroutine:

- 3–5 Raft cores, each with its own state machine and in-memory durable
  storage;
- 6 concurrent clients issuing reads, writes, deletes and compare-and-swaps on
  a few hot keys, so operations conflict;
- a simulated clock (10 ms ticks) and network.

One seeded PRNG decides everything: message delay (up to 12 ms by default),
drops (5%), duplicates (2%), reordering, random two-way partitions, isolation
of the current leader, crashes and restarts from "disk", snapshots every 40
entries, and election timing. The same seed always produces the same run, and
`TestDeterminism` checks that.

While a run proceeds, the simulator asserts:

- **Election safety:** at most one leader per term.
- **State-machine safety:** no two nodes apply different entries at the same
  index.
- Every encoded message survives a round trip through the wire codec.

At the end it heals the network, restarts every node, lets pending operations
finish, and checks:

- **Liveness after healing:** every client operation completes.
- **Linearizability:** the full history of invocations and responses is
  checked against a sequential key-value specification.

The default `go test` runs 60 seeds in each of three scenarios — 5 nodes, 3
nodes, and a lossy network with 20% drops, 10% duplicates and 30 ms delays —
that is 180 simulated runs of 8 seconds each.

```sh
BASTION_SIM_SEEDS=2000 go test ./internal/sim/ -run TestChaos     # a longer campaign
BASTION_SIM_FIRST_SEED=1234 BASTION_SIM_SEEDS=1 go test ./internal/sim/ -run 'TestChaos$' -v   # replay one seed
```

### Does the checker have teeth?

A test suite that never fails proves nothing. The mutation tests switch on
deliberate bugs and require the simulator to report a violation:

- **Stale follower reads:** followers answer reads from local state without
  ReadIndex. Caught within a few seeds as a linearizability violation.
- **Duplicate writes:** the state machine stops deduplicating retried client
  requests. Caught as a linearizability violation.

## The linearizability checker

[`internal/linearizability`](../internal/linearizability) implements the
Wing–Gong algorithm with Lowe's memoization, the approach popularized by
Porcupine:

- The history is split per key (P-compositionality); each key is checked
  independently, which keeps the search small.
- Search state is memoized by (set of linearized operations, model state), so
  equivalent paths are explored once.
- A timeout bounds pathological histories; a timeout is reported as unknown,
  never as success.

Its own tests cover legal concurrent reads seeing either value, stale reads,
lost updates, version ordering of concurrent writes, compare-and-swap, and
independence across keys.

## Storage

The WAL tests write real files and then damage them, in both encrypted and
plaintext modes: a torn final record, corruption in an older segment, bit
flips, records reordered, deleted from the middle or spliced in from another
segment, a tampered snapshot file, a wrong key, and a crash between writing a
snapshot and recording it. Each must either recover exactly the acknowledged
prefix or refuse to start with a precise error.

## Fuzzing

| Target | Input |
|---|---|
| `FuzzDecodeBatch` | Raft message batches from the network |
| `FuzzDecodeCommand` | state machine commands |
| `FuzzRestore` | snapshots |
| `FuzzReplay` | WAL files on disk |
| `FuzzDecoder` | the wire codec primitives |

CI fuzzes each target for 60 seconds on every pull request and every push to
`main`. Locally:

```sh
go test -run '^$' -fuzz FuzzReplay -fuzztime 5m ./internal/storage/
```

## Integration tests

[`internal/node/cluster_test.go`](../internal/node/cluster_test.go) starts real
clusters on loopback with a freshly generated CA, per-node encryption keys and
mutual TLS:

- **No acknowledged write is lost:** six writers write through all nodes
  while the leader is crashed; afterwards every acknowledged write is read back
  from every node, and all replicas converge to the same state digest.
- **Partitioned leader:** with PreVote, the isolated leader's term stays below
  the majority's, and after healing every node is at the majority's term: the
  returning node did not force a new election.
- **Peer security:** no client certificate, plaintext HTTP, a certificate from
  another CA, TLS 1.2, a genuine certificate claiming another node's identity,
  and a certificate for a non-member are all refused, and the forged messages
  do not change any node's term.
- **Fail-closed startup:** six insecure configurations are refused.

## Running everything

```sh
go vet ./...
go test ./...
go test -race ./...      # Linux and macOS with cgo; CI runs it
go test -short ./...     # skips integration tests, fewer simulation seeds
```

CI also runs staticcheck, gosec, govulncheck, CodeQL, Trivy, and the
deployment test on every pull request.
