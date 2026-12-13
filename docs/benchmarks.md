# Benchmarks

## Setup

| | |
|---|---|
| Machine | AMD Ryzen 5 7500F (6 cores, 12 threads), WD Blue SN5100 1 TB NVMe SSD, Windows 11 Pro |
| Software | Go 1.27.4, Bastion built from this repository |
| Cluster | 3 nodes in one process (`bastion dev`), mutual TLS 1.3 between nodes, encrypted WAL, **fsync on every commit** |
| Client | `bastion bench` on the same machine, HTTPS (HTTP/2) to all three nodes, 128-byte values over 1,000 keys, 15 s per run |

All nodes and the client share one CPU and one disk, and "network" is
loopback. These numbers show what the implementation can do; they are not a
prediction for nodes on separate machines, where a round trip adds real
network latency.

## Results over the HTTPS API

| Workload | Clients | Throughput | p50 | p90 | p99 |
|---|---:|---:|---:|---:|---:|
| Writes | 128 | 20,628 writes/s | 5.57 ms | 8.01 ms | 11.0 ms |
| Linearizable reads | 64 | 38,792 reads/s | 1.01 ms | 2.50 ms | 3.68 ms |
| 50/50 mix: writes | 64 | 8,142 writes/s | 3.56 ms | 14.4 ms | 17.6 ms |
| 50/50 mix: reads | 64 | 8,167 reads/s | 1.50 ms | 3.50 ms | 14.6 ms |

No request failed in any run. Reproduce:

```sh
bastion dev --rate-limit 1000000 --rate-burst 1000000   # lift the per-IP limit: the client is one IP
BASTION_TOKEN=$(cat .bastion-dev/admin.token) bastion bench \
  --url https://127.0.0.1:8441,https://127.0.0.1:8442,https://127.0.0.1:8443 \
  --ca-file .bastion-dev/certs/ca.pem --clients 128 --reads 0 --duration 15s
```

## Results without HTTP

Go benchmarks in [`internal/node/bench_test.go`](../internal/node/bench_test.go)
call the replication layer directly on a real 3-node TLS cluster (fsync on),
with 384 concurrent callers:

| Benchmark | Median of 3 runs | Throughput |
|---|---:|---:|
| `BenchmarkReplicatedWrite` (128-byte values, via the leader) | 6.35 µs/op | ~157,000 writes/s |
| `BenchmarkLinearizableRead` (ReadIndex on a follower) | 5.04 µs/op | ~198,000 reads/s |

The first of three write runs measured 16.1 µs/op (a dev cluster was running
on the same machine at the time); the median is reported.

```sh
go test ./internal/node/ -run '^$' -bench . -benchtime 3s -count 3
```

## Why it is fast

- **Group commit.** Concurrent proposals are batched: one batch is one disk
  write, one fsync and one append message per follower. Throughput rises with
  concurrency while latency stays near one fsync plus one round trip.
- **Pipelined replication.** In the replicate state the leader streams appends
  without waiting for acknowledgements, up to 256 messages per follower.
- **Shared ReadIndex rounds.** The heartbeat round that confirms leadership for
  one read also releases every read queued before it, so concurrent reads
  share round trips. Followers then serve them from memory: reads never touch
  the disk or the log.
- **HTTP/2.** The client multiplexes requests over one connection per node.

The gap between the API and in-process numbers is the cost of HTTP, TLS, JSON
error handling, authentication and rate limiting, with the client competing
for the same CPU.

## Caveats

- One machine: no real network latency, and disk and CPU are shared.
- Windows `FlushFileBuffers` and Linux `fsync` differ in cost; expect
  different absolute numbers on Linux.
- 128-byte values and 1,000 keys: larger values shift the bottleneck to
  encryption and disk bandwidth.
- The benchmark client does not use sessions; exactly-once writes add a small
  lookup per write.
