# Threat model

This document covers the reference deployment: three Bastion nodes and Caddy
on one Docker host, reachable from the internet, running the public demo.
It follows STRIDE per trust boundary and ends with the risks that remain.

## What is protected

| Asset | Why it matters |
|---|---|
| Acknowledged data | A write that returned success must survive crashes and must not change except through the API. |
| Consistency | Clients must never observe stale or out-of-order state (linearizability), and the bank invariant must hold. |
| Availability | The cluster keeps serving with a minority of nodes down and under abusive traffic. |
| Node private keys and the CA key | Whoever holds a node key can join the cluster as that node. Whoever holds the CA key can mint any node. |
| Data encryption keys | They decrypt a node's disk. |
| API tokens and the demo session secret | They grant access to tenants, or let someone forge visitor sessions. |
| Tenant isolation | One tenant or visitor must not read or modify another's keys. |

## Actors

| Actor | Capability assumed |
|---|---|
| Anonymous internet visitor | Sends arbitrary HTTP to Caddy; can obtain demo sessions; scripts many requests from many IPs. |
| Token holder | Holds a valid token with some role and tenants; may try to exceed them. |
| Network attacker | Reads, drops, delays or injects packets between nodes or between Caddy and nodes. |
| Malicious website | Runs JavaScript in a visitor's browser and tries to make it act on Bastion. |
| Compromised node | Holds one node's certificate and key and can send anything on the peer network. |
| Stolen disk or backup | Has a copy of a node's data directory, but not its data key. |
| Host administrator | Full control of the Docker host. **Trusted**: out of scope. |

## Trust boundaries

```
 internet ──(1)──> Caddy ──(2)──> node API      node <──(3)──> node
                                     │
                                     └──(4)──> disk (WAL, snapshots)
 operator ──(5)──> secrets/, tokens file, admin token
```

## STRIDE

### (1) Internet to Caddy, and (2) Caddy to the node API

| Threat | Mitigation |
|---|---|
| **S**poofing a user | Bearer tokens: 256 random bits, compared by SHA-256 hash in constant time, never stored in plain text. Visitor sessions are HMAC-SHA256 signed with a 2-hour expiry; any modified byte is rejected (unit-tested byte by byte). |
| Spoofing the client IP to dodge rate limits | `X-Forwarded-For` is honoured only from Caddy's fixed address, and only its rightmost untrusted entry is used. Caddy itself ignores client-supplied forwarding headers. |
| Spoofing the server | Public TLS from Let's Encrypt with HSTS (2 years). Caddy verifies each node against the cluster CA, not public roots, so a public certificate cannot impersonate a node. |
| **T**ampering with requests in transit | TLS on both hops. Caddy re-encrypts to the nodes; there is no plaintext hop. |
| Cross-site request forgery | Bearer tokens are sent explicitly by script, never as cookies. Go's `CrossOriginProtection` also rejects cross-origin state-changing browser requests using `Sec-Fetch-Site` and `Origin`. |
| Cross-site scripting | The dashboard sets all text through `textContent` and never uses `innerHTML`. The CSP forbids inline and third-party scripts and styles and enforces Trusted Types, so even an injected sink cannot run script. API responses carry `default-src 'none'; sandbox`, so a JSON body opened as a page cannot run anything. |
| Clickjacking | `frame-ancestors 'none'` and `X-Frame-Options: DENY`. |
| DNS rebinding | `Host` header allow-list (421 otherwise). |
| Path tricks (`..`, percent-encoding, control characters, invalid UTF-8) | Authorization applies to the tenant and key exactly as the router decoded them, so no spelling of a path reaches data other than what was authorized. The key grammar rejects `.` and `..` segments (including percent-encoded ones), empty segments, backslashes, control characters and invalid UTF-8 (tested). |
| **R**epudiation | A structured audit log line per request: request ID, principal, role, route pattern, tenant, a hash of the key, status and latency. Values, tokens and raw keys are never logged (tested). Every request carries an `X-Request-Id`. |
| **I**nformation disclosure across tenants | Deny by default: each handler checks the principal's role against the tenant. Visitors can reach only their own playground and the read-only demo tenant (tested in both directions). |
| Disclosure through errors | Problem responses give a stable type and a human message, never stack traces or internal paths. Panics are recovered as a generic 500. The `Server` header is removed. |
| Disclosure through caches | `Cache-Control: no-store` on API responses. Compression is applied to static dashboard files only (BREACH). |
| **D**enial of service: request floods | Token buckets per client IP (IPv6 per /64), per principal, for session creation (one per 5 s per IP) and for fault injection (one per 15 s per IP), and a global budget for all visitor writes, so many IPs cannot saturate the log. |
| Denial of service: large or slow requests | Body limits (1 MiB values, 2 MiB transactions, 1 KiB fault-injection requests), header limits, and read, write and idle timeouts in Caddy and in Go (protects against slowloris). |
| Denial of service: storage | Per-tenant quotas carried inside commands. Visitor playgrounds hold at most 32 keys and 16 KiB, at most 2,000 exist (least recently written evicted), and they expire. The leader's uncommitted-log memory is bounded. |
| Denial of service: the fault buttons | One fault at a time, a cooldown, a rate limit per client IP and a fixed duration. A fault can only target one node, so a quorum always survives. Faults are Raft commands, so a node cannot be crashed outside consensus. |
| **E**levation of privilege | Roles are fixed (`admin`, `writer`, `reader`, `demo`) and checked by one function with a table test of the matrix. The token file is strictly parsed (unknown fields rejected, every record validated). A file that fails validation on reload is logged and ignored, and the tokens already loaded stay in force. |

### (3) Node to node

| Threat | Mitigation |
|---|---|
| Spoofing a node | Mutual TLS 1.3 only (TLS 1.2 and plaintext refused, tested). Both sides verify the peer's chain against the cluster CA and its SPIFFE ID. |
| A compromised node impersonating another | Every Raft message's `From` must equal the identity proven by the connection's certificate, and `To` must be the receiver; otherwise the whole batch is refused (tested with a genuine node2 certificate claiming to be node1). |
| Injecting local-only messages (for example "start an election") | Only network message types are accepted from peers. |
| A certificate from another CA, or for a node outside the membership | Refused at the TLS layer or by membership check (tested). |
| Tampering with or replaying traffic | TLS 1.3 integrity and replay protection. Raft tolerates duplicated, delayed and reordered messages, which the simulator exercises constantly. |
| Denial of service between nodes | Bounded per-peer queues that drop rather than block; message, snapshot and request size limits; server timeouts; PreVote and CheckQuorum keep a flapping or partitioned node from disrupting the leader. |
| Information disclosure | Peer traffic is encrypted. The backend Docker network is internal: nodes cannot reach the internet, so a compromised node cannot exfiltrate directly. |

### (4) Node to disk

| Threat | Mitigation |
|---|---|
| Disclosure from a stolen disk or backup | AES-256-GCM on every WAL record and snapshot; each node has its own master key; per-file keys via HKDF. Tests check that no plaintext reaches the disk. |
| Tampering with stored data | Authentication of every record, chained to the previous record and the segment header: modified, reordered, deleted or spliced records are detected and the node refuses to start (tested). |
| Using the wrong key | A key ID in each file header produces a clear "wrong key" error. |
| Torn writes and crashes | CRC32C plus tail truncation for the last record only; atomic snapshot replacement with directory fsync; crash-recovery tests in the storage package, and leader crashes under write load in the integration suite. |

### (5) Operator and secrets

| Threat | Mitigation |
|---|---|
| Secrets leaking into images or git | The Docker build context is an allow-list (only `go.mod`, `cmd/`, `internal/`, `web/`); `.gitignore` covers keys, tokens, `deploy/secrets`, `deploy/data` and `.env`. |
| Over-broad access to keys | Each node container mounts only its own key directory, read-only. The CA private key is mounted nowhere: it is used only to issue certificates. Key files are created with mode 0600 and never overwritten. |
| Running with insecure settings by mistake | Startup fails closed: no data key, no peer TLS, a certificate for a different node ID, a plaintext peer URL, a plaintext API on a non-loopback address, or demo mode without a secret all stop the node (tested). |
| Container escape and lateral movement | Non-root user, read-only root filesystem, all capabilities dropped, `no-new-privileges`, memory, CPU and PID limits, distroless image with no shell. CI checks these on the running stack. |
| Supply-chain compromise | No third-party Go dependencies; base images pinned by digest; GitHub Actions pinned by commit SHA and run with least-privilege tokens; release images signed with Sigstore and shipped with SLSA provenance and SBOMs. |

## Residual risks and non-goals

- **A trusted host.** Root on the Docker host can read every key. Splitting
  nodes across machines or cloud accounts, or using an HSM or KMS for the data
  keys, would be the next step.
- **One host is one failure domain.** Three containers on one machine tolerate
  process crashes, not machine loss. Production would place nodes on separate
  machines (the same image and configuration work across hosts).
- **Distributed denial of service.** Per-IP limits do not stop a large botnet;
  that needs an upstream service such as a CDN or cloud firewall.
- **A compromised node can still lie about its own state.** Raft tolerates
  crashes, not Byzantine nodes. A node with valid credentials could, for
  example, vote dishonestly. Mutual TLS limits who can be a node; it does not
  make the protocol Byzantine-tolerant.
- **Revoking a node certificate** requires reissuing the CA, since nodes do not
  check revocation lists. Certificates are short-lived (1 year by default) and
  reload from disk without restart, so rotation (`deploy/renew-certs.sh`) is
  routine.
- **Visitor sessions cannot be revoked individually**: they are stateless and
  expire after 2 hours. Rotating the demo secret revokes them all.
- **Metadata.** Tenant names, key lengths and access patterns are visible to
  the host and in metrics; key names appear in logs only as hashes.
