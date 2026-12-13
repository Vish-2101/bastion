# Deployment

The reference deployment runs three Bastion nodes behind Caddy on one Linux
host with Docker. Caddy obtains a public certificate from Let's Encrypt,
balances requests over the nodes and takes failed nodes out of rotation.

```
internet ─► Caddy :80/:443 ─► node1/node2/node3 :8443 (HTTPS, cluster CA)
                               node ◄─► node :7000 (mutual TLS)
```

## Requirements

- A Linux host with Docker Engine and the Compose v2 plugin. 2 vCPUs and 2 GB
  of RAM are plenty for the demo.
- A DNS name pointing at the host (an `A` record, and `AAAA` if it has IPv6).
- Inbound TCP 80 and 443, and UDP 443 for HTTP/3. Port 80 is needed for the
  ACME challenge and the redirect to HTTPS.

Lock down the host itself: SSH with keys only, automatic security updates,
and a firewall allowing only 22, 80 and 443. For example, with `ufw`:

```sh
sudo ufw default deny incoming
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp && sudo ufw allow 443/tcp && sudo ufw allow 443/udp
sudo ufw enable
```

Ports published by Docker bypass `ufw`'s `INPUT` chain. Only Caddy publishes
ports here, so the nodes stay unreachable from outside either way.

## First start

```sh
git clone https://github.com/Vish-2101/bastion && cd bastion/deploy
bash setup.sh bastion.example.com you@example.com
docker compose up -d --wait
```

`setup.sh` builds the image and creates, with mode 0600/0700:

| Path | Contents | Mounted into |
|---|---|---|
| `secrets/ca.pem`, `secrets/ca-key.pem` | the cluster CA | nowhere (the key is only for issuing) |
| `secrets/nodeN/` | node N's peer and API certificates and keys, its data key | node N only, read-only |
| `secrets/shared/` | CA certificate, demo session secret, token store | all nodes, read-only |
| `secrets/admin.token` | the first admin token (the cluster stores only its hash) | nowhere |
| `data/nodeN/` | node N's encrypted log and snapshots | node N |
| `caddy/` | Caddy's certificates and state | Caddy |
| `.env` | domain, ACME email, container user ID (no secrets) | read by Compose |

Then, from any machine:

```sh
bastion verify --url https://bastion.example.com
```

It checks TLS and security headers, authentication, a write and a
linearizable read, crashes the leader, and confirms that a new leader is
elected, no data is lost and the crashed node rejoins with identical state.
`--chaos=false` skips the crash.

**Move the CA key offline** (`secrets/ca-key.pem`) once setup is done, for
example to a password manager or an encrypted USB drive. It is needed again
only to issue certificates.

## Tokens

```sh
./admin.sh token create --name ci --role writer --tenants acme --expires-in 720h
./admin.sh token list
./admin.sh token revoke --id tok_XXXXXXXX
```

The token is printed once. Nodes reload the token store within 5 seconds; no
restart is needed. Roles: `admin` (everything), `writer` and `reader` (scoped
to the listed tenants, or `*`).

## Operations

**Logs.** `docker compose logs -f node1`. Each request produces one JSON line
with the request ID, principal, route, tenant, a hash of the key, status and
latency, never values or tokens.

**Metrics.** `GET /metrics` with an admin token returns Prometheus text:
`bastion_raft_term`, `bastion_raft_is_leader`, the commit, applied, last and
snapshot indexes, `bastion_kv_keys` and `bastion_kv_bytes`,
`bastion_http_requests_total` and the `bastion_http_request_duration_seconds`
histogram by route, `bastion_auth_failures_total`,
`bastion_rate_limited_total`, and transport drop and rejection counters. To
scrape it, run Prometheus on the `backend` network with its own admin token
and the cluster CA, and add `node1,node2,node3` to `BASTION_ALLOWED_HOSTS`
(nodes answer only to listed host names). Useful alerts: no leader for 10 s, a node's applied index falling
behind, rising auth failures or transport rejections.

**Health.** `GET /healthz` (process alive) and `GET /readyz` (replica running
and a leader known) need no authentication. Docker uses `bastion healthcheck`,
and Caddy probes `/readyz` every 2 seconds.

**Backups.** Each node's `data/` directory is encrypted with that node's key,
so copies are safe to store off-site. Back up `secrets/` separately and more
carefully: without the keys, the data cannot be read. Stop the stack while
copying, so the three nodes are captured at the same moment:

```sh
docker compose stop
tar -czf "data-$(date +%F).tgz" data          # encrypted: fine to store off-site
tar -czf "secrets-$(date +%F).tgz" secrets    # keep apart from the data, offline
docker compose start
```

Restore the whole cluster at once, from one backup: stop the stack, put back
`data/` (and `secrets/` if it was lost), and start it. Never roll back a single
node while the others run: Raft relies on a node never forgetting a vote or a
log entry it has acknowledged, and a rolled-back node can cause acknowledged
writes to be lost. For the same reason, a node that lost its data must not
rejoin with an empty directory under its old identity. Replacing a node needs
a membership change, which Bastion does not implement yet; restore the whole
cluster from a backup instead.

**Upgrades.** Pull the new code and rebuild, then restart one node at a time,
so a quorum stays up:

```sh
git pull && BASTION_VERSION=$(git describe --tags --always) docker compose build
for n in node1 node2 node3; do docker compose up -d --no-deps --wait "$n"; done
docker compose up -d caddy
```

**Certificate rotation.** Node certificates are valid for one year, and a
node starting with less than 14 days left logs a warning. To renew them, put
the CA key back at `secrets/ca-key.pem` and run:

```sh
./renew-certs.sh
```

It issues new certificates from the same CA in a throwaway, unprivileged
container and swaps them in with atomic renames. Nodes reload certificates
from disk within 10 seconds, without restarting. Then move the CA key offline
again. The CA itself is valid for five years; replacing it means new
certificates for every node and a restart of the whole stack.

**Revoking access.** Revoke tokens with `admin.sh`. To invalidate every visitor
session at once, rotate the demo secret and restart the nodes (the API is
unavailable for a few seconds):

```sh
./admin.sh keygen --out /run/bastion/shared/demo.key.new
mv secrets/shared/demo.key.new secrets/shared/demo.key
docker compose restart node1 node2 node3
```

## Configuration

Every `bastion server` flag can be set through an environment variable:
`--data-dir` is `BASTION_DATA_DIR`. `deploy/compose.yaml` sets them; the
important ones:

| Variable | Meaning |
|---|---|
| `BASTION_ID`, `BASTION_PEERS` | this node's ID and every member as `id=https://host:port` |
| `BASTION_DATA_KEY_FILE` | the 256-bit encryption key; required unless `--insecure-no-encryption` |
| `BASTION_CA_FILE`, `BASTION_PEER_CERT_FILE`, `BASTION_PEER_KEY_FILE` | mutual TLS between nodes; required |
| `BASTION_API_CERT_FILE`, `BASTION_API_KEY_FILE` | HTTPS for the API; plaintext is allowed only on loopback |
| `BASTION_TOKENS_FILE` | the token store |
| `BASTION_DEMO`, `BASTION_DEMO_SECRET_FILE` | the public demo: dashboard, visitor sessions, fault buttons, bank workload |
| `BASTION_TRUSTED_PROXIES` | addresses allowed to set `X-Forwarded-For` (Caddy's) |
| `BASTION_ALLOWED_HOSTS` | `Host` names the API answers to |
| `BASTION_RATE_LIMIT`, `BASTION_RATE_BURST` | per-IP request rate (default 50/s, burst 100) |
| `BASTION_SNAPSHOT_ENTRIES` | snapshot and compact the log every N entries (default 10,000) |

Without the demo (`BASTION_DEMO=false`), the dashboard, visitor sessions,
fault injection and the bank workload are switched off, every request except
`/healthz` and `/readyz` needs a token, and `bastion verify` (which uses a
visitor session) cannot run.

## Behind another proxy or CDN

If Caddy itself sits behind a CDN or cloud load balancer, add the upstream's
address ranges to Caddy's `trusted_proxies` server option, or Caddy will treat
the CDN's addresses as the clients and rate limits will apply to the CDN.

## Across several machines

The same image runs one node per machine. Give each node a DNS name equal to
its ID on a private network (WireGuard, a cloud VPC, Tailscale), point
`BASTION_PEERS` at those names, expose port 7000 only on that network, and run
a Caddy instance or cloud load balancer in front of the three APIs. Peer
certificates name the node IDs, and peers check both the DNS name and the
SPIFFE identity.
