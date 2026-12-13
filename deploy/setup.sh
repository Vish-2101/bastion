#!/usr/bin/env bash
# One-time setup of a Bastion deployment on this Docker host.
#
#   ./setup.sh <domain> <acme-email>
#
# Builds the image and creates:
#   secrets/  the cluster CA, per-node certificates and encryption keys, the
#             demo session secret and the API token store (never commit these)
#   data/     one directory per node for its encrypted log
#   caddy/    Caddy's certificates and state
#   .env      settings for docker compose (no secrets)
set -euo pipefail
cd "$(dirname "$0")"

usage="usage: ./setup.sh <domain> <acme-email>"
domain=${1:?$usage}
email=${2:?$usage}
if [[ ! $domain =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; then
  echo "not a host name: $domain" >&2
  exit 1
fi
if [[ ! $email =~ ^[^[:space:]@\"\']+@[^[:space:]@\"\']+$ ]]; then
  echo "not an email address: $email" >&2
  exit 1
fi
if [[ -e secrets || -e data ]]; then
  echo "secrets/ or data/ already exists; refusing to overwrite them." >&2
  echo "New keys would make the existing data unreadable. Remove both to start over." >&2
  exit 1
fi

# Containers never run as root: they use the caller's IDs, or a dedicated
# unprivileged ID when this script runs as root.
uid=$(id -u)
gid=$(id -g)
if [[ $uid -eq 0 ]]; then
  uid=65532
  gid=65532
fi

image=${BASTION_IMAGE:-bastion:local}
version=$(git -C .. describe --tags --always --dirty 2>/dev/null || echo dev)
docker build --build-arg VERSION="$version" --tag "$image" ..

umask 077
mkdir -p secrets/shared data/node1 data/node2 data/node3 caddy/data caddy/config
if [[ $(id -u) -eq 0 ]]; then
  chown -R "$uid:$gid" secrets data caddy
fi

# Runs the bastion CLI in a throwaway container with no network.
bastion() {
  docker run --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --user "$uid:$gid" \
    --volume "$PWD/secrets:/secrets" "$image" "$@"
}

bastion certs --out /secrets --nodes node1,node2,node3
for node in node1 node2 node3; do
  # Each node encrypts its disk under its own key.
  bastion keygen --out "/secrets/$node/data.key"
done
bastion keygen --out /secrets/shared/demo.key
cp secrets/ca.pem secrets/shared/ca.pem
admin_token=$(bastion token create --file /secrets/shared/tokens.json --name admin --role admin 2>/dev/null)
printf '%s\n' "$admin_token" > secrets/admin.token
if [[ $(id -u) -eq 0 ]]; then
  chown -R "$uid:$gid" secrets
fi

cat > .env <<EOF
# Written by setup.sh and read by docker compose. Holds no secrets.
BASTION_DOMAIN=$domain
ACME_EMAIL=$email
BASTION_UID=$uid
BASTION_GID=$gid
BASTION_IMAGE=$image
BASTION_VERSION=$version
EOF

cat <<EOF

Setup complete.
  Admin API token: secrets/admin.token (the cluster stores only its hash)
  CA private key:  secrets/ca-key.pem (nodes never read it; keep it offline,
                   it is only needed to issue new certificates)

Next: point DNS for $domain at this host, allow inbound TCP 80 and 443
(and UDP 443 for HTTP/3), then run:
  docker compose up -d --wait
EOF
