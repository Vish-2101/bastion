#!/usr/bin/env bash
# Runs a bastion admin command against this deployment's token store:
#
#   ./admin.sh token create --name ci --role writer --tenants acme --expires-in 720h
#   ./admin.sh token list
#   ./admin.sh token revoke --id tok_...
#
# Running nodes pick up token changes within seconds; no restart is needed.
set -euo pipefail
cd "$(dirname "$0")"
if [[ ! -f .env ]]; then
  echo "run ./setup.sh first" >&2
  exit 1
fi
uid=$(sed -n 's/^BASTION_UID=//p' .env)
gid=$(sed -n 's/^BASTION_GID=//p' .env)
image=$(sed -n 's/^BASTION_IMAGE=//p' .env)
exec docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --user "$uid:$gid" \
  --volume "$PWD/secrets/shared:/run/bastion/shared" \
  --env BASTION_FILE=/run/bastion/shared/tokens.json \
  "${image:-bastion:local}" "$@"
