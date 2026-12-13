#!/usr/bin/env bash
# Issues new node certificates from the existing cluster CA, for example
# before the current ones expire (they are valid for one year):
#
#   ./renew-certs.sh
#
# Put the CA key back at secrets/ca-key.pem first, and move it offline again
# afterwards. Running nodes load the new certificates within 10 seconds; no
# restart is needed.
set -euo pipefail
cd "$(dirname "$0")"
if [[ ! -f .env ]]; then
  echo "run ./setup.sh first" >&2
  exit 1
fi
if [[ ! -f secrets/ca-key.pem ]]; then
  echo "secrets/ca-key.pem is missing: restore the CA key from offline storage first" >&2
  exit 1
fi
uid=$(sed -n 's/^BASTION_UID=//p' .env)
gid=$(sed -n 's/^BASTION_GID=//p' .env)
image=$(sed -n 's/^BASTION_IMAGE=//p' .env)
if [[ ! $uid =~ ^[0-9]+$ || ! $gid =~ ^[0-9]+$ ]]; then
  echo ".env does not hold a numeric BASTION_UID and BASTION_GID" >&2
  exit 1
fi

# Issue into a private directory next to secrets/ that holds only the CA. It
# is on the same file system, so the moves below are atomic renames.
umask 077
work=$(mktemp -d "$PWD/.renew-XXXXXX")
trap 'rm -rf "$work"' EXIT
cp secrets/ca.pem secrets/ca-key.pem "$work/"
if [[ $(id -u) -eq 0 ]]; then
  chown -R "$uid:$gid" "$work"
fi
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --user "$uid:$gid" \
  --volume "$work:/out" "${image:-bastion:local}" \
  certs --out /out --nodes node1,node2,node3

# A node that reads a new certificate with the old key in between keeps its
# current pair and tries again 10 seconds later.
for node in node1 node2 node3; do
  for f in peer-key.pem peer.pem api-key.pem api.pem; do
    mv -f "$work/$node/$f" "secrets/$node/$f"
  done
done

cat <<EOF
Renewed the certificates of node1, node2 and node3. Running nodes load them
within 10 seconds. Now move secrets/ca-key.pem back to offline storage.
EOF
