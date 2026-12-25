#!/bin/sh
# Guard health: root-owned attestation, matching netns inode, UID 10001,
# and dropped capabilities. Does not require NET_ADMIN after the privilege drop.
set -eu

MARKER="${GUARD_MARKER_DIR:-/run/dns-worker-guard}/ready.json"

if [ ! -e "$MARKER" ]; then
  echo "[egress-guard health] attestation marker is missing" >&2
  exit 1
fi
if [ -L "$MARKER" ]; then
  echo "[egress-guard health] attestation marker must not be a symlink" >&2
  exit 1
fi
if [ ! -f "$MARKER" ]; then
  echo "[egress-guard health] attestation marker must be a regular file" >&2
  exit 1
fi

owner=$(stat -c '%u' "$MARKER")
mode=$(stat -c '%a' "$MARKER")
[ "$owner" = "0" ] || { echo "[egress-guard health] attestation marker must be root-owned" >&2; exit 1; }
[ "$mode" = "444" ] || { echo "[egress-guard health] attestation marker must be mode 0444" >&2; exit 1; }

inode=$(stat -L -c '%i' /proc/self/ns/net)
# Marker is a tiny fixed JSON object; extract the inode without evaluating secrets.
marked=$(sed -n 's/.*"netns_inode":\([0-9][0-9]*\).*/\1/p' "$MARKER")
[ -n "$marked" ] && [ "$marked" = "$inode" ] || { echo "[egress-guard health] netns inode mismatch" >&2; exit 1; }

uid1=$(awk '/^Uid:/ { print $2 }' /proc/1/status)
[ "$uid1" = "10001" ] || { echo "[egress-guard health] guard PID 1 must be UID 10001" >&2; exit 1; }

nnp=$(awk '/^NoNewPrivs:/ { print $2 }' /proc/1/status)
[ "$nnp" = "1" ] || { echo "[egress-guard health] no-new-privileges is required" >&2; exit 1; }

for cap in CapInh CapPrm CapEff CapBnd CapAmb; do
  value=$(awk -v key="${cap}:" '$1 == key { print $2 }' /proc/1/status)
  echo "$value" | grep -Eq '^0+$' || { echo "[egress-guard health] capabilities must be dropped" >&2; exit 1; }
done
