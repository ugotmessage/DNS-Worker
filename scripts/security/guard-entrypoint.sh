#!/bin/sh
# Install namespace nftables with NET_ADMIN and finite identity/capability-drop
# capabilities SETUID, SETGID and SETPCAP. Publish a root-owned
# attestation, then drop to UID 10001 with all capabilities removed.
# This process never listens and does not accept untrusted rule input.
set -eu

VALIDATE_LIB="${GUARD_VALIDATE_LIB:-/usr/local/sbin/bridge-validate.sh}"
TEMPLATE="${GUARD_NFT_TEMPLATE:-/usr/local/share/dns-worker-guard/nftables.rules.template}"
MARKER_DIR="${GUARD_MARKER_DIR:-/run/dns-worker-guard}"
MARKER="${MARKER_DIR}/ready.json"
TMP_MARKER="${MARKER_DIR}/ready.json.tmp"
RULES_FILE="${GUARD_RULES_FILE:-/tmp/dns-worker-guard.nft}"
HTTP_PORT="${DNS_WORKER_HTTP_PORT:-10080}"
SETPRIV_BIN="${SETPRIV_BIN:-/usr/bin/setpriv}"
NFT_BIN="${NFT_BIN:-/usr/sbin/nft}"

. "$VALIDATE_LIB"

remove_stale_marker() {
  rm -f "$MARKER" "$TMP_MARKER"
}

render_rules() {
  gateway="$1"
  port="$2"
  case "$port" in
    ''|*[!0-9]*) echo "[egress-guard] invalid HTTP port" >&2; return 1 ;;
  esac
  [ "$port" -eq 10080 ] || { echo "[egress-guard] HTTP port must be 10080" >&2; return 1; }
  sed -e "s/GATEWAY/${gateway}/g" -e "s/HTTP_PORT/${port}/g" "$TEMPLATE"
}

publish_marker() {
  inode=$(stat -L -c '%i' /proc/self/ns/net)
  umask 022
  cat > "$TMP_MARKER" <<EOF
{"schema":1,"ready":true,"netns_inode":${inode},"uid_after_drop":10001}
EOF
  chown 0:0 "$TMP_MARKER"
  chmod 0444 "$TMP_MARKER"
  mv -f "$TMP_MARKER" "$MARKER"
  chown 0:0 "$MARKER"
  chmod 0444 "$MARKER"
}

if [ "${GUARD_DRY_RUN:-}" = "1" ]; then
  validate_bridge
  render_rules "${DNS_WORKER_BRIDGE_GATEWAY}" "$HTTP_PORT"
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "[egress-guard] startup must begin as root to install namespace nftables" >&2
  exit 1
fi

validate_bridge
remove_stale_marker

mkdir -p "$MARKER_DIR"
render_rules "${DNS_WORKER_BRIDGE_GATEWAY}" "$HTTP_PORT" > "$RULES_FILE"
"$NFT_BIN" -f "$RULES_FILE"
rm -f "$RULES_FILE"

publish_marker

exec "$SETPRIV_BIN" \
  --reuid=10001 \
  --regid=10001 \
  --clear-groups \
  --inh-caps=-all \
  --ambient-caps=-all \
  --bounding-set=-all \
  --no-new-privs \
  -- sleep infinity
