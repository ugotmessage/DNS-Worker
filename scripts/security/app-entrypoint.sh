#!/bin/sh
# Fail closed unless the standalone preflight succeeds, then replace this
# process with the Bun serverfull bundle. No secret values are printed.
set -eu

# SQLite, WAL/SHM and snapshots must remain private after creation and restart.
umask 077

BUN_BIN="${BUN_BIN:-/usr/local/bin/bun}"
PREFLIGHT="${DNS_WORKER_PREFLIGHT:-/opt/dns-worker-security/app-preflight.mjs}"
BUNDLE="${DNS_WORKER_BUNDLE:-/app/dist/serverfull.mjs}"

if [ ! -x "$BUN_BIN" ]; then
  echo "[dns-worker] bun runtime is missing" >&2
  exit 1
fi
if [ ! -f "$PREFLIGHT" ]; then
  echo "[dns-worker] preflight script is missing" >&2
  exit 1
fi
if [ ! -f "$BUNDLE" ]; then
  echo "[dns-worker] server bundle is missing" >&2
  exit 1
fi
if [ ! -f /app/.env.serverfull ]; then
  echo "[dns-worker] canonical .env.serverfull template is missing" >&2
  exit 1
fi
if [ -e /app/.env ]; then
  echo "[dns-worker] refusing to start with a baked-in .env file" >&2
  exit 1
fi

"$BUN_BIN" "$PREFLIGHT"
exec "$BUN_BIN" "$BUNDLE"
