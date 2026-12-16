#!/bin/sh
# Offline ownership migration for the default hardened Compose volumes.
# Root is used only during this helper. The app never chowns at startup.
# Exact volume names only. No chmod 777. Never regenerates or rotates the JWT secret.
# Migration never performs automatic JWT rotation: encrypted rows, Access keys,
# and snapshot ciphertext stay bound to the existing persistent secret.
set -eu

usage() {
  cat <<'EOF'
Usage:
  migrate-volume-ownership.sh --project NAME --backup-dir DIR [--image IMAGE] [--dry-run]
  migrate-volume-ownership.sh --inspect-tree DIR

Stops nothing automatically. Every container that currently mounts the exact
data or config volume must already be stopped, including non-Compose containers.

Required:
  --project NAME     Compose project; volumes are NAME_dns_worker_data and
                     NAME_dns_worker_config only
  --backup-dir DIR   Absolute host directory. Existing backup sets are never
                     overwritten.

Optional:
  --image IMAGE      Local Bun app image for SQLite PRAGMA integrity_check
                     (default: dns-worker-local:dev). If that image is absent,
                     the pinned Node 22 builder image is used. Images are never
                     pulled during migration.
  --dry-run          Print the exact volume names, image, and backup directory.
  --inspect-tree DIR Local read-only tree scan used by tests. Rejects symlinks,
                     hardlinked files, and special files. Does not talk to Docker.

What the real run does:
  1. Refuse any running container mounting the data or config volume
  2. Reject symlink / hardlink / special-file escape in both volumes
  3. Back up the entire data and config trees before any mutation
     (files mode 0600; backup directory 0700)
  4. Run SQLite PRAGMA integrity_check on an offline copy so a read-only WAL
     lock cannot mutate the live database
  5. If a database exists, require a strong persistent .jwt_secret and explain
     that this helper never performs automatic JWT rotation or regeneration
  6. Recursively set data directories 0700 and files 0600, UID/GID 10001
  7. Leave config content, ownership, and modes unchanged

Helper containers run as root only with finite capabilities, --network none,
--read-only rootfs, and no-new-privileges. Pinned helper images:
  debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
  node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
EOF
}

PROJECT=""
BACKUP_DIR=""
APP_IMAGE="dns-worker-local:dev"
DRY_RUN=0
INSPECT_TREE=""

HELPER_IMAGE='debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0'
NODE_IMAGE='node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070'
APP_UID=10001
APP_GID=10001
MIN_JWT_SECRET_LENGTH=32

fail() {
  echo "[migrate] $1" >&2
  exit 1
}

shellquote() {
  # Single-quote a path/value for inclusion in a generated command line.
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

normalize_abs_dir() {
  path=$1
  case "$path" in
    /*) ;;
    *) fail "backup directory must be an absolute path" ;;
  esac
  newline='
'
  case "$path" in
    *"$newline"*|*'	'*) fail "backup directory must not contain control characters" ;;
    *:*) fail "backup directory must not contain ':'" ;;
  esac
  while [ "$path" != "/" ]; do
    case "$path" in
      */) path=${path%/} ;;
      *) break ;;
    esac
  done
  printf '%s' "$path"
}

validate_image_ref() {
  ref=$1
  [ -n "$ref" ] || fail "image reference is empty"
  case "$ref" in
    *[!A-Za-z0-9._:/@-]*) fail "image reference contains unsupported characters" ;;
  esac
}

file_nlink() {
  path=$1
  if stat -c '%h' "$path" >/dev/null 2>&1; then
    stat -c '%h' "$path"
  else
    stat -f '%l' "$path"
  fi
}

reject_unsafe_tree() {
  root=$1
  [ -n "$root" ] || fail "tree root is empty"
  if [ -L "$root" ]; then
    fail "refusing symlink volume or tree root"
  fi
  if [ ! -d "$root" ]; then
    fail "volume tree root must be a directory"
  fi
  unsafe=$(find "$root" \( -type l -o -type b -o -type c -o -type p -o -type s \) -print)
  if [ -n "$unsafe" ]; then
    fail "refusing symlink or special file in volume tree"
  fi
  other=$(find "$root" ! -type d ! -type f -print)
  if [ -n "$other" ]; then
    fail "refusing unexpected file type in volume tree"
  fi
  hard=$(find "$root" -type f ! -links 1 -print)
  if [ -n "$hard" ]; then
    fail "refusing hardlinked file in volume tree"
  fi
}

is_placeholder_jwt() {
  secret=$1
  case "$secret" in
    your_secure_random_string_here|\
    您的随机安全JWT密钥|\
    您的隨機安全JWT金鑰|\
    replace_with_a_secure_random_jwt_secret_string_32chars_min)
      return 0
      ;;
  esac
  return 1
}

require_strong_persistent_secret() {
  data_root=$1
  db="$data_root/dns_worker.sqlite"
  secret_file="$data_root/.jwt_secret"
  if [ ! -e "$db" ] && [ ! -e "$secret_file" ]; then
    return 0
  fi
  if [ -e "$db" ]; then
    if [ -L "$db" ] || [ ! -f "$db" ]; then
      fail "database path must be a regular file"
    fi
    if [ "$(file_nlink "$db")" != "1" ]; then
      fail "database file must not be hardlinked"
    fi
  fi
  if [ -e "$db" ] && [ ! -e "$secret_file" ]; then
    echo "[migrate] existing database is present without a persistent JWT secret" >&2
    echo "[migrate] refusing silent regeneration and no automatic JWT rotation is performed" >&2
    echo "[migrate] encrypted data, Access keys, and snapshots cannot be recovered if the secret is replaced" >&2
    exit 1
  fi
  if [ -e "$secret_file" ]; then
    if [ -L "$secret_file" ] || [ ! -f "$secret_file" ]; then
      fail "JWT secret must be a regular file"
    fi
    if [ "$(file_nlink "$secret_file")" != "1" ]; then
      fail "JWT secret must not be hardlinked"
    fi
    secret=$(tr -d '\r' < "$secret_file" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
    if [ -z "$secret" ]; then
      fail "JWT secret file is empty; refusing regeneration and no automatic JWT rotation"
    fi
    if is_placeholder_jwt "$secret"; then
      fail "JWT secret is a documentation placeholder; refusing migration without an explicit key-migration procedure. No automatic JWT rotation."
    fi
    secret_len=$(printf '%s' "$secret" | wc -c | tr -d ' ')
    if [ "$secret_len" -lt "$MIN_JWT_SECRET_LENGTH" ]; then
      fail "persistent JWT secret is weaker than ${MIN_JWT_SECRET_LENGTH} characters; refusing silent regeneration and no automatic JWT rotation"
    fi
  fi
}

copy_tree_nofollow() {
  src=$1
  dest=$2
  reject_unsafe_tree "$src"
  mkdir "$dest"
  chmod 700 "$dest"
  # After the unsafe-tree scan, only directories and unique regular files remain.
  # cp -R does not extract archives. Content is copied, then modes are tightened.
  cp -R "$src"/. "$dest"/
  reject_unsafe_tree "$dest"
  find "$dest" -type d -exec chmod 700 {} +
  find "$dest" -type f -exec chmod 600 {} +
}

hash_tree() {
  root=$1
  (cd "$root" && find . -type f -exec sha256sum {} + | LC_ALL=C sort)
}

assert_same_content() {
  left=$1
  right=$2
  left_hash=$(hash_tree "$left")
  right_hash=$(hash_tree "$right")
  if [ "$left_hash" != "$right_hash" ]; then
    fail "file content changed unexpectedly during migration"
  fi
}

container_mounts_volume() {
  cid=$1
  vol=$2
  mounts=$(docker inspect --format '{{range .Mounts}}{{printf "%s\t%s\t%s\n" .Name .Source .Destination}}{{end}}' "$cid")
  printf '%s\n' "$mounts" | awk -v vol="$vol" '
    BEGIN { found = 0 }
    {
      name = $1
      source = $2
      if (name == vol) found = 1
      if (source ~ ("/volumes/" vol "/_data")) found = 1
    }
    END { exit found ? 0 : 1 }
  '
}

reject_running_volume_users() {
  vol=$1
  ids=$(docker ps -q --no-trunc) || fail "docker ps failed; refusing migration"
  for cid in $ids; do
    [ -n "$cid" ] || continue
    if container_mounts_volume "$cid" "$vol"; then
      fail "running container ${cid} still mounts volume ${vol}; stop every container that uses data/config, not only this Compose project"
    fi
  done
}

require_local_image() {
  image=$1
  docker image inspect "$image" >/dev/null 2>&1 || fail "required local image is missing: ${image}; offline migration refuses to pull"
}

run_helper() {
  caps=$1
  shift
  # Finite root capabilities only. Callers pass the exact --cap-add list.
  # shellcheck disable=SC2086
  docker run --rm --network none --read-only \
    --cap-drop ALL \
    $caps \
    --security-opt no-new-privileges:true \
    --user 0:0 \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m \
    "$@"
}

write_integrity_checker() {
  dest=$1
  cat > "$dest" <<'EOF'
import fs from 'node:fs';
import path from 'node:path';

const srcDir = '/data';
const work = '/tmp/sqlite-offline-copy';
const names = ['dns_worker.sqlite', 'dns_worker.sqlite-wal', 'dns_worker.sqlite-shm'];

function fail(message) {
  console.error(`[migrate] ${message}`);
  process.exit(1);
}

function inspectRegularUnique(filePath) {
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile()) fail(`${path.basename(filePath)} must be a regular file`);
  if (st.nlink !== 1) fail(`${path.basename(filePath)} must not be hardlinked`);
}

fs.mkdirSync(work, { recursive: true, mode: 0o700 });

const dbPath = path.join(srcDir, 'dns_worker.sqlite');
if (!fs.existsSync(dbPath)) {
  if (fs.existsSync(path.join(srcDir, 'dns_worker.sqlite-wal')) || fs.existsSync(path.join(srcDir, 'dns_worker.sqlite-shm'))) {
    fail('WAL/SHM files exist without the main database; refusing migration');
  }
  process.exit(0);
}

for (const name of names) {
  const src = path.join(srcDir, name);
  if (!fs.existsSync(src)) continue;
  inspectRegularUnique(src);
  fs.copyFileSync(src, path.join(work, name));
}

async function openCopiedDatabase(filePath) {
  try {
    const bunSqlite = await import('bun:sqlite');
    const db = new bunSqlite.Database(filePath, { readonly: true });
    return {
      all() { return db.query('PRAGMA integrity_check').all(); },
      close() { db.close(); },
    };
  } catch (bunError) {
    try {
      const nodeSqlite = await import('node:sqlite');
      const db = new nodeSqlite.DatabaseSync(filePath, { readOnly: true });
      return {
        all() { return db.prepare('PRAGMA integrity_check').all(); },
        close() { db.close(); },
      };
    } catch (nodeError) {
      fail('neither bun:sqlite nor node:sqlite is available for PRAGMA integrity_check');
    }
  }
}

const copied = path.join(work, 'dns_worker.sqlite');
const handle = await openCopiedDatabase(copied);
try {
  const rows = handle.all();
  const first = rows && rows[0] ? rows[0] : null;
  const value = first && (first.integrity_check || first['integrity_check'] || Object.values(first)[0]);
  if (!rows || rows.length !== 1 || value !== 'ok') {
    fail('SQLite PRAGMA integrity_check failed');
  }
} finally {
  handle.close();
}
EOF
  chmod 600 "$dest"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --project)
      [ "$#" -ge 2 ] || fail "--project requires a value"
      PROJECT="$2"
      shift 2
      ;;
    --backup-dir)
      [ "$#" -ge 2 ] || fail "--backup-dir requires a value"
      BACKUP_DIR="$2"
      shift 2
      ;;
    --image)
      [ "$#" -ge 2 ] || fail "--image requires a value"
      APP_IMAGE="$2"
      shift 2
      ;;
    --dry-run) DRY_RUN=1; shift ;;
    --inspect-tree)
      [ "$#" -ge 2 ] || fail "--inspect-tree requires a value"
      INSPECT_TREE="$2"
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[migrate] unknown argument" >&2; usage; exit 1 ;;
  esac
done

if [ -n "$INSPECT_TREE" ]; then
  reject_unsafe_tree "$INSPECT_TREE"
  require_strong_persistent_secret "$INSPECT_TREE"
  echo "[migrate] inspect-tree ok"
  exit 0
fi

[ -n "$PROJECT" ] || fail "--project is required"
[ -n "$BACKUP_DIR" ] || fail "--backup-dir is required"

case "$PROJECT" in
  ''|*[!a-zA-Z0-9_-]*) fail "project name is invalid" ;;
esac

BACKUP_DIR=$(normalize_abs_dir "$BACKUP_DIR")
validate_image_ref "$APP_IMAGE"

DATA_VOL="${PROJECT}_dns_worker_data"
CONFIG_VOL="${PROJECT}_dns_worker_config"

allowed_volume() {
  name="$1"
  [ "$name" = "$DATA_VOL" ] || [ "$name" = "$CONFIG_VOL" ]
}

for vol in "$DATA_VOL" "$CONFIG_VOL"; do
  allowed_volume "$vol" || fail "refusing unexpected volume name"
done

if [ "$DRY_RUN" = "1" ]; then
  echo "[migrate] dry-run project=${PROJECT}"
  echo "[migrate] data_volume=${DATA_VOL}"
  echo "[migrate] config_volume=${CONFIG_VOL}"
  echo "[migrate] backup_dir=${BACKUP_DIR}"
  echo "[migrate] image=${APP_IMAGE}"
  echo "[migrate] fallback_image=${NODE_IMAGE}"
  echo "[migrate] helper_image=${HELPER_IMAGE}"
  echo "[migrate] runtime_data=/var/lib/dns-worker"
  echo "[migrate] bun=/usr/local/bin/bun"
  echo "[migrate] no automatic JWT rotation"
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  fail "must run as root for the offline chown window"
fi

command -v docker >/dev/null 2>&1 || fail "docker is required"

for vol in "$DATA_VOL" "$CONFIG_VOL"; do
  docker volume inspect "$vol" >/dev/null 2>&1 || fail "required volume is missing: ${vol}"
done

reject_running_volume_users "$DATA_VOL"
reject_running_volume_users "$CONFIG_VOL"

require_local_image "$HELPER_IMAGE"

if [ -L "$BACKUP_DIR" ]; then
  fail "backup directory must not be a symlink"
fi
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
if command -v realpath >/dev/null 2>&1; then
  resolved_backup=$(realpath "$BACKUP_DIR")
  [ "$resolved_backup" = "$BACKUP_DIR" ] || fail "backup directory path must not traverse symlinks"
fi

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
BACKUP_SET="${BACKUP_DIR}/dns-worker-offline-${STAMP}-$$"
if [ -e "$BACKUP_SET" ]; then
  fail "backup set already exists; refusing overwrite: ${BACKUP_SET}"
fi
mkdir "$BACKUP_SET"
chmod 700 "$BACKUP_SET"

echo "[migrate] scanning data and config trees before backup"
run_helper "--cap-add DAC_OVERRIDE" \
  -v "${DATA_VOL}:/data:ro" \
  -v "${CONFIG_VOL}:/config:ro" \
  "$HELPER_IMAGE" \
  sh -c 'set -eu
    reject() { echo "[migrate] $1" >&2; exit 1; }
    scan() {
      root=$1
      [ ! -L "$root" ] || reject "refusing symlink volume root"
      [ -d "$root" ] || reject "volume root must be a directory"
      unsafe=$(find "$root" \( -type l -o -type b -o -type c -o -type p -o -type s \) -print)
      [ -z "$unsafe" ] || reject "refusing symlink or special file in volume tree"
      other=$(find "$root" ! -type d ! -type f -print)
      [ -z "$other" ] || reject "refusing unexpected file type in volume tree"
      hard=$(find "$root" -type f ! -links 1 -print)
      [ -z "$hard" ] || reject "refusing hardlinked file in volume tree"
    }
    scan /data
    scan /config
  '

echo "[migrate] backing up entire data and config volumes before mutation"
run_helper "--cap-add DAC_OVERRIDE --cap-add FOWNER" \
  -v "${DATA_VOL}:/data:ro" \
  -v "${CONFIG_VOL}:/config:ro" \
  -v "${BACKUP_SET}:/backup" \
  "$HELPER_IMAGE" \
  sh -c 'set -eu
    umask 077
    mkdir /backup/data /backup/config
    chmod 700 /backup/data /backup/config
    cp -R /data/. /backup/data/
    cp -R /config/. /backup/config/
    find /backup -type d -exec chmod 700 {} +
    find /backup -type f -exec chmod 600 {} +
    sha256sum_tree() {
      root=$1
      (cd "$root" && find . -type f -exec sha256sum {} + | LC_ALL=C sort)
    }
    [ "$(sha256sum_tree /data)" = "$(sha256sum_tree /backup/data)" ] || {
      echo "[migrate] data backup content mismatch" >&2
      exit 1
    }
    [ "$(sha256sum_tree /config)" = "$(sha256sum_tree /backup/config)" ] || {
      echo "[migrate] config backup content mismatch" >&2
      exit 1
    }
  '

CHECKER="${BACKUP_SET}/sqlite-integrity-check.mjs"
[ ! -e "$CHECKER" ] || fail "integrity checker path already exists; refusing overwrite"
write_integrity_checker "$CHECKER"

echo "[migrate] checking persistent JWT secret before mutation"
run_helper "--cap-add DAC_OVERRIDE" \
  -v "${DATA_VOL}:/data:ro" \
  -v "${BACKUP_SET}:/backup:ro" \
  "$HELPER_IMAGE" \
  sh -c 'set -eu
    db=/data/dns_worker.sqlite
    secret=/data/.jwt_secret
    if [ -e "$db" ] && [ ! -e "$secret" ]; then
      echo "[migrate] existing database is present without a persistent JWT secret" >&2
      echo "[migrate] refusing silent regeneration and no automatic JWT rotation is performed" >&2
      echo "[migrate] encrypted data, Access keys, and snapshots cannot be recovered if the secret is replaced" >&2
      exit 1
    fi
    if [ -e "$secret" ]; then
      [ ! -L "$secret" ] && [ -f "$secret" ] || { echo "[migrate] JWT secret must be a regular file" >&2; exit 1; }
      links=$(stat -c "%h" "$secret")
      [ "$links" = "1" ] || { echo "[migrate] JWT secret must not be hardlinked" >&2; exit 1; }
      value=$(tr -d "\r" < "$secret" | sed -e "s/^[[:space:]]*//" -e "s/[[:space:]]*$//")
      [ -n "$value" ] || { echo "[migrate] JWT secret file is empty; refusing regeneration and no automatic JWT rotation" >&2; exit 1; }
      case "$value" in
        your_secure_random_string_here|您的随机安全JWT密钥|您的隨機安全JWT金鑰|replace_with_a_secure_random_jwt_secret_string_32chars_min)
          echo "[migrate] JWT secret is a documentation placeholder; no automatic JWT rotation" >&2
          exit 1
          ;;
      esac
      len=$(printf "%s" "$value" | wc -c | tr -d " ")
      [ "$len" -ge 32 ] || { echo "[migrate] persistent JWT secret is weaker than 32 characters; refusing silent regeneration and no automatic JWT rotation" >&2; exit 1; }
    fi
  '

INTEGRITY_IMAGE=""
INTEGRITY_ENTRY=""
if docker image inspect "$APP_IMAGE" >/dev/null 2>&1; then
  INTEGRITY_IMAGE="$APP_IMAGE"
  INTEGRITY_ENTRY="/usr/local/bin/bun"
  echo "[migrate] SQLite PRAGMA integrity_check via Bun image ${APP_IMAGE}"
elif docker image inspect "$NODE_IMAGE" >/dev/null 2>&1; then
  INTEGRITY_IMAGE="$NODE_IMAGE"
  INTEGRITY_ENTRY="node"
  echo "[migrate] app image ${APP_IMAGE} is absent; SQLite PRAGMA integrity_check via pinned Node 22"
else
  fail "neither local app image ${APP_IMAGE} nor pinned Node 22 image is present; refusing to pull during offline migration"
fi

run_helper "--cap-add DAC_OVERRIDE" \
  -v "${DATA_VOL}:/data:ro" \
  -v "${CHECKER}:/check/sqlite-integrity-check.mjs:ro" \
  --entrypoint "$INTEGRITY_ENTRY" \
  "$INTEGRITY_IMAGE" \
  /check/sqlite-integrity-check.mjs

reject_running_volume_users "$DATA_VOL"
reject_running_volume_users "$CONFIG_VOL"

echo "[migrate] applying recursive UID/GID ${APP_UID} modes on the data volume only"
run_helper "--cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add CHOWN" \
  -v "${DATA_VOL}:/data" \
  -v "${CONFIG_VOL}:/config:ro" \
  -v "${BACKUP_SET}:/backup:ro" \
  "$HELPER_IMAGE" \
  sh -c 'set -eu
    scan() {
      root=$1
      [ ! -L "$root" ] || { echo "[migrate] refusing symlink volume root" >&2; exit 1; }
      unsafe=$(find "$root" \( -type l -o -type b -o -type c -o -type p -o -type s \) -print)
      [ -z "$unsafe" ] || { echo "[migrate] refusing symlink or special file in volume tree" >&2; exit 1; }
      hard=$(find "$root" -type f ! -links 1 -print)
      [ -z "$hard" ] || { echo "[migrate] refusing hardlinked file in volume tree" >&2; exit 1; }
    }
    scan /data
    scan /config
    find /data -type d -exec chown 10001:10001 {} +
    find /data -type d -exec chmod 700 {} +
    find /data -type f -exec chown 10001:10001 {} +
    find /data -type f -exec chmod 600 {} +
    sha256sum_tree() {
      root=$1
      (cd "$root" && find . -type f -exec sha256sum {} + | LC_ALL=C sort)
    }
    [ "$(sha256sum_tree /data)" = "$(sha256sum_tree /backup/data)" ] || {
      echo "[migrate] data file content changed during ownership migration" >&2
      exit 1
    }
    [ "$(sha256sum_tree /config)" = "$(sha256sum_tree /backup/config)" ] || {
      echo "[migrate] config volume content changed; migration must leave config intact" >&2
      exit 1
    }
  '

# Host-side quoting example retained for operators; Docker CLI arguments above
# already expand volume and backup paths as single argv items.
quoted_backup=$(shellquote "$BACKUP_SET")
echo "[migrate] ownership updated for ${DATA_VOL}; backup ${quoted_backup}"
echo "[migrate] config volume ${CONFIG_VOL} content was left unchanged"
echo "[migrate] JWT secret content was preserved; no automatic JWT rotation was performed"
