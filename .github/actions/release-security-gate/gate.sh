#!/usr/bin/env bash
# Fail-closed release gate. Polls GitHub check runs for the exact GITHUB_SHA.
# Does not read publish secrets, PR titles, or commit messages.
set -euo pipefail

GATE_TIMEOUT_SECONDS="${RELEASE_GATE_TIMEOUT_SECONDS:-1200}"
GATE_POLL_SECONDS="${RELEASE_GATE_POLL_SECONDS:-15}"
ACTION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EVALUATOR="${ACTION_DIR}/evaluate-check-runs.jq"

fail() {
  echo "::error::$1"
  exit 1
}

is_hex_sha() {
  local value="$1"
  [[ "${#value}" -eq 40 && "${value}" =~ ^[0-9a-fA-F]{40}$ ]]
}

is_safe_repo() {
  [[ "$1" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]
}

is_safe_branch() {
  [[ "$1" =~ ^[A-Za-z0-9._/-]+$ && "$1" != *..* && "$1" != /* && "$1" != */ ]]
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "Required command is missing: $1"
}

require_cmd gh
require_cmd jq
require_cmd git

if [ -z "${GH_TOKEN:-}${GITHUB_TOKEN:-}" ]; then
  fail "GH_TOKEN is required for the release security gate"
fi
if [ -z "${GH_TOKEN:-}" ]; then
  GH_TOKEN="${GITHUB_TOKEN}"
  export GH_TOKEN
fi

REPO="${GITHUB_REPOSITORY:-}"
SHA_RAW="${GITHUB_SHA:-}"
REF="${GITHUB_REF:-}"
DEFAULT_BRANCH="${DEFAULT_BRANCH:-}"

is_safe_repo "${REPO}" || fail "GITHUB_REPOSITORY is missing or not a safe owner/name value"
is_hex_sha "${SHA_RAW}" || fail "GITHUB_SHA must be an exact 40-character hexadecimal commit id"
SHA="$(printf '%s' "${SHA_RAW}" | tr 'A-F' 'a-f')"

is_safe_branch "${DEFAULT_BRANCH}" || fail "Default branch name is missing or unsafe"

if [ -z "${REF}" ]; then
  fail "GITHUB_REF is required"
fi

case "${REF}" in
  refs/heads/sync/*|refs/heads/upstream-sync*|refs/heads/upstream/*)
    fail "Release gate rejected an unreviewed upstream sync ref"
    ;;
esac

ref_allowed=0
if [ "${REF}" = "refs/heads/${DEFAULT_BRANCH}" ] || [ "${REF}" = "refs/heads/main" ] || [ "${REF}" = "refs/heads/dev" ]; then
  ref_allowed=1
elif [[ "${REF}" =~ ^refs/tags/v[0-9A-Za-z._-]+$ ]]; then
  ref_allowed=1
fi
if [ "${ref_allowed}" -ne 1 ]; then
  fail "Release gate rejected an unknown or unreviewed ref"
fi

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  HEAD_SHA_RAW="$(git rev-parse --verify HEAD)"
  is_hex_sha "${HEAD_SHA_RAW}" || fail "Checked-out HEAD is not an exact hexadecimal commit id"
  HEAD_SHA="$(printf '%s' "${HEAD_SHA_RAW}" | tr 'A-F' 'a-f')"
  if [ "${HEAD_SHA}" != "${SHA}" ]; then
    fail "Checked-out HEAD does not match GITHUB_SHA"
  fi
else
  fail "Release gate requires a checked-out repository whose HEAD matches GITHUB_SHA"
fi

compare_status() {
  local base="$1"
  local payload
  if ! payload="$(gh api "repos/${REPO}/compare/${base}...${SHA}")"; then
    return 1
  fi
  printf '%s' "${payload}" | jq -er '.status'
}

if [[ "${REF}" == refs/tags/v* ]]; then
  default_status=""
  if default_status="$(compare_status "${DEFAULT_BRANCH}")"; then
    :
  else
    fail "Unable to verify that the tag commit is on the reviewed default branch"
  fi
  tag_ok=0
  case "${default_status}" in
    identical|behind)
      tag_ok=1
      ;;
  esac
  if [ "${tag_ok}" -ne 1 ] && [ "${DEFAULT_BRANCH}" != "dev" ]; then
    dev_status=""
    if dev_status="$(compare_status "dev")"; then
      case "${dev_status}" in
        identical|behind)
          tag_ok=1
          ;;
      esac
    fi
  fi
  if [ "${tag_ok}" -ne 1 ]; then
    fail "Tag commit is not an ancestor of the reviewed default branch or dev"
  fi
fi

case "${GATE_TIMEOUT_SECONDS}" in
  ''|*[!0-9]*)
    fail "Release gate timeout must be a positive integer"
    ;;
esac
case "${GATE_POLL_SECONDS}" in
  ''|*[!0-9]*)
    fail "Release gate poll interval must be a positive integer"
    ;;
esac
if [ "${GATE_TIMEOUT_SECONDS}" -lt 1 ] || [ "${GATE_POLL_SECONDS}" -lt 1 ]; then
  fail "Release gate timeout and poll interval must be at least 1 second"
fi

deadline="$(( $(date +%s) + GATE_TIMEOUT_SECONDS ))"
attempt=0

fetch_check_runs() {
  local pages
  pages="$(gh api --method GET --paginate --slurp "repos/${REPO}/commits/${SHA}/check-runs?per_page=100&filter=all")"
  printf '%s' "${pages}" | jq -e 'type == "array"' >/dev/null
  printf '%s' "${pages}" | jq -e 'all(.[]; type == "object" and (.check_runs | type == "array"))' >/dev/null
  printf '%s' "${pages}" | jq '[.[].check_runs[]]'
}

while true; do
  attempt="$((attempt + 1))"
  now="$(date +%s)"
  runs_json=""
  if ! runs_json="$(fetch_check_runs)"; then
    if [ "${now}" -ge "${deadline}" ]; then
      fail "Timed out while fetching check runs for the exact SHA"
    fi
    echo "Check run API fetch failed; retrying"
    sleep "${GATE_POLL_SECONDS}"
    continue
  fi

  evaluation="$(printf '%s' "${runs_json}" | jq -c --arg sha "${SHA}" -f "${EVALUATOR}")"
  ok="$(printf '%s' "${evaluation}" | jq -r '.ok')"
  fatal="$(printf '%s' "${evaluation}" | jq -r '.fatal')"
  pending="$(printf '%s' "${evaluation}" | jq -r '.pending')"
  reason="$(printf '%s' "${evaluation}" | jq -r '.reason // empty')"

  if [ "${fatal}" = "true" ]; then
    if [ -n "${reason}" ]; then
      fail "${reason}"
    fi
    failed_names="$(printf '%s' "${evaluation}" | jq -r '[.states[] | select(.state == "failed") | .name + "=" + (.conclusion // "failed")] | join(", ")')"
    fail "Required security checks failed: ${failed_names}"
  fi

  if [ "${ok}" = "true" ]; then
    echo "Release security gate passed for ${SHA}"
    exit 0
  fi

  if [ "${now}" -ge "${deadline}" ]; then
    pending_names="$(printf '%s' "${evaluation}" | jq -r '[.states[] | select(.state != "success") | .name + "=" + .state] | join(", ")')"
    fail "Timed out waiting for required security checks: ${pending_names}"
  fi

  if [ "${pending}" = "true" ]; then
    pending_names="$(printf '%s' "${evaluation}" | jq -r '[.states[] | select(.state != "success") | .name + "=" + .state] | join(", ")')"
    echo "Waiting for required security checks on ${SHA}: ${pending_names}"
  else
    fail "Release security gate entered an unexpected evaluation state"
  fi

  sleep "${GATE_POLL_SECONDS}"
done
