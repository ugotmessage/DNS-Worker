#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MOCK_BIN="${ROOT}/test/mock-bin"
GATE="${ROOT}/gate.sh"
SHA="0123456789abcdef0123456789abcdef01234567"
PASS=0
FAIL=0

chmod +x "${GATE}" "${MOCK_BIN}/gh" "${MOCK_BIN}/git" "${ROOT}/test/run-mocks.sh"

run_case() {
  local name="$1"
  local scenario="$2"
  local expect="$3"
  local sha="${4:-${SHA}}"
  local ref="${5:-refs/heads/main}"
  local head_sha="${6:-${SHA}}"
  local tmp
  tmp="$(mktemp -d)"
  local log="${tmp}/gh.log"
  local out="${tmp}/out.txt"
  local status=0

  set +e
  PATH="${MOCK_BIN}:${PATH}" \
    GH_TOKEN="mock-token" \
    GITHUB_TOKEN="mock-token" \
    GITHUB_REPOSITORY="ugotmessage/DNS-Worker" \
    GITHUB_SHA="${sha}" \
    GITHUB_REF="${ref}" \
    DEFAULT_BRANCH="main" \
    MOCK_GH_LOG="${log}" \
    MOCK_GH_SCENARIO="${scenario}" \
    MOCK_EXPECTED_SHA="${SHA}" \
    MOCK_HEAD_SHA="${head_sha}" \
    RELEASE_GATE_TIMEOUT_SECONDS="2" \
    RELEASE_GATE_POLL_SECONDS="1" \
    bash "${GATE}" >"${out}" 2>&1
  status=$?
  set -e

  local ok=1
  if [ "${expect}" = "pass" ] && [ "${status}" -eq 0 ]; then
    ok=0
  elif [ "${expect}" = "fail" ] && [ "${status}" -ne 0 ]; then
    ok=0
  fi

  if [ "${ok}" -eq 0 ] && [ -s "${log}" ]; then
    if ! grep -q -- '--paginate --slurp' "${log}"; then
      ok=1
      echo "missing --paginate --slurp in mock gh log" >> "${out}"
    fi
    if ! grep -q "/commits/${SHA}/check-runs?per_page=100&filter=all" "${log}"; then
      ok=1
      echo "check-runs URL did not use the exact SHA" >> "${out}"
    fi
  fi
  if [ "${ok}" -eq 0 ] && [ "${expect}" = "pass" ] && [ ! -s "${log}" ]; then
    ok=1
    echo "passing case did not invoke mock gh" >> "${out}"
  fi

  if [ "${ok}" -eq 0 ]; then
    echo "PASS ${name} (exit ${status})"
    PASS=$((PASS + 1))
  else
    echo "FAIL ${name} (exit ${status}, expected ${expect})"
    cat "${out}"
    if [ -f "${log}" ]; then
      echo "gh log:"
      cat "${log}"
    fi
    FAIL=$((FAIL + 1))
  fi
  rm -rf "${tmp}"
}

run_case "fresh success" "fresh-success" "pass"
run_case "codeql alert failure" "codeql-alert-failure" "fail"
run_case "missing checks timeout" "missing" "fail"
run_case "wrong SHA payload" "wrong-sha" "fail"
run_case "spoofed CodeQL app" "spoofed-app" "fail"
run_case "pagination second page" "pagination" "pass"
run_case "invalid GITHUB_SHA" "fresh-success" "fail" "not-a-valid-sha"
run_case "unknown ref" "fresh-success" "fail" "${SHA}" "refs/heads/feature"
run_case "HEAD mismatch" "fresh-success" "fail" "${SHA}" "refs/heads/main" "ffffffffffffffffffffffffffffffffffffffff"
run_case "sync ref rejected" "fresh-success" "fail" "${SHA}" "refs/heads/sync/upstream-deadbeefcafe"

echo "mock results: ${PASS} passed, ${FAIL} failed"
if [ "${FAIL}" -ne 0 ]; then
  exit 1
fi
