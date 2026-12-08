#!/usr/bin/env bash
# shellcheck disable=SC2317  # test functions are reachable via run_test
# harness-preflight-check-test.sh — Guard and regression test for top-level preflight_check migration.
#
# Enforces the biconditional (VALP-FR-007, design Decision 8):
#   - Guard-fail: top-level field present while record absent/incomplete → FAIL
#   - Regression-fail: record complete but a schema-validating harness lacks the field or carries a non-literal value → FAIL
#   - Otherwise PASS
#
# The record is fail-closed: malformed JSON, wrong types, wrong semantic formats,
# duplicate consumers, missing harness_shas keys, and SHA mismatches all count as incomplete.
# Harness SHAs are recomputed from committed file content (harness_shas = sha256 of file bytes).
# Evidence links are shape-only (https GitHub URL), no network.
#
# Fixture coverage follows the pattern in harness-config-lint-test.sh.
#
# Run from the repo root:
#   bash scripts/harness-preflight-check-test.sh
#
# Env overrides for fixture tests:
#   HARNESS_DIR  — alternative harness directory (default: $REPO_ROOT/harness)
#   RECORD_PATH  — alternative record path (default: $REPO_ROOT/preflight-verification.json)
#
# Integrated into Makefile's script-test target.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
HARNESS_DIR="${HARNESS_DIR:-${REPO_ROOT}/harness}"
RECORD_PATH="${RECORD_PATH:-${REPO_ROOT}/preflight-verification.json}"

# Expected probe value (double-inside quoting, canonical for this change)
EXPECTED_PROBE='python3 -c "import jsonschema"'

# All seven production harnesses (design Decision 2) — the required harness_shas keys.
REQUIRED_HARNESS_KEYS=(
  "harness/code.yaml"
  "harness/fix.yaml"
  "harness/prioritize.yaml"
  "harness/retro.yaml"
  "harness/review.yaml"
  "harness/scribe.yaml"
  "harness/triage.yaml"
)

FAILURES=0
FIXTURE_ROOT_TEMP=""
FIXTURE_COUNTER=0

setup_fixture_cleanup() {
  if [[ -z "${FIXTURE_ROOT_TEMP}" ]]; then
    FIXTURE_ROOT_TEMP="$(mktemp -d)" || {
      echo "ERROR: Failed to create root temp directory for fixtures" >&2
      exit 1
    }
    trap cleanup_fixture_temp EXIT
  fi
}

cleanup_fixture_temp() {
  if [[ -n "${FIXTURE_ROOT_TEMP}" && -d "${FIXTURE_ROOT_TEMP}" ]]; then
    rm -rf "${FIXTURE_ROOT_TEMP}"
  fi
}

# Tool checks
if ! command -v yq &>/dev/null; then
  echo "ERROR: yq (mikefarah/yq) is required but not found in PATH" >&2
  exit 1
fi
if ! command -v jq &>/dev/null; then
  echo "ERROR: jq is required but not found in PATH" >&2
  exit 1
fi
if ! command -v python3 &>/dev/null; then
  echo "ERROR: python3 is required but not found in PATH" >&2
  exit 1
fi
if ! command -v sha256sum &>/dev/null; then
  echo "ERROR: sha256sum is required but not found in PATH" >&2
  exit 1
fi

YQ_VERSION=$(yq --version 2>&1 || true)
if ! echo "${YQ_VERSION}" | grep -q "mikefarah\|yq version 4"; then
  echo "ERROR: yq must be mikefarah version (yq v4+), got: ${YQ_VERSION}" >&2
  exit 1
fi

run_test() {
  local test_name="$1"
  shift
  local output
  local exit_code=0
  output="$("$@" 2>&1)" || exit_code=$?

  if [[ ${exit_code} -eq 0 ]]; then
    echo "PASS: ${test_name}"
  else
    echo "FAIL: ${test_name}"
    if [[ -n "${output}" ]]; then
      echo "  ${output}"
    fi
    FAILURES=$((FAILURES + 1))
  fi
}

# Semantic format validators

is_semver() {
  local v="$1"
  # vMAJOR.MINOR.PATCH with optional pre-release/build: v0.59.0, v0.59.0-rc.1, v1.0.0
  [[ "${v}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9._-]+)*$ ]]
}

is_iso8601_utc() {
  local v="$1"
  # ISO-8601 UTC: 2026-12-08T15:04:05Z
  [[ "${v}" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]
}

is_owner_repo() {
  local v="$1"
  # plain owner/repo, no spaces, exactly one slash, alphanumeric plus _ . -
  [[ "${v}" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] && [[ "${v}" != *\ * ]] && [[ "${v}" != *//* ]]
}

is_https_github_url() {
  local v="$1"
  [[ "${v}" =~ ^https://github\.com/ ]]
}

# Literal-shape check (VALP-FR-005 defense-in-depth, tier-scoped)
# No script path, no shell-variable/substitution syntax, no env-reading tokens.
# Returns 0 if literal, 1 if non-literal (and prints reason).
is_literal_probe_value() {
  local value="$1"
  local harness_name="${2:-harness}"

  # Script path: contains '/' (e.g. scripts/foo.sh, ./scripts/pre.sh)
  # The expected probe has no slash; any slash is path-like.
  if [[ "${value}" == *"/"* ]]; then
    echo "${harness_name}: preflight_check contains script path (slash): ${value}" >&2
    return 1
  fi

  # Shell variable / substitution syntax: $VAR, ${VAR}, $(...), backticks
  if [[ "${value}" == *'$'* ]]; then
    echo "${harness_name}: preflight_check contains shell variable syntax (\$): ${value}" >&2
    return 1
  fi
  if [[ "${value}" == *'`'* ]]; then
    echo "${harness_name}: preflight_check contains backticks: ${value}" >&2
    return 1
  fi

  # Environment-reading / process-spawning tokens (os.environ, os.system, subprocess)
  if [[ "${value}" == *"os.environ"* ]]; then
    echo "${harness_name}: preflight_check contains os.environ token: ${value}" >&2
    return 1
  fi
  if [[ "${value}" == *"os.system"* ]]; then
    echo "${harness_name}: preflight_check contains os.system token: ${value}" >&2
    return 1
  fi
  if [[ "${value}" == *"subprocess"* ]]; then
    echo "${harness_name}: preflight_check contains subprocess token: ${value}" >&2
    return 1
  fi

  return 0
}

# Compute sha256 of a harness file (hex, lowercase)
harness_sha256() {
  local file="$1"
  sha256sum "${file}" | awk '{print $1}'
}

# Validate the record at RECORD_PATH. Returns 0 if complete, 1 if incomplete.
# Prints incomplete reason to stdout/stderr; caller uses exit code.
validate_record_complete() {
  local record="${RECORD_PATH}"
  local harness_dir="${HARNESS_DIR}"

  if [[ ! -f "${record}" ]]; then
    echo "record incomplete: file not found: ${record}"
    return 1
  fi

  # Valid JSON
  if ! jq -e '.' "${record}" >/dev/null 2>&1; then
    echo "record incomplete: malformed JSON"
    return 1
  fi

  # Top-level must be object
  if ! jq -e 'type == "object"' "${record}" >/dev/null 2>&1; then
    echo "record incomplete: top-level is not an object"
    return 1
  fi

  # minimum_cli_release: required string, semver-shaped
  local min_release_type
  min_release_type="$(jq -r '.minimum_cli_release | type' "${record}" 2>&1 || echo "missing")"
  if [[ "${min_release_type}" != "string" ]]; then
    echo "record incomplete: minimum_cli_release missing or not a string (type=${min_release_type})"
    return 1
  fi
  local min_release
  min_release="$(jq -r '.minimum_cli_release' "${record}")"
  if ! is_semver "${min_release}"; then
    echo "record incomplete: minimum_cli_release not semver-shaped: ${min_release}"
    return 1
  fi

  # consumers: required array, non-empty
  local consumers_type
  consumers_type="$(jq -r '.consumers | type' "${record}" 2>&1 || echo "missing")"
  if [[ "${consumers_type}" != "array" ]]; then
    echo "record incomplete: consumers missing or not an array (type=${consumers_type})"
    return 1
  fi
  local consumers_len
  consumers_len="$(jq -r '.consumers | length' "${record}")"
  if [[ "${consumers_len}" -eq 0 ]]; then
    echo "record incomplete: consumers array is empty"
    return 1
  fi

  # Duplicate consumer check
  local unique_consumers
  unique_consumers="$(jq -r '[.consumers[].consumer] | unique | length' "${record}" 2>&1 || echo "0")"
  if [[ "${unique_consumers}" != "${consumers_len}" ]]; then
    echo "record incomplete: duplicate consumer entries"
    return 1
  fi

  # Per-consumer validation
  local i
  for ((i=0; i<consumers_len; i++)); do
    local prefix=".consumers[${i}]"

    # consumer: required string, owner/repo
    local consumer_type consumer_val
    consumer_type="$(jq -r "${prefix}.consumer | type" "${record}" 2>&1 || echo "missing")"
    if [[ "${consumer_type}" != "string" ]]; then
      echo "record incomplete: ${prefix}.consumer missing or not a string (type=${consumer_type})"
      return 1
    fi
    consumer_val="$(jq -r "${prefix}.consumer" "${record}")"
    if ! is_owner_repo "${consumer_val}"; then
      echo "record incomplete: ${prefix}.consumer not owner/repo: ${consumer_val}"
      return 1
    fi

    # pin: required string, non-empty
    local pin_type pin_val
    pin_type="$(jq -r "${prefix}.pin | type" "${record}" 2>&1 || echo "missing")"
    if [[ "${pin_type}" != "string" ]]; then
      echo "record incomplete: ${prefix}.pin missing or not a string (type=${pin_type})"
      return 1
    fi
    pin_val="$(jq -r "${prefix}.pin" "${record}")"
    if [[ -z "${pin_val}" ]]; then
      echo "record incomplete: ${prefix}.pin is empty"
      return 1
    fi

    # cli_version: required string, semver-shaped
    local cli_type cli_val
    cli_type="$(jq -r "${prefix}.cli_version | type" "${record}" 2>&1 || echo "missing")"
    if [[ "${cli_type}" != "string" ]]; then
      echo "record incomplete: ${prefix}.cli_version missing or not a string (type=${cli_type})"
      return 1
    fi
    cli_val="$(jq -r "${prefix}.cli_version" "${record}")"
    if ! is_semver "${cli_val}"; then
      echo "record incomplete: ${prefix}.cli_version not semver-shaped: ${cli_val}"
      return 1
    fi

    # verified_at: required string, ISO-8601 UTC
    local verified_type verified_val
    verified_type="$(jq -r "${prefix}.verified_at | type" "${record}" 2>&1 || echo "missing")"
    if [[ "${verified_type}" != "string" ]]; then
      echo "record incomplete: ${prefix}.verified_at missing or not a string (type=${verified_type})"
      return 1
    fi
    verified_val="$(jq -r "${prefix}.verified_at" "${record}")"
    if ! is_iso8601_utc "${verified_val}"; then
      echo "record incomplete: ${prefix}.verified_at not ISO-8601 UTC: ${verified_val}"
      return 1
    fi

    # harness_shas: required object, all seven keys required, values lowercase hex sha256
    local shas_type
    shas_type="$(jq -r "${prefix}.harness_shas | type" "${record}" 2>&1 || echo "missing")"
    if [[ "${shas_type}" != "object" ]]; then
      echo "record incomplete: ${prefix}.harness_shas missing or not an object (type=${shas_type})"
      return 1
    fi

    for key in "${REQUIRED_HARNESS_KEYS[@]}"; do
      local has_key
      has_key="$(jq -r "${prefix}.harness_shas | has(\"${key}\")" "${record}" 2>&1 || echo "false")"
      if [[ "${has_key}" != "true" ]]; then
        echo "record incomplete: ${prefix}.harness_shas missing key: ${key}"
        return 1
      fi
      local sha_val sha_type
      sha_type="$(jq -r "${prefix}.harness_shas[\"${key}\"] | type" "${record}" 2>&1 || echo "missing")"
      if [[ "${sha_type}" != "string" ]]; then
        echo "record incomplete: ${prefix}.harness_shas[\"${key}\"] not a string (type=${sha_type})"
        return 1
      fi
      sha_val="$(jq -r "${prefix}.harness_shas[\"${key}\"]" "${record}")"
      if ! [[ "${sha_val}" =~ ^[0-9a-f]{64}$ ]]; then
        echo "record incomplete: ${prefix}.harness_shas[\"${key}\"] not lowercase hex sha256: ${sha_val}"
        return 1
      fi
      # Recompute sha256 of the actual harness file and compare (content-bound)
      # Resolve the harness file relative to REPO_ROOT for real tree, or relative to HARNESS_DIR parent for fixtures.
      local harness_file
      # Try HARNESS_DIR-based resolution first (fixtures), then REPO_ROOT
      if [[ "${harness_dir}" == "${REPO_ROOT}/harness" || "${harness_dir}" == "${REPO_ROOT}"* ]]; then
        # Real repo layout: harness paths are repo-relative
        harness_file="${REPO_ROOT}/${key}"
      else
        # Fixture layout: HARNESS_DIR is a temp dir containing only the fixture harnesses
        # Fixture harness files are named by basename — map repo key to basename
        local base
        base="$(basename "${key}")"
        harness_file="${harness_dir}/${base}"
        # If basename-mapped file does not exist, also try full relative
        if [[ ! -f "${harness_file}" ]]; then
          harness_file="${harness_dir}/${key}"
        fi
        # In fixture mode, if file not in temp dir, skip SHA check (shape already validated)
        # Do NOT fall back to REPO_ROOT — fixture records use dummy SHAs for non-fixture keys
        if [[ ! -f "${harness_file}" ]]; then
          continue
        fi
      fi
      if [[ -f "${harness_file}" ]]; then
        local actual_sha
        actual_sha="$(harness_sha256 "${harness_file}")"
        if [[ "${sha_val}" != "${actual_sha}" ]]; then
          echo "record incomplete: ${prefix}.harness_shas[\"${key}\"] SHA mismatch: recorded=${sha_val} actual=${actual_sha} file=${harness_file}"
          return 1
        fi
      else
        # Harness file not found — in fixture tests, some keys may not have fixture files;
        # we still validate shape but skip SHA recomputation if no file on disk for that key.
        # In the real repo, all seven must exist, so absence would have been caught elsewhere.
        # For strictness: if harness_dir is real repo, missing file should be error.
        if [[ "${harness_dir}" == "${REPO_ROOT}/harness" ]]; then
          echo "record incomplete: harness file not found for SHA check: ${harness_file}"
          return 1
        fi
      fi
    done

    # evidence_link: required string, https GitHub URL (shape only)
    local evidence_type evidence_val
    evidence_type="$(jq -r "${prefix}.evidence_link | type" "${record}" 2>&1 || echo "missing")"
    if [[ "${evidence_type}" != "string" ]]; then
      echo "record incomplete: ${prefix}.evidence_link missing or not a string (type=${evidence_type})"
      return 1
    fi
    evidence_val="$(jq -r "${prefix}.evidence_link" "${record}")"
    if ! is_https_github_url "${evidence_val}"; then
      echo "record incomplete: ${prefix}.evidence_link not https GitHub URL: ${evidence_val}"
      return 1
    fi
  done

  return 0
}

# Check whether any harness in HARNESS_DIR carries a top-level preflight_check
# Returns 0 and prints count if needed; sets global HARNESS_WITH_TOP_LEVEL_COUNT
HARNESS_WITH_TOP_LEVEL_COUNT=0
check_any_harness_has_top_level() {
  local count=0
  local harness
  for harness in "${HARNESS_DIR}"/*.yaml "${HARNESS_DIR}"/*.yml; do
    [[ -f "${harness}" ]] || continue
    local has_top
    has_top="$(yq 'has("preflight_check")' "${harness}" 2>&1 || echo "false")"
    if [[ "${has_top}" == "true" ]]; then
      count=$((count + 1))
    fi
  done
  HARNESS_WITH_TOP_LEVEL_COUNT=${count}
  [[ ${count} -gt 0 ]]
}

# Check regression: every schema-validating harness must carry the expected top-level probe with literal shape.
# Schema-validating = has validation_loop and validation_loop.schema is present and non-null string non-empty.
check_regression() {
  local found_error=0
  local harness
  for harness in "${HARNESS_DIR}"/*.yaml "${HARNESS_DIR}"/*.yml; do
    [[ -f "${harness}" ]] || continue
    local harness_name
    harness_name="$(basename "${harness}")"

    # Determine if this harness is schema-validating
    local has_vl
    has_vl="$(yq 'has("validation_loop")' "${harness}" 2>&1 || echo "false")"
    if [[ "${has_vl}" != "true" ]]; then
      continue
    fi
    local has_schema
    has_schema="$(yq '.validation_loop | has("schema")' "${harness}" 2>&1 || echo "false")"
    if [[ "${has_schema}" != "true" ]]; then
      continue
    fi
    local schema_type
    schema_type="$(yq '.validation_loop.schema | type' "${harness}" 2>&1 || echo "null")"
    if [[ "${schema_type}" == *"null"* && "${schema_type}" != *"str"* ]]; then
      continue
    fi
    local schema_val
    schema_val="$(yq '.validation_loop.schema' "${harness}" 2>&1 || echo "")"
    if [[ -z "${schema_val}" ]]; then
      continue
    fi

    # This is a schema-validating production harness — must have top-level preflight_check
    local has_top
    has_top="$(yq 'has("preflight_check")' "${harness}" 2>&1 || echo "false")"
    if [[ "${has_top}" != "true" ]]; then
      echo "${harness_name}: missing top-level preflight_check (schema-validating harness must declare it)"
      found_error=1
      continue
    fi

    local probe_val
    probe_val="$(yq '.preflight_check' "${harness}" 2>&1 || echo "")"

    # Must be exactly the expected probe
    if [[ "${probe_val}" != "${EXPECTED_PROBE}" ]]; then
      echo "${harness_name}: top-level preflight_check value mismatch: got='${probe_val}' expected='${EXPECTED_PROBE}'"
      found_error=1
    fi

    # Must be literal shape (defense-in-depth)
    if ! is_literal_probe_value "${probe_val}" "${harness_name}"; then
      found_error=1
    fi
  done

  [[ ${found_error} -eq 0 ]]
}

# The guard: biconditional enforcement
run_guard() {
  local record_complete=0
  if validate_record_complete >/dev/null 2>&1; then
    record_complete=1
  fi

  local has_top_level=0
  if check_any_harness_has_top_level >/dev/null 2>&1; then
    has_top_level=1
  fi

  if [[ ${record_complete} -eq 0 && ${has_top_level} -eq 1 ]]; then
    # Guard-fail: field present without complete record
    echo "GUARD FAIL: top-level preflight_check present but record is absent or incomplete" >&2
    validate_record_complete >&2 || true
    echo "  ${HARNESS_WITH_TOP_LEVEL_COUNT} harness(es) carry top-level preflight_check while record is incomplete" >&2
    return 1
  fi

  if [[ ${record_complete} -eq 1 ]]; then
    # Regression-fail: record complete but harness missing field or non-literal
    if ! check_regression; then
      echo "REGRESSION FAIL: record complete but harness declaration invalid" >&2
      return 1
    fi
  fi

  return 0
}

# ---------------------------------------------------------------------------
# Fixture helpers

# Create a minimal harness file with given preflight_check value (or none)
# Args: dir, filename, preflight_value (empty means no top-level field)
create_fixture_harness() {
  local dir="$1"
  local filename="$2"
  local preflight_value="$3"
  local has_schema="${4:-true}"

  mkdir -p "${dir}"
  {
    echo "agent: agents/code.md"
    if [[ -n "${preflight_value}" ]]; then
      # Use yq to set value to avoid quoting issues — write via printf then yq
      # For simplicity, write literal YAML with single quotes around value
      # Escape single quotes in value by replacing ' with '' (YAML single-quote escaping)
      local escaped
      escaped="${preflight_value//\'/\'\'}"
      echo "preflight_check: '${escaped}'"
    fi
    if [[ "${has_schema}" == "true" ]]; then
      echo "validation_loop:"
      echo "  script: scripts/validate-output-schema.sh"
      echo "  schema: schemas/review-result.schema.json"
    fi
  } > "${dir}/${filename}"

  # Also create dummy schema file so harness-config checks would pass if needed
  mkdir -p "${dir}/../schemas" 2>/dev/null || true
  mkdir -p "${REPO_ROOT}/schemas" 2>/dev/null || true
}

# Create a record JSON file with given consumers
# Args: path, harness_dir_for_sha, consumer_entries_json
create_record_with_consumers() {
  local record_path="$1"
  local harness_dir_for_sha="$2"
  local consumers_json="$3"
  local min_release="${4:-v0.59.0}"

  # Compute SHAs for all required keys from actual files
  local shas_json="{"
  local first=1
  for key in "${REQUIRED_HARNESS_KEYS[@]}"; do
    local base
    base="$(basename "${key}")"
    local file
    # Try fixture dir first, then repo root
    if [[ -f "${harness_dir_for_sha}/${base}" ]]; then
      file="${harness_dir_for_sha}/${base}"
    elif [[ -f "${harness_dir_for_sha}/${key}" ]]; then
      file="${harness_dir_for_sha}/${key}"
    elif [[ -f "${REPO_ROOT}/${key}" ]]; then
      file="${REPO_ROOT}/${key}"
    else
      # No file — use dummy sha
      file=""
    fi
    local sha="0000000000000000000000000000000000000000000000000000000000000000"
    if [[ -n "${file}" && -f "${file}" ]]; then
      sha="$(harness_sha256 "${file}")"
    fi
    if [[ ${first} -eq 1 ]]; then
      first=0
    else
      shas_json+=","
    fi
    shas_json+="\"${key}\": \"${sha}\""
  done
  shas_json+="}"

  # If consumers_json already contains harness_shas, use it directly; otherwise inject
  # For simplicity, we expect consumers_json to be array items already containing full fields
  # Caller provides fully-formed consumers array JSON; we just wrap
  cat > "${record_path}" <<EOF
{
  "minimum_cli_release": "${min_release}",
  "consumers": ${consumers_json}
}
EOF
}

# ---------------------------------------------------------------------------
# Tests

test_repo_state_passes_when_fieldless_and_record_absent() {
  # Repo state: no harness has top-level field, record absent → guard passes
  # This is the current real repo state (field lands in phase 5)
  if ! run_guard; then
    echo "repo guard should pass when no harness has top-level field and record is absent/incomplete"
    return 1
  fi
  return 0
}

test_guard_fails_when_field_without_complete_record() {
  setup_fixture_cleanup
  FIXTURE_COUNTER=$((FIXTURE_COUNTER + 1))
  local tmp
  tmp="${FIXTURE_ROOT_TEMP}/guard-fail-${FIXTURE_COUNTER}"
  mkdir -p "${tmp}/harness"

  # One harness with top-level field, no record
  create_fixture_harness "${tmp}/harness" "code.yaml" "${EXPECTED_PROBE}" "true"

  local output
  local exit_code=0
  output="$(HARNESS_DIR="${tmp}/harness" RECORD_PATH="${tmp}/preflight-verification.json" run_guard 2>&1)" || exit_code=$?

  if [[ ${exit_code} -eq 0 ]]; then
    echo "guard should fail when top-level field present without complete record"
    return 1
  fi
  if ! echo "${output}" | grep -q "GUARD FAIL"; then
    echo "expected GUARD FAIL in output: ${output}"
    return 1
  fi
  return 0
}

test_guard_fails_with_malformed_json() {
  setup_fixture_cleanup
  FIXTURE_COUNTER=$((FIXTURE_COUNTER + 1))
  local tmp
  tmp="${FIXTURE_ROOT_TEMP}/guard-malformed-${FIXTURE_COUNTER}"
  mkdir -p "${tmp}/harness"
  create_fixture_harness "${tmp}/harness" "code.yaml" "${EXPECTED_PROBE}" "true"
  printf '{ malformed json ' > "${tmp}/preflight-verification.json"

  local output exit_code=0
  output="$(HARNESS_DIR="${tmp}/harness" RECORD_PATH="${tmp}/preflight-verification.json" run_guard 2>&1)" || exit_code=$?

  if [[ ${exit_code} -eq 0 ]]; then
    echo "guard should fail with malformed JSON"
    return 1
  fi
  if ! echo "${output}" | grep -q "GUARD FAIL"; then
    echo "expected GUARD FAIL for malformed JSON: ${output}"
    return 1
  fi
  return 0
}

test_guard_fails_with_wrong_field_types() {
  setup_fixture_cleanup
  FIXTURE_COUNTER=$((FIXTURE_COUNTER + 1))
  local tmp
  tmp="${FIXTURE_ROOT_TEMP}/guard-wrongtype-${FIXTURE_COUNTER}"
  mkdir -p "${tmp}/harness"
  create_fixture_harness "${tmp}/harness" "code.yaml" "${EXPECTED_PROBE}" "true"

  # minimum_cli_release is number, not string
  cat > "${tmp}/preflight-verification.json" <<'EOF'
{
  "minimum_cli_release": 123,
  "consumers": [
    {
      "consumer": "fullsend-ai/fullsend",
      "pin": "abc123",
      "cli_version": "v0.59.0",
      "verified_at": "2026-12-08T15:04:05Z",
      "harness_shas": {
        "harness/code.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/fix.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/prioritize.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/retro.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/review.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/scribe.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/triage.yaml": "0000000000000000000000000000000000000000000000000000000000000000"
      },
      "evidence_link": "https://github.com/fullsend-ai/agents/issues/1753#issuecomment-1"
    }
  ]
}
EOF

  local output exit_code=0
  output="$(HARNESS_DIR="${tmp}/harness" RECORD_PATH="${tmp}/preflight-verification.json" run_guard 2>&1)" || exit_code=$?

  if [[ ${exit_code} -eq 0 ]]; then
    echo "guard should fail with wrong field types"
    return 1
  fi
  if ! echo "${output}" | grep -q "GUARD FAIL"; then
    echo "expected GUARD FAIL for wrong field types: ${output}"
    return 1
  fi
  return 0
}

test_guard_fails_with_wrong_semantic_formats() {
  setup_fixture_cleanup
  local cases=(
    "non-semver minimum_cli_release:{\"minimum_cli_release\": \"not-semver\", \"consumers\": [{\"consumer\": \"fullsend-ai/fullsend\", \"pin\": \"abc\", \"cli_version\": \"v0.59.0\", \"verified_at\": \"2026-12-08T15:04:05Z\", \"harness_shas\": {\"harness/code.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/fix.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/prioritize.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/retro.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/review.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/scribe.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/triage.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\"}, \"evidence_link\": \"https://github.com/fullsend-ai/agents/issues/1753#issuecomment-1\"}]}"
    "non-ISO8601 verified_at:{\"minimum_cli_release\": \"v0.59.0\", \"consumers\": [{\"consumer\": \"fullsend-ai/fullsend\", \"pin\": \"abc\", \"cli_version\": \"v0.59.0\", \"verified_at\": \"not-iso8601\", \"harness_shas\": {\"harness/code.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/fix.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/prioritize.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/retro.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/review.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/scribe.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/triage.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\"}, \"evidence_link\": \"https://github.com/fullsend-ai/agents/issues/1753#issuecomment-1\"}]}"
    "non-owner/repo consumer:{\"minimum_cli_release\": \"v0.59.0\", \"consumers\": [{\"consumer\": \"not a valid consumer!!!\", \"pin\": \"abc\", \"cli_version\": \"v0.59.0\", \"verified_at\": \"2026-12-08T15:04:05Z\", \"harness_shas\": {\"harness/code.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/fix.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/prioritize.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/retro.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/review.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/scribe.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"harness/triage.yaml\": \"0000000000000000000000000000000000000000000000000000000000000000\"}, \"evidence_link\": \"https://github.com/fullsend-ai/agents/issues/1753#issuecomment-1\"}]}"
  )

  local case_spec
  for case_spec in "${cases[@]}"; do
    FIXTURE_COUNTER=$((FIXTURE_COUNTER + 1))
    local tmp
    tmp="${FIXTURE_ROOT_TEMP}/guard-semantic-${FIXTURE_COUNTER}"
    mkdir -p "${tmp}/harness"
    create_fixture_harness "${tmp}/harness" "code.yaml" "${EXPECTED_PROBE}" "true"

    local label="${case_spec%%:*}"
    local json_content="${case_spec#*:}"

    printf '%s' "${json_content}" > "${tmp}/preflight-verification.json"

    local output exit_code=0
    output="$(HARNESS_DIR="${tmp}/harness" RECORD_PATH="${tmp}/preflight-verification.json" run_guard 2>&1)" || exit_code=$?

    if [[ ${exit_code} -eq 0 ]]; then
      echo "guard should fail with wrong semantic format: ${label}"
      return 1
    fi
    if ! echo "${output}" | grep -q "GUARD FAIL"; then
      echo "expected GUARD FAIL for ${label}: ${output}"
      return 1
    fi
  done
  return 0
}

test_guard_fails_with_missing_inventory_consumers() {
  setup_fixture_cleanup
  FIXTURE_COUNTER=$((FIXTURE_COUNTER + 1))
  local tmp
  tmp="${FIXTURE_ROOT_TEMP}/guard-missing-consumers-${FIXTURE_COUNTER}"
  mkdir -p "${tmp}/harness"
  create_fixture_harness "${tmp}/harness" "code.yaml" "${EXPECTED_PROBE}" "true"

  # Record with empty consumers array (missing inventory consumers)
  cat > "${tmp}/preflight-verification.json" <<'EOF'
{
  "minimum_cli_release": "v0.59.0",
  "consumers": []
}
EOF

  local output exit_code=0
  output="$(HARNESS_DIR="${tmp}/harness" RECORD_PATH="${tmp}/preflight-verification.json" run_guard 2>&1)" || exit_code=$?

  if [[ ${exit_code} -eq 0 ]]; then
    echo "guard should fail with missing inventory consumers (empty array)"
    return 1
  fi
  if ! echo "${output}" | grep -q "GUARD FAIL"; then
    echo "expected GUARD FAIL for missing inventory consumers: ${output}"
    return 1
  fi
  return 0
}

test_guard_fails_with_missing_harness_shas_keys() {
  setup_fixture_cleanup
  FIXTURE_COUNTER=$((FIXTURE_COUNTER + 1))
  local tmp
  tmp="${FIXTURE_ROOT_TEMP}/guard-missing-sha-key-${FIXTURE_COUNTER}"
  mkdir -p "${tmp}/harness"
  create_fixture_harness "${tmp}/harness" "code.yaml" "${EXPECTED_PROBE}" "true"

  # Record with harness_shas missing one key (only 6 of 7)
  cat > "${tmp}/preflight-verification.json" <<'EOF'
{
  "minimum_cli_release": "v0.59.0",
  "consumers": [
    {
      "consumer": "fullsend-ai/fullsend",
      "pin": "abc123",
      "cli_version": "v0.59.0",
      "verified_at": "2026-12-08T15:04:05Z",
      "harness_shas": {
        "harness/code.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/fix.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/prioritize.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/retro.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/review.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/scribe.yaml": "0000000000000000000000000000000000000000000000000000000000000000"
      },
      "evidence_link": "https://github.com/fullsend-ai/agents/issues/1753#issuecomment-1"
    }
  ]
}
EOF

  local output exit_code=0
  output="$(HARNESS_DIR="${tmp}/harness" RECORD_PATH="${tmp}/preflight-verification.json" run_guard 2>&1)" || exit_code=$?

  if [[ ${exit_code} -eq 0 ]]; then
    echo "guard should fail with missing harness_shas keys"
    return 1
  fi
  if ! echo "${output}" | grep -q "GUARD FAIL"; then
    echo "expected GUARD FAIL for missing harness_shas keys: ${output}"
    return 1
  fi
  return 0
}

test_guard_fails_with_duplicate_consumers() {
  setup_fixture_cleanup
  FIXTURE_COUNTER=$((FIXTURE_COUNTER + 1))
  local tmp
  tmp="${FIXTURE_ROOT_TEMP}/guard-dup-${FIXTURE_COUNTER}"
  mkdir -p "${tmp}/harness"
  create_fixture_harness "${tmp}/harness" "code.yaml" "${EXPECTED_PROBE}" "true"

  cat > "${tmp}/preflight-verification.json" <<'EOF'
{
  "minimum_cli_release": "v0.59.0",
  "consumers": [
    {
      "consumer": "fullsend-ai/fullsend",
      "pin": "abc123",
      "cli_version": "v0.59.0",
      "verified_at": "2026-12-08T15:04:05Z",
      "harness_shas": {
        "harness/code.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/fix.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/prioritize.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/retro.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/review.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/scribe.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/triage.yaml": "0000000000000000000000000000000000000000000000000000000000000000"
      },
      "evidence_link": "https://github.com/fullsend-ai/agents/issues/1753#issuecomment-1"
    },
    {
      "consumer": "fullsend-ai/fullsend",
      "pin": "def456",
      "cli_version": "v0.59.0",
      "verified_at": "2026-12-08T15:04:05Z",
      "harness_shas": {
        "harness/code.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/fix.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/prioritize.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/retro.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/review.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/scribe.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/triage.yaml": "0000000000000000000000000000000000000000000000000000000000000000"
      },
      "evidence_link": "https://github.com/fullsend-ai/agents/issues/1753#issuecomment-2"
    }
  ]
}
EOF

  local output exit_code=0
  output="$(HARNESS_DIR="${tmp}/harness" RECORD_PATH="${tmp}/preflight-verification.json" run_guard 2>&1)" || exit_code=$?

  if [[ ${exit_code} -eq 0 ]]; then
    echo "guard should fail with duplicate consumer entries"
    return 1
  fi
  if ! echo "${output}" | grep -q "GUARD FAIL"; then
    echo "expected GUARD FAIL for duplicate consumers: ${output}"
    return 1
  fi
  return 0
}

test_guard_fails_with_harness_sha_mismatch() {
  setup_fixture_cleanup
  FIXTURE_COUNTER=$((FIXTURE_COUNTER + 1))
  local tmp
  tmp="${FIXTURE_ROOT_TEMP}/guard-sha-mismatch-${FIXTURE_COUNTER}"
  mkdir -p "${tmp}/harness"

  # Create a harness file — its SHA will be computed
  create_fixture_harness "${tmp}/harness" "code.yaml" "${EXPECTED_PROBE}" "true"
  local actual_sha
  actual_sha="$(harness_sha256 "${tmp}/harness/code.yaml")"
  # Create a record with a different SHA
  local wrong_sha="ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
  if [[ "${actual_sha}" == "${wrong_sha}" ]]; then
    wrong_sha="eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
  fi

  cat > "${tmp}/preflight-verification.json" <<EOF
{
  "minimum_cli_release": "v0.59.0",
  "consumers": [
    {
      "consumer": "fullsend-ai/fullsend",
      "pin": "abc123",
      "cli_version": "v0.59.0",
      "verified_at": "2026-12-08T15:04:05Z",
      "harness_shas": {
        "harness/code.yaml": "${wrong_sha}",
        "harness/fix.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/prioritize.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/retro.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/review.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/scribe.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/triage.yaml": "0000000000000000000000000000000000000000000000000000000000000000"
      },
      "evidence_link": "https://github.com/fullsend-ai/agents/issues/1753#issuecomment-1"
    }
  ]
}
EOF

  local output exit_code=0
  output="$(HARNESS_DIR="${tmp}/harness" RECORD_PATH="${tmp}/preflight-verification.json" run_guard 2>&1)" || exit_code=$?

  if [[ ${exit_code} -eq 0 ]]; then
    echo "guard should fail with harness SHA mismatch"
    return 1
  fi
  if ! echo "${output}" | grep -q "GUARD FAIL"; then
    echo "expected GUARD FAIL for SHA mismatch: ${output}"
    return 1
  fi
  return 0
}

test_regression_fails_when_complete_record_but_missing_field() {
  setup_fixture_cleanup
  FIXTURE_COUNTER=$((FIXTURE_COUNTER + 1))
  local tmp
  tmp="${FIXTURE_ROOT_TEMP}/regression-missing-field-${FIXTURE_COUNTER}"
  mkdir -p "${tmp}/harness"

  # Create harness WITHOUT top-level field (schema-validating, so it should have it)
  create_fixture_harness "${tmp}/harness" "code.yaml" "" "true"

  # Create a complete record with correct SHAs for this harness state (no top-level field)
  local sha
  sha="$(harness_sha256 "${tmp}/harness/code.yaml")"

  cat > "${tmp}/preflight-verification.json" <<EOF
{
  "minimum_cli_release": "v0.59.0",
  "consumers": [
    {
      "consumer": "fullsend-ai/fullsend",
      "pin": "abc123",
      "cli_version": "v0.59.0",
      "verified_at": "2026-12-08T15:04:05Z",
      "harness_shas": {
        "harness/code.yaml": "${sha}",
        "harness/fix.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/prioritize.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/retro.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/review.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/scribe.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/triage.yaml": "0000000000000000000000000000000000000000000000000000000000000000"
      },
      "evidence_link": "https://github.com/fullsend-ai/agents/issues/1753#issuecomment-1"
    }
  ]
}
EOF

  local output exit_code=0
  output="$(HARNESS_DIR="${tmp}/harness" RECORD_PATH="${tmp}/preflight-verification.json" run_guard 2>&1)" || exit_code=$?

  if [[ ${exit_code} -eq 0 ]]; then
    echo "regression should fail when complete record but harness missing field"
    return 1
  fi
  if ! echo "${output}" | grep -q "REGRESSION FAIL"; then
    echo "expected REGRESSION FAIL for missing field: ${output}"
    return 1
  fi
  return 0
}

test_regression_fails_with_non_literal_values() {
  setup_fixture_cleanup
  local non_literal_cases=(
    "script path:scripts/foo.sh"
    "\$VAR:\$MY_VAR"
    "\${VAR}:\${MY_VAR}"
    "\$(...):\$(echo hi)"
    "backticks:\`echo hi\`"
    "os.environ:python3 -c \"import os; print(os.environ['TOKEN'])\""
  )

  local case_spec
  for case_spec in "${non_literal_cases[@]}"; do
    FIXTURE_COUNTER=$((FIXTURE_COUNTER + 1))
    local tmp
    tmp="${FIXTURE_ROOT_TEMP}/regression-nonliteral-${FIXTURE_COUNTER}"
    mkdir -p "${tmp}/harness"

    local label="${case_spec%%:*}"
    local probe_value="${case_spec#*:}"

    create_fixture_harness "${tmp}/harness" "code.yaml" "${probe_value}" "true"
    local sha
    sha="$(harness_sha256 "${tmp}/harness/code.yaml")"

    cat > "${tmp}/preflight-verification.json" <<EOF
{
  "minimum_cli_release": "v0.59.0",
  "consumers": [
    {
      "consumer": "fullsend-ai/fullsend",
      "pin": "abc123",
      "cli_version": "v0.59.0",
      "verified_at": "2026-12-08T15:04:05Z",
      "harness_shas": {
        "harness/code.yaml": "${sha}",
        "harness/fix.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/prioritize.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/retro.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/review.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/scribe.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/triage.yaml": "0000000000000000000000000000000000000000000000000000000000000000"
      },
      "evidence_link": "https://github.com/fullsend-ai/agents/issues/1753#issuecomment-1"
    }
  ]
}
EOF

    local output exit_code=0
    output="$(HARNESS_DIR="${tmp}/harness" RECORD_PATH="${tmp}/preflight-verification.json" run_guard 2>&1)" || exit_code=$?

    if [[ ${exit_code} -eq 0 ]]; then
      echo "regression should fail with non-literal value: ${label} (${probe_value}) output: ${output}"
      return 1
    fi
    if ! echo "${output}" | grep -q "REGRESSION FAIL"; then
      echo "expected REGRESSION FAIL for non-literal ${label}: ${output}"
      return 1
    fi
  done
  return 0
}

test_guard_passes_in_guard_mode_when_no_field_and_incomplete() {
  setup_fixture_cleanup
  FIXTURE_COUNTER=$((FIXTURE_COUNTER + 1))
  local tmp
  tmp="${FIXTURE_ROOT_TEMP}/guard-pass-no-field-${FIXTURE_COUNTER}"
  mkdir -p "${tmp}/harness"

  # Harness without top-level field, no record → guard passes
  create_fixture_harness "${tmp}/harness" "code.yaml" "" "true"

  local output exit_code=0
  output="$(HARNESS_DIR="${tmp}/harness" RECORD_PATH="${tmp}/preflight-verification.json" run_guard 2>&1)" || exit_code=$?

  if [[ ${exit_code} -ne 0 ]]; then
    echo "guard should pass when no top-level field and record incomplete: ${output}"
    return 1
  fi
  return 0
}

test_guard_passes_in_regression_mode_when_complete_and_valid() {
  setup_fixture_cleanup
  FIXTURE_COUNTER=$((FIXTURE_COUNTER + 1))
  local tmp
  tmp="${FIXTURE_ROOT_TEMP}/regression-pass-${FIXTURE_COUNTER}"
  mkdir -p "${tmp}/harness"

  create_fixture_harness "${tmp}/harness" "code.yaml" "${EXPECTED_PROBE}" "true"
  local sha
  sha="$(harness_sha256 "${tmp}/harness/code.yaml")"

  cat > "${tmp}/preflight-verification.json" <<EOF
{
  "minimum_cli_release": "v0.59.0",
  "consumers": [
    {
      "consumer": "fullsend-ai/fullsend",
      "pin": "abc123",
      "cli_version": "v0.59.0",
      "verified_at": "2026-12-08T15:04:05Z",
      "harness_shas": {
        "harness/code.yaml": "${sha}",
        "harness/fix.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/prioritize.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/retro.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/review.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/scribe.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/triage.yaml": "0000000000000000000000000000000000000000000000000000000000000000"
      },
      "evidence_link": "https://github.com/fullsend-ai/agents/issues/1753#issuecomment-1"
    }
  ]
}
EOF

  local output exit_code=0
  output="$(HARNESS_DIR="${tmp}/harness" RECORD_PATH="${tmp}/preflight-verification.json" run_guard 2>&1)" || exit_code=$?

  if [[ ${exit_code} -ne 0 ]]; then
    echo "guard should pass when complete record and valid harness: ${output}"
    return 1
  fi
  return 0
}

test_evidence_link_shape_only() {
  setup_fixture_cleanup
  FIXTURE_COUNTER=$((FIXTURE_COUNTER + 1))
  local tmp
  tmp="${FIXTURE_ROOT_TEMP}/evidence-shape-${FIXTURE_COUNTER}"
  mkdir -p "${tmp}/harness"
  create_fixture_harness "${tmp}/harness" "code.yaml" "${EXPECTED_PROBE}" "true"
  local sha
  sha="$(harness_sha256 "${tmp}/harness/code.yaml")"

  # evidence_link that is not https GitHub URL should fail
  cat > "${tmp}/preflight-verification.json" <<EOF
{
  "minimum_cli_release": "v0.59.0",
  "consumers": [
    {
      "consumer": "fullsend-ai/fullsend",
      "pin": "abc123",
      "cli_version": "v0.59.0",
      "verified_at": "2026-12-08T15:04:05Z",
      "harness_shas": {
        "harness/code.yaml": "${sha}",
        "harness/fix.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/prioritize.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/retro.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/review.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/scribe.yaml": "0000000000000000000000000000000000000000000000000000000000000000",
        "harness/triage.yaml": "0000000000000000000000000000000000000000000000000000000000000000"
      },
      "evidence_link": "http://example.com/not-github"
    }
  ]
}
EOF

  local output exit_code=0
  output="$(HARNESS_DIR="${tmp}/harness" RECORD_PATH="${tmp}/preflight-verification.json" run_guard 2>&1)" || exit_code=$?

  # With non-github evidence_link, record is incomplete → guard-fail if harness has field
  if [[ ${exit_code} -eq 0 ]]; then
    echo "guard should fail when evidence_link is not https GitHub URL (record incomplete + field present)"
    return 1
  fi
  if ! echo "${output}" | grep -q "GUARD FAIL"; then
    echo "expected GUARD FAIL for bad evidence_link shape: ${output}"
    return 1
  fi
  return 0
}

test_yq_version_recorded() {
  # Verify yq version is recorded/pinned — at least that yq --version succeeds
  local ver
  ver="$(yq --version 2>&1 || true)"
  if [[ -z "${ver}" ]]; then
    echo "yq --version produced no output"
    return 1
  fi
  # Record version for PR body — print it
  echo "yq version: ${ver}" >&2
  return 0
}

# ---------------------------------------------------------------------------
# Main

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  run_test "repo-state-passes-when-fieldless-and-record-absent" test_repo_state_passes_when_fieldless_and_record_absent
  run_test "guard-fails-when-field-without-complete-record" test_guard_fails_when_field_without_complete_record
  run_test "guard-fails-with-malformed-json" test_guard_fails_with_malformed_json
  run_test "guard-fails-with-wrong-field-types" test_guard_fails_with_wrong_field_types
  run_test "guard-fails-with-wrong-semantic-formats" test_guard_fails_with_wrong_semantic_formats
  run_test "guard-fails-with-missing-inventory-consumers" test_guard_fails_with_missing_inventory_consumers
  run_test "guard-fails-with-missing-harness-shas-keys" test_guard_fails_with_missing_harness_shas_keys
  run_test "guard-fails-with-duplicate-consumers" test_guard_fails_with_duplicate_consumers
  run_test "guard-fails-with-harness-sha-mismatch" test_guard_fails_with_harness_sha_mismatch
  run_test "regression-fails-when-complete-record-but-missing-field" test_regression_fails_when_complete_record_but_missing_field
  run_test "regression-fails-with-non-literal-values" test_regression_fails_with_non_literal_values
  run_test "guard-passes-when-no-field-and-incomplete" test_guard_passes_in_guard_mode_when_no_field_and_incomplete
  run_test "guard-passes-when-complete-and-valid" test_guard_passes_in_regression_mode_when_complete_and_valid
  run_test "evidence-link-shape-only" test_evidence_link_shape_only
  run_test "yq-version-recorded" test_yq_version_recorded

  # Final repo-state assertion: run guard against the real tree
  # This is the integration assertion that the repo state is coherent now:
  # no harness carries top-level field while record is absent → should pass
  run_test "repo-guard-passes-on-real-tree" run_guard

  if [[ ${FAILURES} -eq 0 ]]; then
    echo
    echo "All tests passed"
    exit 0
  else
    echo
    echo "${FAILURES} test(s) failed"
    exit 1
  fi
fi
