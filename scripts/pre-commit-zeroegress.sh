#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: pre-commit-zeroegress.sh <redactrail|pipeguard> [files...]" >&2
  exit 2
fi

TOOL="$1"
shift

if [ "$#" -eq 0 ]; then
  exit 0
fi

if ! command -v node >/dev/null 2>&1; then
  echo "ZeroEgress pre-commit hook requires Node.js >= 20 on PATH." >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CLI_BIN="${REPO_ROOT}/packages/cli/dist/cli.mjs"

if [ ! -f "$CLI_BIN" ]; then
  ZE_VERSION="${ZEROEGRESS_CLI_VERSION:-latest}"
  CACHE_ROOT="${XDG_CACHE_HOME:-${HOME}/.cache}/zeroegress-cli/${ZE_VERSION}"
  mkdir -p "$CACHE_ROOT"
  CLI_BIN="${CACHE_ROOT}/devsec-kit.mjs"

  if [ ! -f "$CLI_BIN" ]; then
    if [ "$ZE_VERSION" = "latest" ]; then
      BASE_URL="https://github.com/nguyenthanhthe/survival-venture-01/releases/latest/download"
    else
      BASE_URL="https://github.com/nguyenthanhthe/survival-venture-01/releases/download/${ZE_VERSION}"
    fi
    TMP_BIN="${CLI_BIN}.tmp.$$"
    curl -fsSL "${BASE_URL}/devsec-kit.mjs" -o "$TMP_BIN"
    curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${CACHE_ROOT}/SHA256SUMS.txt"
    EXPECTED_HASH="$(awk '$2 == "devsec-kit.mjs" || $2 == "./devsec-kit.mjs" { print $1; exit }' "${CACHE_ROOT}/SHA256SUMS.txt")"
    if [ -z "$EXPECTED_HASH" ]; then
      rm -f "$TMP_BIN"
      echo "Missing devsec-kit.mjs checksum in SHA256SUMS.txt" >&2
      exit 2
    fi
    if command -v sha256sum >/dev/null 2>&1; then
      ACTUAL_HASH="$(sha256sum "$TMP_BIN" | awk '{ print $1 }')"
    else
      ACTUAL_HASH="$(shasum -a 256 "$TMP_BIN" | awk '{ print $1 }')"
    fi
    if [ "$EXPECTED_HASH" != "$ACTUAL_HASH" ]; then
      rm -f "$TMP_BIN"
      echo "SHA-256 checksum mismatch for devsec-kit.mjs" >&2
      exit 2
    fi
    mv "$TMP_BIN" "$CLI_BIN"
  fi
fi

FAIL_ON="${ZEROEGRESS_FAIL_ON:-high}"
OVERALL_EXIT=0

for FILE in "$@"; do
  [ -f "$FILE" ] || continue
  set +e
  if [ "$TOOL" = "redactrail" ]; then
    node "$CLI_BIN" redactrail scan "$FILE" --format text --fail-on "$FAIL_ON"
    CODE=$?
  elif [ "$TOOL" = "pipeguard" ]; then
    node "$CLI_BIN" pipeguard audit "$FILE" --format text --fail-on "$FAIL_ON"
    CODE=$?
  else
    echo "Unsupported ZeroEgress pre-commit tool: $TOOL" >&2
    exit 2
  fi
  set -e

  if [ "$CODE" -ne 0 ]; then
    OVERALL_EXIT="$CODE"
  fi
done

exit "$OVERALL_EXIT"
