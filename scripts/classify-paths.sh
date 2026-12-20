#!/usr/bin/env bash
# Reads changed file paths on stdin, one per line, and prints the ones that match
# a glob in .github/crypto-paths.txt. Exit 0 always; empty output means the
# change is hygiene only. Shared by the crypto-paths workflow and by the release
# evidence, so the definition of "crypto-relevant" lives in exactly one file.
set -euo pipefail

list="${CRYPTO_PATHS_FILE:-$(dirname "$0")/../.github/crypto-paths.txt}"

patterns=()
while IFS= read -r line; do
  line="${line%%#*}"
  line="${line//[[:space:]]/}"
  [ -n "$line" ] && patterns+=("$line")
done < "$list"

while IFS= read -r path; do
  for pattern in "${patterns[@]}"; do
    # shellcheck disable=SC2254 # the glob is the point
    case "$path" in
      $pattern) printf '%s\n' "$path"; break ;;
    esac
  done
done
