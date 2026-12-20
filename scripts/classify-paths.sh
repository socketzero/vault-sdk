#!/usr/bin/env bash
# Reads changed file paths on stdin, one per line (or NUL-separated with -z), and prints the ones that match
# a rule in .github/crypto-paths.txt (last match wins; `!glob` = hygiene). Exit 0 always; empty output means the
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

delim=$'\n'
if [ "${1:-}" = "-z" ]; then delim=''; fi

while IFS= read -r -d "$delim" path || [ -n "$path" ]; do
  # Fail closed: a name with a control character or git's quoting cannot be
  # trusted to match the globs, so it counts as crypto-relevant.
  if [[ "$path" == \"* || "$path" =~ [[:cntrl:]] ]]; then
    printf '%q\n' "$path"
    continue
  fi
  # Last matching rule wins; `!glob` marks hygiene, a plain glob marks crypto.
  hit=0
  for pattern in "${patterns[@]}"; do
    neg=0
    glob="$pattern"
    if [[ "$pattern" == !* ]]; then neg=1; glob="${pattern:1}"; fi
    # shellcheck disable=SC2254 # the glob is the point
    case "$path" in
      $glob) if [ "$neg" = 1 ]; then hit=0; else hit=1; fi ;;
    esac
  done
  if [ "$hit" = 1 ]; then printf '%q\n' "$path"; fi
done
