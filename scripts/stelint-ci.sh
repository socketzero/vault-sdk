#!/usr/bin/env bash
# Runs the check of CI. CI has no ASD-STE100 word list, because its
# copyright does not let the project publish it. Thus this script removes the
# word list from the configuration and turns off the rule `vocabulary`. Then
# it runs the check with the given options. At the end, it puts back the
# configuration.
#
#   scripts/stelint-ci.sh --baseline stelint-baseline.json
#   scripts/stelint-ci.sh --write-baseline stelint-baseline.json
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

cfg=.stelint/config.toml
backup=$(mktemp)
cp "$cfg" "$backup"
trap 'cp "$backup" "$cfg"; rm -f "$backup"' EXIT

python3 - "$cfg" <<'PY'
import sys

path = sys.argv[1]
text = open(path).read()
asd = ', "~/.stelint/words/asd-ste100-issue9.toml"'
if asd not in text or "\n[rules]\n" not in text:
    sys.exit("stelint-ci: .stelint/config.toml changed; update scripts/stelint-ci.sh")
text = text.replace(asd, "").replace(
    "\n[rules]\n", '\n[rules]\nvocabulary = { level = "off" }\n', 1
)
open(path, "w").write(text)
PY

stelint "$@"
