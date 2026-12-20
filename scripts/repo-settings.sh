#!/usr/bin/env bash
# Repository settings the attestation ladder depends on, as code.
#
#   scripts/repo-settings.sh apply    create or update them (needs repo admin)
#   scripts/repo-settings.sh verify   read-only; compare and report drift
#
# verify exit codes:  0 all settings match
#                     1 drift: something is set differently
#                     3 no drift seen, but at least one setting could not be read
#                       with this token (needs admin); treated as a warning
# Settings: ruleset, private vulnerability reporting, Dependabot alerts and
# security updates, secret scanning + push protection, CodeQL default setup off,
# two labels.
# apply exit code is 0 on success, non-zero on the first failed call.
#
# Not managed here, on purpose (see docs/certification/):
#   - immutable releases: may conflict with release-please editing releases after
#     it creates them. A guide step: immutable-releases.md
#   - npm 2FA / token policy: lives on npmjs.com, not in GitHub:
#     npm-publishing-2fa.md
#   - the OpenSSF Best Practices badge: best-practices-badge.md
#
# Needs: gh (authenticated), jq.
set -euo pipefail

MODE="${1:-}"
REPO="${REPO:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
RULESET_NAME="main protection"

# Must equal the job names in .github/workflows (ci.yml jobs `check` x node
# 22/24, `interop`, `package`; codeql.yml job `analyze`). A rename there without
# a rename here makes every PR unmergeable, which verify reports as drift.
REQUIRED_CHECKS=(
  "Check on Node 22"
  "Check on Node 24"
  "Interop, Node 24 and workerd"
  "Tarball contents"
  "CodeQL"
)

LABELS=(
  "crypto-relevant|b60205|Touches a path on the crypto list (.github/crypto-paths.txt)"
  "hygiene-only|0e8a16|Touches no path on the crypto list"
)

usage() { echo "usage: $0 apply|verify" >&2; exit 64; }
[ "$MODE" = apply ] || [ "$MODE" = verify ] || usage

drift=0
unreadable=0
ok()    { echo "ok      $*"; }
bad()   { echo "DRIFT   $*"; drift=1; }
warn()  { echo "WARN    $*"; unreadable=1; }

# gh api that returns the body on success, and an empty string plus a non-zero
# status when the token may not read it.
read_api() { gh api "$@" 2>/dev/null; }

ruleset_body() {
  local checks
  checks=$(printf '%s\n' "${REQUIRED_CHECKS[@]}" | jq -R '{context: ., integration_id: 15368}' | jq -s .)
  jq -n --arg name "$RULESET_NAME" --argjson checks "$checks" '{
    name: $name,
    target: "branch",
    enforcement: "active",
    conditions: { ref_name: { include: ["~DEFAULT_BRANCH"], exclude: [] } },
    # Repository admins may merge a PR whose checks cannot run: release-please
    # opens its PR with GITHUB_TOKEN, and GitHub does not start workflows for it.
    bypass_actors: [ { actor_id: 5, actor_type: "RepositoryRole", bypass_mode: "pull_request" } ],
    rules: [
      { type: "deletion" },
      { type: "non_fast_forward" },
      { type: "pull_request", parameters: {
          required_approving_review_count: 0,
          dismiss_stale_reviews_on_push: false,
          require_code_owner_review: false,
          require_last_push_approval: false,
          required_review_thread_resolution: false } },
      { type: "required_status_checks", parameters: {
          strict_required_status_checks_policy: false,
          required_status_checks: $checks } }
    ]
  }'
}

find_ruleset_id() {
  read_api "repos/$REPO/rulesets" | jq -r --arg n "$RULESET_NAME" '.[] | select(.name == $n) | .id' | head -n1
}

apply() {
  echo "Applying settings to $REPO"

  local id
  id=$(find_ruleset_id || true)
  if [ -n "$id" ]; then
    ruleset_body | gh api -X PUT "repos/$REPO/rulesets/$id" --input - > /dev/null
    ok "ruleset '$RULESET_NAME' updated (id $id)"
  else
    ruleset_body | gh api -X POST "repos/$REPO/rulesets" --input - > /dev/null
    ok "ruleset '$RULESET_NAME' created"
  fi

  gh api -X PUT "repos/$REPO/private-vulnerability-reporting" > /dev/null
  ok "private vulnerability reporting enabled"

  # Security updates need the alerts first; without them the next call is a 422.
  gh api -X PUT "repos/$REPO/vulnerability-alerts" > /dev/null
  ok "Dependabot alerts enabled"

  gh api -X PUT "repos/$REPO/automated-security-fixes" > /dev/null
  ok "Dependabot security updates enabled"

  jq -n '{security_and_analysis: {secret_scanning: {status: "enabled"}, secret_scanning_push_protection: {status: "enabled"}}}' \
    | gh api -X PATCH "repos/$REPO" --input - > /dev/null
  ok "secret scanning and push protection enabled"

  # CodeQL runs from .github/workflows/codeql.yml (advanced setup). Default
  # setup would upload a second analysis for the same language.
  local state
  state=$(read_api "repos/$REPO/code-scanning/default-setup" | jq -r .state || echo unknown)
  if [ "$state" = configured ]; then
    gh api -X PATCH "repos/$REPO/code-scanning/default-setup" -f state=not-configured > /dev/null
    ok "CodeQL default setup switched off (the workflow replaces it)"
  else
    ok "CodeQL default setup already off ($state)"
  fi

  local spec name color desc
  for spec in "${LABELS[@]}"; do
    IFS='|' read -r name color desc <<< "$spec"
    if gh api "repos/$REPO/labels/$name" > /dev/null 2>&1; then
      gh api -X PATCH "repos/$REPO/labels/$name" -f color="$color" -f description="$desc" > /dev/null
    else
      gh api -X POST "repos/$REPO/labels" -f name="$name" -f color="$color" -f description="$desc" > /dev/null
    fi
    ok "label '$name'"
  done
}

verify() {
  echo "Verifying settings of $REPO (read-only)"

  # --- ruleset
  local id body
  if ! body=$(read_api "repos/$REPO/rulesets"); then
    warn "rulesets: not readable with this token"
  else
    id=$(jq -r --arg n "$RULESET_NAME" '.[] | select(.name == $n) | .id' <<< "$body" | head -n1)
    if [ -z "$id" ]; then
      bad "ruleset '$RULESET_NAME' does not exist"
    elif ! body=$(read_api "repos/$REPO/rulesets/$id"); then
      warn "ruleset '$RULESET_NAME' exists but its rules are not readable with this token"
    else
      [ "$(jq -r .enforcement <<< "$body")" = active ] && ok "ruleset is active" || bad "ruleset is not active"
      [ "$(jq -r '.conditions.ref_name.include | index("~DEFAULT_BRANCH") != null' <<< "$body")" = true ] \
        && ok "ruleset targets the default branch" || bad "ruleset does not target the default branch"
      local t
      for t in deletion non_fast_forward pull_request; do
        [ "$(jq -r --arg t "$t" '[.rules[].type] | index($t) != null' <<< "$body")" = true ] \
          && ok "rule $t" || bad "rule $t is missing"
      done
      local have want
      # Context AND source app: a check of the same name posted by another app
      # must not satisfy the gate.
      have=$(jq -r '[.rules[] | select(.type == "required_status_checks") | .parameters.required_status_checks[] | "\(.context)|\(.integration_id // "none")"] | sort | .[]' <<< "$body")
      want=$(printf '%s|15368\n' "${REQUIRED_CHECKS[@]}" | sort)
      [ "$have" = "$want" ] && ok "required checks match the workflows" \
        || bad "required checks differ. want: $(tr '\n' ',' <<< "$want") have: $(tr '\n' ',' <<< "$have")"
    fi
  fi

  # --- private vulnerability reporting
  if body=$(read_api "repos/$REPO/private-vulnerability-reporting"); then
    [ "$(jq -r .enabled <<< "$body")" = true ] && ok "private vulnerability reporting on" || bad "private vulnerability reporting is off"
  else
    warn "private vulnerability reporting: not readable with this token"
  fi

  # --- Dependabot alerts: 204 = on, 404 = off, 403 = not readable with this token
  local code
  code=$(gh api -i "repos/$REPO/vulnerability-alerts" 2>&1 | head -n1 | awk '{print $2}' || true)
  case "$code" in
    204) ok "Dependabot alerts on" ;;
    404) bad "Dependabot alerts are off" ;;
    *)   warn "Dependabot alerts: not readable with this token (HTTP ${code:-?})" ;;
  esac

  # --- secret scanning and push protection (security_and_analysis is visible to admins only)
  if body=$(read_api "repos/$REPO") && [ "$(jq -r '.security_and_analysis // "none"' <<< "$body")" != none ]; then
    local f
    for f in secret_scanning secret_scanning_push_protection; do
      [ "$(jq -r --arg f "$f" '.security_and_analysis[$f].status' <<< "$body")" = enabled ] \
        && ok "$f enabled" || bad "$f is not enabled"
    done
  else
    warn "secret scanning settings: not readable with this token"
  fi

  # --- Dependabot security updates
  if body=$(read_api "repos/$REPO/automated-security-fixes"); then
    [ "$(jq -r .enabled <<< "$body")" = true ] && ok "Dependabot security updates on" || bad "Dependabot security updates are off"
  else
    warn "Dependabot security updates: not readable with this token"
  fi

  # --- CodeQL default setup must be off
  if body=$(read_api "repos/$REPO/code-scanning/default-setup"); then
    [ "$(jq -r .state <<< "$body")" = not-configured ] && ok "CodeQL default setup off" || bad "CodeQL default setup is on; it conflicts with codeql.yml"
  else
    warn "CodeQL default setup: not readable with this token"
  fi

  # --- labels (readable by anyone with read access)
  local spec name
  for spec in "${LABELS[@]}"; do
    name="${spec%%|*}"
    gh api "repos/$REPO/labels/$name" > /dev/null 2>&1 && ok "label '$name'" || bad "label '$name' is missing"
  done

  if [ "$drift" -ne 0 ]; then echo "Result: DRIFT"; exit 1; fi
  if [ "$unreadable" -ne 0 ]; then echo "Result: no drift seen, some settings unreadable"; exit 3; fi
  echo "Result: all settings match"
}

"$MODE"
