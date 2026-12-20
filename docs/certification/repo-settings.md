# Repository settings

**When:** once now, then whenever the weekly drift issue opens.
**Who:** a repository admin (a person; an Action cannot grant itself admin).

## What it covers

`scripts/repo-settings.sh` holds the settings as code:

| Setting | Why |
|---|---|
| Ruleset `main protection` on the default branch: no deletion, no force-push, pull request required, status checks required | Scorecard Branch-Protection; no history rewrite |
| Required checks: `Check on Node 22`, `Check on Node 24`, `Interop, Node 24 and workerd`, `Tarball contents`, `CodeQL` | the job names in `ci.yml` and `codeql.yml` |
| Private vulnerability reporting on | the disclosure path in SECURITY.md |
| Dependabot alerts on, then security updates on | automatic security PRs (updates need the alerts first) |
| Secret scanning and push protection on | free on public repositories |
| CodeQL default setup off | `codeql.yml` is the advanced setup; both cannot upload for one language |
| Labels `crypto-relevant`, `hygiene-only` | used by `crypto-paths.yml` |

Not in the script, on purpose: immutable releases ([guide](immutable-releases.md), currently blocked), npm settings
([guide](npm-publishing-2fa.md)).

## Steps

1. `gh auth login` as a user with the **admin** role on the repository; the token needs the `repo` scope (rulesets and repository settings need both).
2. Read only first: `scripts/repo-settings.sh verify`. Exit 0 = matches, 1 = drift, 3 = some settings unreadable with this token.
3. Apply: `scripts/repo-settings.sh apply`. It is idempotent: it updates the ruleset by name.
4. Verify again, then open **Settings → Rules → Rulesets** and read the ruleset once.
5. Optional, makes the weekly drift job exact: create a fine-grained token with read-only
   *Administration* on this repository and store it as the Actions secret `SETTINGS_AUDIT_TOKEN`.
   Without it the job reads what `GITHUB_TOKEN` can see and warns about the rest.

## Two decisions baked in (change the script if you disagree)

- **Reviews required: 0.** A solo maintainer cannot approve their own pull request. The PR is
  required (so CI runs before merge), the approval count is not; linear history is **not** required (the script does not add `required_linear_history`). Scorecard's Code-Review
  check stays low until a second reviewer exists; only a second person lifts that cap.
- **Admin may bypass, pull requests only.** release-please opens its release PR with
  `GITHUB_TOKEN`, and GitHub does not start workflows for events from that token, so the required
  checks never report on it. The bypass lets an admin merge that PR. Verify before relying on it:
  the first release after `apply` is the test. If you prefer, give release-please a GitHub App
  or PAT token so checks run, then drop the bypass.

## Evidence to publish

The ruleset itself is visible to admins only; what the public sees is the Scorecard
Branch-Protection result and the drift workflow's history.

## Do not claim

"Two-person review". There is none yet.

Source: GitHub rulesets REST API <https://docs.github.com/en/rest/repos/rules>.
Cost: $0.
