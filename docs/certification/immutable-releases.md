# GitHub immutable releases

**Status: BLOCKED. Do not enable yet.** PR #25 (release evidence) uploads SBOM and attestation
assets to the release *after* it is published. An immutable release refuses that upload, so enabling
the setting now would break the evidence step. Unblock by changing PR #25 to attach assets before
publishing (create the release as a draft, upload, then publish), then dry-run below.

**Who:** repository admin. **Cost:** $0.
Source: <https://github.blog/changelog/2025-10-28-immutable-releases-are-now-generally-available/>.

Immutable releases lock a release's tag and assets once published and attach a signed release
attestation. This lifts Scorecard's Signed-Releases and supports the SLSA story.

## Why it is not in `scripts/repo-settings.sh`

release-please creates the release and may edit it afterwards; an immutable release cannot be edited.
Verify before relying on it: whether that breaks the release job is untested (the research flagged the
conflict but did not run it).

## Steps (once unblocked)

1. Test on a scratch repository: copy `release-please.yml` and the evidence workflow, enable the setting,
   cut two releases. Watch for failures when release-please updates the release and when assets are uploaded.
2. If it passes: Settings → General → Releases → **Enable release immutability** on the real repo.
3. Cut the next real release and confirm the release page shows the attestation.
4. If it fails: leave it off, note the reason here.

## Evidence to publish

The release page's immutability badge and `gh release verify <tag>`.

## Do not claim

Immutability for releases published before the setting was enabled.
