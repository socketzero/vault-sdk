# GitHub immutable releases

**When:** after a dry run against release-please (below). **Who:** repository admin. **Cost:** $0.
Source: <https://github.blog/changelog/2025-10-28-immutable-releases-are-now-generally-available/>.

Immutable releases lock a release's tag and assets once published and attach a signed release
attestation. This lifts Scorecard's Signed-Releases and supports the SLSA story.

## Why it is not in `scripts/repo-settings.sh`

release-please creates the release and may edit it afterwards. An immutable release cannot be
edited. Verify before relying on it: whether that breaks the release job is untested.
(The research flagged the conflict but did not run it.)

## Steps

1. Test on a scratch repository: copy `release-please.yml`, enable the setting, cut two releases.
   Watch for failures when release-please updates the release after creating it, and when PR2's
   evidence job uploads assets (it must upload them **before** the release is published, or the
   upload will be refused).
2. If it passes: Settings → General → Releases → **Enable release immutability** on the real repo.
3. Cut the next real release and confirm the release page shows the attestation.
4. If it fails: leave it off, note the reason here, and revisit after PR2 settles the asset flow.

## Evidence to publish

The release page's immutability badge and `gh release verify <tag>`.

## Do not claim

Immutability for releases published before the setting was enabled.
