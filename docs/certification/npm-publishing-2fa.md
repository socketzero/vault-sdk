# npm: require 2FA and disallow tokens

**When:** now. **Who:** the npm package owner (a person, on npmjs.com; GitHub settings cannot do it).
**Cost:** $0. Source: <https://docs.npmjs.com/trusted-publishers>.

Publishing already uses OIDC trusted publishing (`release-please.yml`, job `publish`), which also
gives provenance. This step removes the fallback: a leaked token can no longer publish.

## Steps

1. npmjs.com → package `@socket0/vault-sdk` → **Settings**.
2. Under *Publishing access* choose **Require two-factor authentication and disallow tokens**.
3. Under *Trusted publisher* confirm it is GitHub Actions, repository `socketzero/vault-sdk`,
   workflow `release-please.yml`.
4. Delete any automation or granular token that can publish this package (profile → Access Tokens).
5. Enable 2FA on every owner account (profile → Two-Factor Authentication, security key preferred).
6. Check the next release: the `publish` job must still succeed (OIDC is not a token).

## Do not enable "staged publishing" blindly

npm's staged publishing needs a human 2FA approval per publish and would break the fully
automated release. Verify before relying on it: the research notes say it is the default for
*new* trusted-publisher configs since 2026-09-03; check what your existing config does on the
next release and turn it off if it stalls.

## Evidence to publish

The provenance badge on the npm package page; "Published via trusted publishing" in the release notes.

## Do not claim

"No one can publish except CI". Package owners can still change these settings.
