# The token of the release GitHub App

**When:** before the next release. **Who:** an owner of the GitHub
organization `socketzero`. **Price:** $0, 10 minutes.

GitHub starts no workflow for a pull request that `GITHUB_TOKEN` opens. Thus
the release PR of release-please gets no CI and no CodeQL. Scorecard counts
each of these PRs against `CI-Tests` and `SAST`, and the ruleset of `main`
does not get its necessary checks. A token of a GitHub App starts them.

## Steps

1. Open <https://github.com/organizations/socketzero/settings/apps/new>.
2. Write these values:
   - `GitHub App name`: `socket0-release`.
   - `Homepage URL`: the URL of this repository.
   - `Webhook`: clear `Active`.
   - Repository permissions: `Contents` read and write, **Pull requests**
     read and write. Keep each other permission at `No access`.
   - Where can this GitHub App be installed: `Only on this account`.
3. Select `Create GitHub App`. Write down the `Client ID`.
4. On the same page, select `Generate a private key`. GitHub sends a
   `.pem` file to your computer.
5. Select `Install App`. Install the GitHub App on `socketzero/vault-sdk` only.
6. In `socketzero/vault-sdk`, open `Settings > Environments > release`.
   Only `main` can use this environment.
   - In `Environment variables`, add `RELEASE_APP_CLIENT_ID` with the
     `Client ID`.
   - In `Environment secrets`, add `RELEASE_APP_PRIVATE_KEY` with all the
     text of the `.pem` file.
7. Remove the `.pem` file from your computer.

## Check

1. Merge a `fix:` or `feat:` PR to `main`.
2. In the run of `Release Please`, the step "Get a token of the release app"
   must show "Success".
3. The release PR must show the checks of `CI` and `CodeQL`.

## To stop the GitHub App

Remove the value `RELEASE_APP_CLIENT_ID`. Then the workflow uses
`GITHUB_TOKEN` again.

## If the token step fails

If `RELEASE_APP_CLIENT_ID` has a value but the key is incorrect or GitHub
revoked it, the step "Get a token of the release app" fails. Then
release-please makes no release PR and no release. Write a new key in the
secret, or remove the value `RELEASE_APP_CLIENT_ID`.
