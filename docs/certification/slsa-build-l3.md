# SLSA Build Level 3

This document tells how the release build of `@socket0/vault-sdk` gets
SLSA 1.0 Build Level 3. It also tells how a consumer verifies the level.

The first release after this change is the first release with Build Level
3. The releases before it have Build Level 2. A release has Build Level 3
only after `verify-release.yml` passes for that release.

## The build

`release-please.yml` calls the reusable workflow
`.github/workflows/build-and-attest.yml`. The reusable workflow has no
inputs. It has two jobs, and each job has a new runner of GitHub.

The build job has only the permission `contents: read`. It does these
steps:

1. It gets the commit of the workflow run.
2. It stops if the release tag does not point to that commit.
3. It installs the dependencies from the lockfile, without a cache.
4. It runs the checks and packs the tarball.
5. It gives the tarball to the attest job as an artifact.

The attest job has the permissions `id-token: write` and
`attestations: write`. It runs no code of the package. It compares the
SHA-256 of the tarball with the output of the build job. Then it signs a
provenance attestation for the tarball.

The certificate of the attestation gives `build-and-attest.yml` as the
signer workflow. The caller cannot change the steps of that workflow. Thus
the caller cannot change the provenance. A person who can push to `main`
can change the two workflows, and thus the provenance too.
GitHub gives this procedure for
SLSA 1.0 Build Level 3. The comment of `build-and-attest.yml` gives the
link to the documentation of GitHub.

## If the tag check stops a release

The build job stops if the tag `v<version>` does not point at the commit of
the run. This can occur when release-please makes a release for a previous
commit. Then the workflow does not publish the package. To continue, run
the workflow `Release Please` again on the commit of the tag. If that is not
possible, publish the release manually. Write the cause in the changelog.

## The npm token

The job that publishes is in `release-please.yml`. It compares the
SHA-256 of the tarball with the output of the build job. Then it publishes
that tarball. This job does not install dependencies and does not run
package scripts.

npm trusted publishing compares only the name of the caller workflow,
`release-please.yml`, with the trusted publisher. Thus npm accepts an OIDC
token from each job of `release-please.yml` that has `id-token: write`.
These jobs are the job that publishes, the attest job and the evidence
job. The build job has no `id-token: write`, thus the code of the
dependencies cannot get a token for npm.

## Owner step: limit the npm token to one environment

This step is optional. Only the owner of the repository and of the npm
package can do it. The documentation of npm does not tell that npm
rejects a token from a different environment. Thus do the test of step 4
before you use the environment as a security control.

1. On GitHub, make the environment `npm-publish`. Let only the branch
   `main` use it.
2. On npm, open the trusted publisher of `@socket0/vault-sdk`. Write
   `npm-publish` in the field "Environment name".
3. Add `environment: npm-publish` to the job that publishes, in a PR.
4. Before the next release, publish from a job without that environment
   in a test package. Make sure that npm rejects the token.

## Verify a release

Get the tarball from npm, then verify its provenance:

```bash
npm pack @socket0/vault-sdk@<version>
gh attestation verify socket0-vault-sdk-<version>.tgz \
  -R socketzero/vault-sdk \
  --signer-workflow socketzero/vault-sdk/.github/workflows/build-and-attest.yml \
  --source-ref refs/heads/main \
  --deny-self-hosted-runners
```

If the signer workflow is not `build-and-attest.yml`, the command fails.
`verify-release.yml` runs the same check after each release. For each
version after 0.8.0, the check fails if the provenance has only Build
Level 2. If a release comes out before this change, change `LAST_L2` in
`verify-release.yml` to the version of that release. It writes
the SLSA level of the provenance in the report of its run.

The SBOM attestations have a different signer workflow:
`release-please.yml`. Give that file to `--signer-workflow` with
`--predicate-type https://cyclonedx.org/bom` or
`--predicate-type https://spdx.dev/Document/v2.3`.

## Statements that are not correct

- A release before this change has Build Level 3.
- A release has Build Level 3 before `verify-release.yml` passes for it.
- The npm provenance has Build Level 3. `npm audit signatures` shows the
  npm provenance, and its workflow is `release-please.yml`. Only the
  GitHub attestation of `build-and-attest.yml` has Build Level 3.
