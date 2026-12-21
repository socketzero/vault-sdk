# SLSA Build Level 3

This document tells how the release build of `@socket0/vault-sdk` gets
SLSA 1.0 Build Level 3. It also tells how a consumer verifies the level.

The first release after this change is the first release with Build Level
3. The releases before it have Build Level 2. A release has Build Level 3
only after `verify-release.yml` passes for that release.

## The build

`release-please.yml` calls the reusable workflow
`.github/workflows/build-and-attest.yml`. The reusable workflow has no
inputs. It does these steps on a new runner of GitHub:

1. It gets the commit of the workflow run.
2. It installs the dependencies from the lockfile, without a cache.
3. It runs the checks and packs the tarball.
4. It signs a provenance attestation for the tarball.
5. It gives the tarball and the attestation to the caller as an artifact.

The certificate of the attestation gives `build-and-attest.yml` as the
signer workflow. The caller cannot change the steps of that workflow. Thus
the caller cannot change the provenance. GitHub gives this procedure for
SLSA 1.0 Build Level 3. The comment of `build-and-attest.yml` gives the
link to the documentation of GitHub.

The job that publishes is in `release-please.yml`. It compares the
SHA-256 of the tarball with the output of the build job. Then it publishes
that tarball. This job does not install dependencies and does not run
package scripts.

npm trusted publishing compares the name of the caller workflow with the
trusted publisher. The step that publishes is in `release-please.yml`. Thus the
trusted publisher on npm does not change.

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
`verify-release.yml` runs the same check after each release. It writes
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
