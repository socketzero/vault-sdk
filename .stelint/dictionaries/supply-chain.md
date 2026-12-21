---
paths:
  - "docs/certification/**"
  - ".github/**"
  - "scripts/**"
---

# Release and certification

These terms apply only to the files of `docs/certification/**`,
`.github/**` and `scripts/**`.

| Term | Meaning |
|---|---|
| CRA | The law of the EU about the security of software and of devices. |
| CVE | An identifier of a public vulnerability. |
| EU | The European Union. |
| HITRUST | A security certificate for companies. |
| maintainer | A person who can merge changes and publish releases. |
| ruleset | A set of rules of GitHub for the branches of a repository. |
| SBOM | The list of the parts of a package. |
| SLSA | The levels of the security of a build. |
| US | The country of the United States of America. |
| job | A part of a workflow that runs on one computer. |
| GitHub App | A GitHub user for a program. It has only the permissions that its owner gives. |
| organization | The GitHub user of a company. It holds the repositories of the company. |
| permission | An item that lets a token read or change a part of a repository. |
| reusable workflow | A workflow that a different workflow calls. Only the file of the reusable workflow gives its steps. |
| signer workflow | The workflow that signs an attestation. The certificate of the attestation gives the path of its file. |
| artifact | A set of files that a job keeps for the other jobs of the same workflow run. |
| runner | The computer that runs a job. |
| lockfile | The file `package-lock.json`. It gives the exact version of each dependency. |
| Sigstore | The public service that gives the certificates of the attestations. |
| trusted publisher | The configuration on npm that lets one workflow of one repository publish a package. |
| to pack | To make the tarball of a package. |
| prepack | The script of `package.json` that npm runs before it packs the tarball. |
| tag | The name of git for one commit. Each release has a tag. |
| attest job | The job of `build-and-attest.yml` that signs the provenance attestation. It runs no code of the package. |
| evidence job | The job of `release-please.yml` that signs the SBOM attestations and attaches the release files. |
