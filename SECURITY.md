# Security policy

`@socket0/vault-sdk` handles private key material. A defect here can expose a credential or
write one nobody can read, so please report anything that looks wrong, even if you are not
sure it is exploitable.

## Reporting a vulnerability

Report privately through GitHub:
**<https://github.com/socketzero/vault-sdk/security/advisories/new>**

Do not open a public issue or pull request for a suspected vulnerability.

A useful report says:

- the package version or commit, and the runtime (Node, browser, workerd) and its version;
- what you expected and what happened;
- the smallest input or script that shows it.

Use synthetic keys and values only. Never put a real API key, recovery phrase or credential
in a report.

## Supported versions

Only the latest published release gets security fixes. The package is pre-1.0 and its formats
still change between minor versions, so fixes are not backported.

## Scope

In scope: everything this repository publishes, which is the library (`dist/`) and the
`s0bundle` CLI (`bin/`).

Things this package states it does not protect against, and which are therefore not
vulnerabilities in it:

- The bundle checksum is unkeyed. It detects corruption, not tampering; anyone who can write
  to the bundle store can forge it. See "Invariants" in the [README](./README.md).
- A party that holds a valid API key and the wrapped group key can open that group's fields.
  That is the design.
- JavaScript cannot guarantee that every copy of a secret in memory is erased.

A report that shows one of these limits leads to something the README says cannot happen is
in scope and welcome.
