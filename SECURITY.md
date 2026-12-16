# Security policy

## Supported versions

Only the latest release of RAK gets security fixes. Please update first and check that the problem
is still there. RAK offers new versions itself (Help → "Check for updates…"); see
[Updates](docs/user/updates.md).

## Reporting a vulnerability

Please report vulnerabilities **privately**, not as a public issue:

1. Open the [Security tab](https://github.com/rensda/remote-army-knife/security) of the repository.
2. Choose **Report a vulnerability** and describe the problem: affected version, what an attacker
   needs, the steps to reproduce it and what it leads to.

Only you and the maintainer see the report. There is no e-mail address for security reports.

RAK is a one-person project. I answer on a best-effort basis and cannot promise a fixed response
or fix time.

## What is in scope

- The RAK application, its vault format, the update check and the release files.
- The release process: whether a download comes from this repository and the tagged commit.

Not in scope: weaknesses of the servers you connect to, and problems that need an unlocked vault
on a PC that is already compromised.

## Further reading

- [Security model in short](docs/user/security-model.md): what RAK protects and how.
- [Verify a download](docs/user/install.md#verify-a-download): how to check where a release file was built.
- Honest limits: RAK is not code-signed and, on macOS, not notarized. A compromised PC can read
  an unlocked vault. The checks above prove where a file came from, not that the code is free of
  bugs. See [`docs/superpowers/security/2026-11-29-review.md`](docs/superpowers/security/2026-11-29-review.md)
  for the review and its open points.
