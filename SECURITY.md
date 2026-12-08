# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 3.x | Yes |
| 2.x and earlier | No. Migrate with `arei migrate`. |

## Reporting a vulnerability

Please report vulnerabilities privately through [GitHub security advisories](https://github.com/Jerlshin/arei/security/advisories/new) rather than in a public issue. Include the AREI version, your platform, the steps to reproduce and the impact you expect.

Never include real credentials, vault files, age identities or private configuration in a report. Reproduce with synthetic values instead.

You can expect an acknowledgement within a week. Fixes for confirmed issues are released as soon as they are ready, and the advisory is published together with the release.

## Scope

AREI's security model, including what it deliberately does not protect against, is described in [docs/security.md](docs/security.md). Reports are especially welcome for:

- credential values reaching project folders, Git, logs, diagnostics, snapshots or command lines;
- AREI modifying or removing configuration it does not own;
- restricted work being configured or launched without verified isolation;
- rollback or recovery restoring to paths outside AREI's targets.

Bypasses of the accident-guard hook are known and expected (it is a command-pattern check, not a boundary), but improvements are welcome as ordinary pull requests.
