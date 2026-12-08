# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [3.0.0] - 2026-12-08

A rewrite of the AREI v2 shell-and-Python tooling as one installable package, resolving the 19 findings of an independent audit ([details](docs/audit-resolution.md)).

### Added
- Ownership ledger, parser-aware adapters and a semantic invariant proof: AREI changes only entries it wrote.
- Journaled, recoverable transactions with age-encrypted snapshots; `arei recover`, semantic and exact `arei rollback`, `arei snapshots verify`.
- `projects.yaml` as the single source of per-project intent; `arei project add/remove/list` with `worktrees` and `workspace_credentials` options.
- Scope-aware credential rendering: values only in owner-only user files, references in project folders.
- Trust-zone classifications `standard`, `guarded` and `restricted`; the fail-closed `arei run` launcher with the `os-user` isolation backend.
- `arei probe`: direct MCP handshake, `tools/list` and tool calls with health thresholds.
- `arei doctor` security posture checks, `arei hooks test`, `arei status` drift detection (exit 8).
- `arei migrate` from v2, with `--dry-run` and `--config-only`.
- Zone-scoped `arei-memory` with per-zone indexes and project-root handoffs.
- Native Windows support (managed rules copies, `msvcrt` locking); POSIX and PowerShell install scripts.
- CI on Ubuntu, macOS and Windows with Python 3.11–3.13, privacy and secret scanning, dependency audit.

### Changed
- Package-launched MCP servers are pinned to exact versions.
- Installation uses an isolated `uv tool` environment instead of the ambient Python.
- The accident-guard hook reads its rules only from the policy files and is documented as defence in depth.

### Removed
- Per-repository `.arei/profile.yaml` files (merged into `projects.yaml` by `migrate`).
- The cross-zone memory index (replaced by per-zone indexes).

### Security
- Credential values are no longer written into project folders by default, never appear on command lines, and are absent from state, logs and diagnostics.

[3.0.0]: https://github.com/Jerlshin/arei/releases/tag/v3.0.0
