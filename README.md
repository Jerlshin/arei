# AREI

**One declarative configuration for Claude Code, OpenAI Codex and Google Antigravity — applied transactionally, with ownership tracking, encrypted rollback and honest security boundaries.**

[![CI](https://github.com/Jerlshin/arei/actions/workflows/ci.yml/badge.svg)](https://github.com/Jerlshin/arei/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

If you use several coding agents, each keeps its own MCP server list, hook configuration, rules file and skills directory — in different formats, in different places, per user and per project. Keeping them consistent by hand drifts; keeping them consistent with ad-hoc scripts tends to overwrite settings the agents wrote themselves, leak credentials into project folders, and leave half-applied states behind.

AREI (**Agentic Research & Engineering Infrastructure**) is a single command-line tool that keeps all of that in step from one configuration directory:

- **MCP servers** — a registry of servers grouped into profiles, rendered into each client's native format (JSON for Claude Code and Antigravity, TOML for Codex), globally and per project.
- **Credentials** — kept in a [SOPS](https://github.com/getsops/sops) + [age](https://age-encryption.org) vault and delivered according to scope: values only in owner-only user-level files; environment-variable *references* in project folders.
- **Ownership** — AREI records every entry it writes. It updates only those, preserves everything the clients or you added, and stops with a conflict instead of guessing.
- **Transactions** — every change is planned and shown first, snapshotted (encrypted), written file-by-file with atomic replacement and concurrent-edit detection, journaled for crash recovery, and reversible.
- **Trust zones** — directories map to zones that scope memory search, block selected MCP servers and commands, and mark *restricted* work that AREI refuses to run without an enforced isolation backend.
- **Shared rules, skills, hooks and memory** — one rules file linked into every client, mirrored skills, a cross-client accident-guard hook, and zone-scoped full-text search over agent memories with structured handoffs.

> [!IMPORTANT]
> AREI is a configuration manager, not a sandbox. Agents still run as you, with your files, network and credentials. Trust zones and the hook are **accident guards**, not isolation. See [Security model](docs/security.md) and [Restricted work](docs/restricted-work.md).

## Quick start

Requirements: Python 3.11+ (managed by [uv](https://docs.astral.sh/uv/)), Git, and — for the encrypted vault — `sops` and `age`.

```sh
# Install (macOS / Linux / WSL)
git clone https://github.com/Jerlshin/arei.git && cd arei
scripts/install.sh                 # wraps: uv tool install --reinstall .

# Native Windows (PowerShell)
.\scripts\install.ps1
```

```sh
arei init --with-vault             # create ~/.arei from templates (omit --with-vault to start without secrets)
arei secrets set GITHUB_MCP_PAT    # prompts without echo; values are never printed or accepted on the command line
arei validate                      # schemas + semantic checks
arei plan                          # what would change, per file and per entry (values redacted)
arei apply                         # snapshot, write, journal, receipt
arei doctor                        # health and security posture
arei probe                         # speak MCP to every server: reachable, authorised, healthy
arei context                       # what every session in this folder starts with, in tokens
```

Per-project capabilities:

```sh
arei project add ~/code/my-research --profile research-ml
arei apply
```

Upgrading from AREI v2? `arei migrate --dry-run`, then `arei migrate` — see [Installation and migration](docs/install.md#migrating-from-arei-v2).

## What you get

| | |
|---|---|
| **Preview before writing** | `arei plan` lists every file and entry that would be created, updated or removed, with field-level, redacted detail. `plan` and `apply --dry-run` never write files, state or locks. |
| **No collateral edits** | Format-preserving editors (comments, ordering and multi-line strings in TOML survive). After every edit AREI re-parses the file and proves that nothing outside its own entries changed; otherwise nothing is written. |
| **Conflicts, not overwrites** | An entry with an AREI-managed name that AREI did not write is a conflict (exit 4). Resolve with `--adopt preserve` or `--adopt wholesale`. |
| **Recoverable transactions** | Per-file atomic replacement, a journal across files, and `arei recover` after an interruption. Multi-file atomicity is *not* claimed — see [Architecture](docs/architecture.md#guarantees). |
| **Rollback that respects later edits** | `arei rollback` reverts only AREI-owned entries and keeps changes made since; `--exact` restores whole files byte-for-byte and refuses when that would discard later work. |
| **Scoped credentials** | User-level files get values (owner-only). Project folders get references; files tracked by Git are never written; AREI-managed files are excluded from Git automatically. |
| **Verification, not assumptions** | `arei probe` performs the MCP handshake, paginated `tools/list` and optional tool calls against each server with the real credentials. `arei hooks test` runs the installed hook. |
| **Small sessions** | `arei context` estimates, per client, the tokens a session starts with: rules, instruction files, skills, MCP servers. Move what is not needed everywhere into a project profile. `arei-memory brief` tells an agent where a project stands in about a thousand tokens at most, instead of it reading whole logs. |
| **Fail-closed restricted work** | Restricted projects get no capabilities; `arei run` refuses to launch them (exit 6) unless a configured isolation backend verifies. |

## Commands

| Command | Purpose |
|---|---|
| `init`, `migrate` | Create a configuration, or convert an AREI v2 one |
| `validate`, `plan` (`diff`), `apply`, `status` | Check, preview, reconcile, detect drift (exit 8) |
| `rollback`, `recover`, `snapshots` | Undo transactions, finish or undo an interrupted one, list and verify snapshots |
| `project`, `profile`, `zones` | Register projects, inspect profiles, show trust zones |
| `secrets` | List, set or unset vault entries (values never printed) |
| `hooks`, `rules`, `skills` | Accident-guard hook status and self-test, shared rules links, skill mirrors |
| `doctor`, `probe`, `eval` | Health and security checks, direct MCP checks, your own evaluation scripts |
| `context` | Estimate the tokens every session in a folder starts with, per client |
| `run` | Launch a command under the zone policy (restricted work fails closed) |
| `uninstall` | Remove everything AREI owns from client files |
| `arei-memory` | Zone-scoped memory: `brief` (start here), `search`, `read`, `list`, `handoff` |

Exit codes: `0` ok · `1` unexpected error or failed doctor check · `2` invalid input · `3` denied by policy · `4` conflict · `5` missing dependency · `6` unsupported · `7` recovery required · `8` drift detected.

## Supported clients and platforms

| | macOS | Linux | Windows (native) |
|---|:-:|:-:|:-:|
| CLI, transactions, rollback, vault | ✅ | ✅ | ✅ |
| Owner-only file modes | ✅ | ✅ | inherits directory ACLs |
| Restricted launcher (`os-user` backend) | ✅ | ✅ | unsupported (fails closed) |

Clients: **Claude Code** (any number of configuration directories), **OpenAI Codex**, **Google Antigravity** (including secondary homes that share its configuration). Details, evidence levels and WSL notes: [Compatibility](docs/compatibility.md).

## Documentation

- [Installation, migration, update and removal](docs/install.md) · [Updating AREI and server versions](docs/update.md)
- [Configuration reference](docs/configuration.md)
- [Architecture and guarantees](docs/architecture.md)
- [Security model](docs/security.md) · [Restricted work](docs/restricted-work.md)
- [Compatibility](docs/compatibility.md) · [Troubleshooting](docs/troubleshooting.md) · [Testing](docs/testing.md)
- [Audit resolution](docs/audit-resolution.md) — how each finding of the independent v2 audit was addressed
- [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Design principles

- **Native first.** Write each client's own configuration format; use its own OAuth, trust and settings mechanisms. No proxy, daemon, database server or background service.
- **Own only what you write.** Everything else in a client file is somebody else's.
- **Plan, then act.** Every write is previewable, snapshotted and reversible.
- **Say what is enforced.** Accident guards are labelled as such; anything that cannot be enforced fails closed.

## License

[MIT](LICENSE)
