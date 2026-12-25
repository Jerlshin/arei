# Architecture

AREI is a single Python package with no service component. Every command is a short-lived process that reads the configuration directory, computes one desired state, and reconciles native client files against it.

```
             ┌──────────────────────── configuration directory (~/.arei) ───────────────────────┐
             │ manifest.yaml  registry/mcps.yaml  profiles/*.yaml  projects.yaml  policies/*.yaml │
             │ rules/AGENTS.md  secrets/secrets.sops.yaml (SOPS+age)  memory/global/             │
             └──────────────┬──────────────────────────────────────────────────────┬───────────┘
                            │ load + validate (JSON Schema + semantic checks)       │
                            ▼                                                       │
                 ┌─────────────────────┐   vault values (memory only)               │
                 │ desired-state        │◄───────────── sops -d ───────────────────┘
                 │ resolver (desired.py)│   zones · profiles · projects · blocks · restricted refusal
                 └─────────┬───────────┘
                           │ per-client rendering (render.py): home scope = values, workspace scope = references
                           ▼
                 ┌─────────────────────┐   ledger: which entries AREI owns
                 │ planner (engine.py)  │◄── state/ledger.json
                 └─────────┬───────────┘   conflicts · invariant proof · redacted plan
                           │
          ┌────────────────┼──────────────────────────────┐
          ▼                ▼                              ▼
   encrypted snapshot   journal (before/after hashes)   per-file atomic replace (hash-checked)
   state/snapshots/     state/journal.json               native client files
```

## Modules

| Module | Responsibility |
|---|---|
| `config.py`, `schemas/` | Load the configuration directory; JSON Schema plus semantic validation (unknown profiles and servers, zone references, path expansion, option/zone compatibility). Errors name the file and JSON path, never the value. |
| `desired.py` | The single resolver: global profile servers, registered projects, zone and profile blocks, credential gating, worktree selection and restricted-work refusal. All clients are fed from this one result. |
| `render.py` | Turns a registry entry into each client's native entry and applies the credential policy for the target's scope. |
| `adapters.py` | Parser-aware editors: JSON with preserved key order, TOML through `tomlkit` (comments and formatting survive), and a marked text block for `.git/info/exclude`. |
| `engine.py` | Plan, apply, rollback, recover and the merge-invariant proof. |
| `state.py` | Ownership ledger, receipt and recovery journal under `state/`. |
| `snapshots.py` | Age-encrypted pre-change snapshots, verification, retention. |
| `fsutil.py` | Atomic replacement, owner-only creation, fingerprints, cross-process file lock. |
| `secrets.py` | SOPS+age vault access; values stay in memory. |
| `linkage.py` | Shared rules file links and skill mirrors (only ever adds links). `arei apply` creates missing rules links and refreshes managed copies. |
| `scoped_skills.py` | Profile-scoped skill links in projects; records and removes only its own. |
| `safety_hook.py`, `hooks.py` | The cross-client accident-guard hook and its self-test. The hook runs before every shell command, so it imports little and keeps the parsed policy in `state/policy-cache.json`, which is replaced when a policy file changes. |
| `shellparse.py`, `guards.py` | Shell lexer and the structured checks the hook runs on parsed commands. |
| `memory.py` | `arei-memory`: zone-scoped FTS5 search, the project briefing and handoffs. |
| `context.py` | Estimates what a session starts with, per client (`arei context`). |
| `yamledit.py` | Edits one list in a YAML file and keeps its comments and layout (`arei project add/remove`). |
| `gitutil.py` | Repository roots, linked worktrees and tracked files. |
| `restricted.py` | Restricted-work classification and the fail-closed launcher. |
| `probe.py` | Direct MCP probes (handshake, `tools/list`, optional tool call), several at a time. |
| `doctor.py` | Read-only health and security posture checks. |
| `migrate.py` | v2 → v3 conversion. |

Runtime dependencies are PyYAML, `jsonschema` and `tomlkit`. `sops`, `age` and `git` are used as external executables when present.

## Native files

| Client | User scope (credential values, owner-only) | Project scope |
|---|---|---|
| Claude Code | `~/.claude.json` → `mcpServers` (global) and `projects.<repo root>.mcpServers` (per project); `~/.claude/settings.json` → hook; `~/.claude/CLAUDE.md` → rules link | — (per-project servers live in the user file, keyed by repository root) |
| Codex | `~/.codex/config.toml` → `mcp_servers`; `~/.codex/hooks.json`; `~/.codex/AGENTS.md` | `<project>/.codex/config.toml` → `mcp_servers` with environment references only |
| Antigravity | `~/.gemini/config/mcp_config.json`; `~/.gemini/config/hooks.json`; `~/.gemini/GEMINI.md` | `<project>/.agents/mcp_config.json` without credentials |
| Git | — | `<repo>/.git/info/exclude` lists the AREI workspace files |

Every path is configurable in `manifest.yaml`. Several Claude Code configuration directories are supported as separate targets. A workspace file tracked by Git is never written; AREI reports it instead.

## Ownership

`state/ledger.json` records each entry AREI wrote (file, locator, fingerprint). The planner:

- **updates** an owned entry whose desired value changed, keeping fields a client added to it;
- **removes** an owned entry that is no longer desired (for example after a profile change);
- **reports a conflict** (exit 4) when a desired entry name already exists but AREI does not own it. `--adopt preserve` takes ownership and keeps the existing value; `--adopt wholesale` takes ownership and replaces it;
- **never touches** anything else.

## The invariant proof

Before writing a file, the planner parses the original and the proposed document, removes every AREI-managed entry from both, and compares the remainders semantically. Any difference aborts the operation before the first write. This guards against adapter bugs as well as against concurrent edits.

## Guarantees

AREI provides a **recoverable multi-file transaction**, not a multi-file atomic commit.

| Property | Guarantee | Mechanism |
|---|---|---|
| Validation before writing | A malformed input or target anywhere aborts with no writes. | Everything is parsed, and every rendered result re-parsed, before the first write. |
| Per-file atomicity | Readers see the old or the new file, never a truncated one. | Write to a temporary sibling, `fsync`, `os.replace`, `fsync` the directory. New files are created with their final mode from the first byte. Symlinked targets are written through, preserving the link. |
| One writer | Two AREI processes never apply concurrently. | `fcntl.flock` (POSIX) or `msvcrt.locking` (Windows); the OS releases it if the holder dies. |
| Concurrent native edits | A client writing a file between planning and writing is detected; that file is re-planned against the new content. | SHA-256 check immediately before each replace. |
| Crash recovery | After an interruption, `arei status` exits 7 and `arei recover` restores every pre-image (or `--forward` completes the apply). | `state/journal.json` lists every planned write with before/after hashes. |
| Reversibility | Every apply, rollback and migration can be undone. Links to skills and the shared rules file are not part of a transaction; they follow the configuration. | Encrypted snapshot of every file before change. |

Not guaranteed: that all files change at the same instant (a reader can observe some files already updated during an apply), and protection against processes that ignore the lock (native clients do not take it; the hash check narrows but cannot close that window).

## Snapshots and rollback

Each transaction stores, under `state/snapshots/<id>/`, the pre-image of every file it touched, the file modes, the ownership ledger and the SHA-256 each file had after the transaction. With `snapshots.encryption: age` (the default) payloads **and** the manifest are encrypted to the recipient derived from the local age identity; only a short marker (`arei-snapshot v1 age <operation>`) is in clear text.

- **`arei rollback [id]`** (semantic, default) reverts only the entries the transaction changed and keeps everything modified since. Files unchanged since the transaction, or deleted and not recreated, get their exact pre-image back, including the file mode.
- **`arei rollback --exact <id>`** restores whole files byte-for-byte. It is refused without `--force` unless every later transaction has already been rolled back (newest first), no later transaction is unrecovered, and every file is still exactly as the transaction left it. The refusal lists the blockers.
- Before the first write, every destination must be an authorised AREI target and every payload must decrypt and match its recorded hash.
- Rollbacks are transactions too: a bare `arei rollback` right after a rollback undoes the rollback. Name snapshot IDs explicitly when stepping back several transactions (`arei snapshots list`).
- `snapshots.retain` limits how many apply snapshots are kept. Migration snapshots are never pruned.

## Projects and worktrees

Projects are registered in `projects.yaml` (directly or via `arei project add`). For each project the resolver composes its profiles with the zone policy:

- Claude Code receives per-project servers in the user file, keyed by the Git repository root. A project registered below a repository root gets a warning, because Claude and Codex resolve project configuration at the root.
- Codex and Antigravity receive workspace files in the registered checkout. Linked worktrees of the same repository are configured only with `worktrees: all`; otherwise `arei plan` notes how many were skipped.
- Removing a profile from a project removes the corresponding entries from every file that had them.

A linked worktree can be anywhere; Codex keeps its own under `~/.codex/worktrees`. The hook's zone blocks, `arei run`, `arei zones` and `arei-memory` therefore go by the repository the worktree belongs to, not only by its path. A submodule is a repository of its own.

## Restricted work

A project is restricted when its zone is `classification: restricted` or one of its profiles sets `restricted: true`. The resolver configures nothing for it and removes entries AREI owned there. `arei run` refuses to launch from a restricted directory unless the zone's isolation backend verifies. See [Restricted work](restricted-work.md).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Unexpected error, or a `doctor` check failed |
| 2 | Invalid input or configuration |
| 3 | Denied by policy (for example a memory zone that is not visible) |
| 4 | Conflict with an entry AREI does not own |
| 5 | Missing dependency (`sops`, `age`, `git`, a client) |
| 6 | Unsupported (for example restricted work without verified isolation) |
| 7 | Recovery required (an interrupted transaction) |
| 8 | Drift detected (`arei status`) |
