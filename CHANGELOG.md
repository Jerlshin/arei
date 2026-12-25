# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- The accident-guard hook adds about 9 ms to the start of Python instead of about 48 ms: it imports less and keeps the parsed policy in `state/policy-cache.json`. `arei status` and `arei doctor` take about a third of the time they did, and `arei probe` runs servers side by side.
- `arei project add` on a registered project adds the given profiles instead of replacing the existing ones; `--replace` does the latter. `arei project remove` also takes a path, and `--profile NAME` to detach one profile. Both keep the comments and layout of `projects.yaml`.
- `arei doctor` prints only what needs attention, with a count of the checks that passed; `--verbose` prints all.
- `arei apply` also creates missing links to the shared rules file, and `arei plan` and `arei status` report them.
- `arei-memory search` finds other forms of a word (`hook`, `hooks`, `hooked`), then words that start with it, then notes with only some of the words, and says so. It returns single handoff entries, ten results by default, and shorter hub names. `list` says what each note is about, and `read` cuts files above 24,000 characters unless `--all` is given.
- `arei-memory handoff` keeps the last five entries once `.arei/HANDOFF.md` exceeds 16 kB and moves older ones to `.arei/archive/`, which Git ignores. A log that Git tracks is only added to. From a linked worktree the entry goes to the main checkout.
- The accident guard parses shell commands instead of matching regular expressions against them. Rules in `policies/safety.yaml` can now use `check:` (`recursive_delete`, `force_push`, `secret_read`, `vault_decrypt`). Quoted text, comments, search patterns and here-documents no longer trigger a deny, and spellings the old patterns missed are caught (`rm -rf ~/`, `rm -fr /`, `rm -r -f ~`, `rm -rf "$HOME"`, `git push origin +main`, `base64` of a key). Existing `regex` rules keep working; copy the bundled `safety.yaml` to adopt the checks. Upgrade before editing the policy: 3.0.0 reads a `check` rule as an empty pattern and denies every command.
- The Claude Code hook matcher now includes `Read` and `Grep`, and the Antigravity one `read_file`. `arei apply` widens a matcher AREI wrote earlier and leaves a customised one alone.

### Added
- `arei context [PATH]` estimates, per client, the tokens every session in a folder starts with, and what the MCP tool definitions add when they are used.
- `arei-memory brief`: the last handoff, the resume note and the list of notes of the current project, in about a thousand tokens at most.
- `arei doctor` warns about credential files that the guard does not protect, and about a rules file that some sessions load twice. `arei validate` warns when a zone blocks a server that the global profile gives to every session.
- The guard covers Claude Code's `Monitor` tool and here-strings, and follows symbolic links to protected folders.
- Profile `skills:` lists now work: a skill named by a non-global profile is linked from `library_dir` into each project using that profile, and removed when it is detached.
- Bundled project-scoped `gitlab` profile and `gitlab` MCP server template (`https://gitlab.com/api/v4/mcp`, OAuth), kept out of `core` so it is attached only to projects that use GitLab (`arei project add PATH --profile gitlab`).

### Fixed
- The guard could take minutes, or fail and let the command through, on long or deeply nested input such as `((((…`. Its parser is now linear.
- Removing AREI's hook from a group shared with another hook removed that one too.
- `arei rollback` and `arei recover` refused a snapshot that touched a project which had since been removed from `projects.yaml`.
- Client files with unpaired surrogate escapes (cut-off emoji in Claude Code's history) crashed `arei plan`.
- A linked worktree outside its zone's folder (Codex keeps them under `~/.codex/worktrees`) was not covered by the zone's command blocks, by `arei run` or by its project's memories.
- For a submodule, or a repository with a separate Git directory, Claude Code's project servers were registered under a path inside `.git`.
- `arei-memory` crashed in a sandbox that cannot write the index, did not accept hub names that start with a dash, and listed the notes of any folder with the same name (such as `Code`).
- A project registered at the home directory claimed every folder below it that belongs to no other project.
- Errors of the operating system end in one line instead of a traceback, and `arei … | head` no longer reports a broken pipe.
- `arei hooks status` and `arei doctor` reported the guard installed although Antigravity rejected `hooks.json` because of another hook's malformed entry, which stops every hook in the file.
- `rules_targets()` no longer dereferences leaf symlinks when deduplicating targets, so `arei rules status`, `arei doctor`, and `arei uninstall` see every linked client rules file on macOS and Linux instead of collapsing them to one.
- Windows: the guard took a drive letter for a remote host and allowed `rsync --delete` onto the home directory.
- Windows: the accident-guard hook never ran in Claude Code. AREI wrote its command as `C:\Users\you\.local\bin\arei-safety-hook.exe`, and Claude Code runs hook commands with Git Bash, which strips unquoted backslashes (`C:Usersyou...: command not found`, exit 127). Hook commands are now written with forward slashes, and double-quoted with POSIX-safe escaping when the path contains whitespace or shell metacharacters. `arei apply` repairs broken existing Claude Code and Antigravity hook entries (leaving Codex untouched to preserve hook trust), and `arei status`, `arei hooks status` and `arei doctor` report them.
- `arei hooks test` runs the hook command through the client shell (`/bin/sh`, or Git Bash on Windows, with fallback discovery for Scoop/Chocolatey shims and standard install paths) instead of executing it directly, so it fails where the client would.
- Windows: per-project MCP servers were written under `projects["C:\\Users\\you\\..."]` in Claude Code's `.claude.json`, but Claude Code keys projects as `C:/Users/you/...`, so registered projects never got their servers. They are now written under the forward-slash key, and the next `arei apply` moves entries written under the old key.
- Windows: `arei-safety-hook`, `arei` and `arei-memory` now configure UTF-8 on standard streams and subprocesses instead of relying on the Windows ANSI codepage (which mangled non-ASCII hook payloads and crashed `arei-memory` on UTF-8 pipes), and `arei-safety-hook` matches `${HOME}`, blocked commands, and MSYS2 working directories across backslash, forward-slash and `/c/...` path forms.
- Windows: `arei migrate` no longer creates a directory symlink during validation (which failed with `WinError 1314` without Developer Mode or elevation), and `portable()` / `contract_str()` now recognise Windows backslash paths and drive-letter casing.
- Windows: `arei probe` and `arei run` now resolve `.cmd`/`.bat` launchers such as `npx` via `find_executable()` (and `arei run` reports missing commands cleanly with exit 6), `arei uninstall` removes Windows managed rules copies, UTF-8 BOM native/config files are accepted, and case/separator differences in paths no longer split ledger or trust lookups.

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
