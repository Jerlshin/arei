# Troubleshooting

Start with `arei doctor`. It prints what needs attention; `--verbose` lists every check and `--json` is machine-readable. It never prints credential values.

## Exit codes

| Exit | What happened | What to do |
|---|---|---|
| 2 | The configuration or an argument is invalid. | The message names the file and JSON path. `arei validate` shows all problems at once. |
| 3 | A policy denied the request (for example `arei-memory` reading a zone that is not visible from here). | Run from a directory in the right zone. |
| 4 | Conflict: a client already has an entry with a name AREI wants to manage, and AREI did not write it. | `arei plan` shows it. Rename the registry entry, or `arei apply --adopt preserve` / `--adopt wholesale`. Also returned when another AREI process holds the lock. |
| 5 | A dependency is missing (`sops`, `age`, `age-keygen`, `git`). | Install it; the message names it. |
| 6 | Unsupported: restricted work without a verified isolation backend. | See [Restricted work](restricted-work.md). This is deliberate. |
| 7 | An earlier transaction was interrupted. | `arei recover` (restore) or `arei recover --forward` (finish). |
| 8 | Drift: client files differ from the configuration. | `arei plan`, then `arei apply`. |

## Common situations

**"Codex ignores `.codex/config.toml` until the project is trusted."** Codex reads project configuration only for trusted projects. Open the project in Codex and trust it.

**A server is missing from Antigravity in a project.** Antigravity cannot read environment references from workspace files, so AREI skips servers that require a credential there. The server is still available globally. If the project is in a `standard` zone and you accept credential values in its (owner-only, Git-excluded) workspace file, set `workspace_credentials: local-file`.

**A server is "skipped: missing credential".** The vault has no value for a variable the server requires. `arei secrets list` shows which keys exist; `arei secrets set NAME` adds one.

**`vault: fail` in doctor.** `sops` could not decrypt the vault. Check that your age identity file exists at `secrets.age_key_file` and that its public key is one of the recipients in `secrets/.sops.yaml`.

**`probe` reports *unauthorised*.** The server rejected the credential. Rotate it (`arei secrets set`, `arei apply`) and probe again.

**`probe` reports *unreachable*.** The launcher failed or timed out. Run the server's command by hand to see its output; raise `healthcheck.timeout_sec` for slow first starts (`uvx` and `npx` download on first use).

**The hook does not block anything.** `arei hooks status` shows whether it is installed in each client; `arei hooks test` runs it. A malformed policy makes the hook allow everything and print a diagnostic; `arei validate` reports the cause.

**An update did not change anything.** Use the install script, or pass `--reinstall` to `uv tool install`: uv reuses cached wheels when the version number is unchanged.

**`.arei/HANDOFF.md` lost its older entries.** They are in `.arei/archive/handoffs.md`, and `arei-memory search` and `read` still find them.

**A session starts with too many tokens.** `arei context PATH` shows where they come from. Move servers and skills out of the global profile into project profiles, and shorten skill descriptions.

**A worktree has no project configuration.** Only the registered checkout is configured unless the project has `worktrees: all`.

**A rollback undid the wrong thing.** Rollbacks are transactions too: a bare `arei rollback` after a rollback undoes that rollback. Use `arei snapshots list` and name IDs explicitly.

**`rollback --exact` is refused.** Later transactions or later edits would be lost. The message lists them. Roll back the later transactions first (newest first), use the default semantic rollback, or pass `--force` if you accept losing them.
