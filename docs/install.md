# Installation, migration and removal

## Requirements

| | Required for | Notes |
|---|---|---|
| [uv](https://docs.astral.sh/uv/) | installing AREI | Provides an isolated Python 3.11+ environment; no system Python needed. |
| Git | project detection, Git excludes, migration | |
| `sops` and `age` | the encrypted vault and encrypted snapshots | Optional: `secrets.backend: none` and `snapshots.encryption: none` work without them. |
| Claude Code, Codex, Antigravity | — | Any subset. AREI configures clients whose configuration files or directories exist. |

Install `sops` and `age` with your package manager: `brew install sops age` (macOS), your distribution's packages or the release binaries (Linux), `winget install Mozilla.SOPS FiloSottile.age` (Windows).

## Install

```sh
git clone https://github.com/Jerlshin/arei.git
cd arei
scripts/install.sh            # macOS, Linux, WSL
.\scripts\install.ps1         # Windows PowerShell
```

Both scripts run `uv tool install --python 3.12 --force --reinstall <checkout>`, which puts `arei`, `arei-memory`, `arei-sync` and `arei-safety-hook` on your `PATH` (`~/.local/bin` by default), each bound to its own isolated interpreter. Set `AREI_PYTHON` to choose another Python version.

Without a checkout: `uv tool install git+https://github.com/Jerlshin/arei.git`.

## First-time setup

```sh
age-keygen -o ~/.config/sops/age/keys.txt     # skip if you already have an age identity
chmod 600 ~/.config/sops/age/keys.txt
arei init --with-vault                       # creates ~/.arei (or $AREI_HOME, or --config DIR)
arei secrets set GITHUB_MCP_PAT              # one per credential the registry references
arei validate --vault
arei plan
arei apply
arei doctor
arei hooks test
arei probe
```

`arei init` refuses to overwrite an existing configuration directory. Put the configuration under version control if you like (`git init ~/.arei`); the vault is encrypted and `state/` belongs in its `.gitignore` (the template includes it).

The first `arei apply` may report conflicts (exit 4) for servers that already exist in your clients under the same names. Inspect them with `arei plan`, then either rename the registry entry, or run `arei apply --adopt preserve` (keep the existing values, take ownership) or `--adopt wholesale` (replace them).

## Registering projects

```sh
arei project add ~/research/paper --profile research-ml --profile scholarly-writing
arei project add ~/work/service --profile web-qa --worktrees all
arei project list
arei apply
```

`project add` on a registered project adds profiles to it; `--replace` makes the given ones the only ones. `arei project remove <id or path>` removes the project, or with `--profile NAME` only that profile; the next `arei apply` removes the entries from every client. Everything is stored in `projects.yaml` (see [Configuration](configuration.md#projectsyaml)).

`arei context ~/research/paper` shows what a session there starts with. Keep the global profile small and attach the rest to the projects that need it.

## Migrating from AREI v2

v2 kept per-repository intent in `<repo>/.arei/profile.yaml`, wrote credentials into project folders, and used one cross-zone memory index. The migration is conservative and reversible:

```sh
arei migrate --dry-run        # read-only: what would change
arei migrate                  # converts the configuration directory, with a snapshot
arei validate --vault
arei apply --dry-run          # what the first v3 apply would change in client files
arei apply
arei doctor
```

What `arei migrate` does:

- converts every v2 file to schema v3 and makes home-relative paths `${HOME}`-relative;
- merges each repository's `.arei/profile.yaml` into `projects.yaml` (so no project loses a capability) and removes those files;
- records the native entries v2 wrote in the ownership ledger, so the first apply updates them in place instead of reporting conflicts;
- sets `workspace_credentials: local-file` for standard-zone projects whose v2 workspace files contained credential values, so they keep working; `doctor` then warns about them (switch to `reference` when ready);
- keeps v2's memory visibility from the home directory, removes the v2 cross-zone memory index, and adds missing lines to the configuration's `.gitignore`;
- records secondary agent homes that share configuration with the main one.

Native client files are not touched by `migrate`; the following `apply` does that.

To rehearse on a copy first, copy the configuration directory and run `arei --config COPY migrate --config-only`, which changes only files inside the copy.

## Updating

See [Updating](update.md). In short: `git pull && scripts/install.sh`, then `arei validate`, `arei plan`, `arei apply`.

## Rollback and recovery

| Situation | Command |
|---|---|
| Undo the last apply | `arei rollback` |
| Undo a specific transaction | `arei snapshots list`, then `arei rollback <id>` |
| Restore whole files exactly as before a transaction | `arei rollback --exact <id>` (refused with a list of blockers if later work would be lost; `--force` overrides) |
| Preview any rollback | add `--dry-run` |
| An apply was interrupted (`arei status` exits 7) | `arei recover` (restore pre-images) or `arei recover --forward` (finish the apply) |
| Verify snapshots decrypt and match | `arei snapshots verify` |

Rollbacks are transactions themselves, so stepping back over several transactions should name each ID explicitly, newest first. To return from v3 to a v2 installation: roll back each v3 apply newest first, then `arei rollback --exact <migration-id>`, then reinstall v2.

## Uninstall

```sh
arei uninstall --dry-run      # what would be removed
arei uninstall                # removes AREI-owned entries and rules links from every client (with a snapshot)
uv tool uninstall arei
```

Your configuration directory, vault, snapshots and skill mirrors remain. Delete the configuration directory yourself when you no longer need it. Entries AREI did not write are never removed.
