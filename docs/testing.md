# Testing

```sh
uv sync --locked
uv run ruff check src tests scripts
uv run pytest -q
```

The suite needs no credentials, network access or installed agents. Every test builds a throwaway home directory, configuration and Git repositories under pytest's temporary directory and points AREI at it with `AREI_REAL_HOME`. Credential values are synthetic and marked for secret scanners.

| File | Covers |
|---|---|
| `test_engine.py` | Planning, ownership, conflicts and adoption, the invariant proof, malformed files, worktrees, concurrency (two AREI processes; a native edit between plan and write), interrupted applies and recovery, semantic and exact rollback (modes, deleted files, ordering rules), snapshot encryption and verification, path authorisation on restore, uninstall, restricted projects. |
| `test_scoped_skills.py` | Skills linked into projects by profile, and their removal. |
| `test_render_config.py` | Credential rendering per client and scope, schema and semantic validation, value-free error messages, `local-file` rules. |
| `test_yamledit.py` | Edits to `projects.yaml` that keep comments and layout. |
| `test_secrets_cli.py` | Vault writes (stdin only, recipient checks, decrypt verification), CLI commands, doctor, drift exit codes, hook and rules installation. |
| `test_memory_restricted.py` | Zone-scoped memory search and reads, the briefing, handoffs and their archive, worktrees, an index that is damaged or cannot be written, the fail-closed launcher and the `os-user` backend (with real `access(2)` checks). |
| `test_context.py` | The session estimate per client and project. |
| `test_guard.py` | The shell parser and the structured checks: spellings that must be denied, commands that must pass, links and worktrees, inputs built to be slow. |
| `test_hook.py` | Deny and allow cases, payload shapes of all three clients, zone command blocks, fail-open behaviour, the hook process contract. |
| `test_migrate.py` | v2 → v3 conversion, snapshots, `--config-only`, the first apply after migration, secondary homes. |
| `test_probe.py` | MCP probing against a fake stdio server and an HTTP server with bearer authentication: pagination, health thresholds, tool calls, unauthorised and unreachable states, concurrency. |

On Windows, tests that assert POSIX file modes or symlink semantics are skipped (Windows files inherit directory ACLs instead); everything else, including the vault, locking, rollback, handoffs and hook tests, runs on all three platforms.

Vault tests need `sops` and `age`. Locally they are skipped when the tools are missing; with `AREI_REQUIRE_SOPS=1` (set in CI) they fail instead, so CI can never pass by skipping them.

## Continuous integration

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs on every push to `main` and every pull request:

- **test**: Ubuntu, macOS and Windows × Python 3.11, 3.12, 3.13. Installs checksum-verified `sops` and `age` ([`scripts/ci/fetch_tools.py`](../scripts/ci/fetch_tools.py)), syncs the locked environment, runs ruff and the full suite, and checks the installed entry points.
- **hygiene**: the privacy check, `gitleaks` over the full Git history, `pip-audit` of the locked runtime dependencies, a build with an inspection of the wheel and sdist contents, and installation of the built wheel into a clean tool environment.

Third-party actions are pinned by commit SHA; downloaded tools are verified by SHA-256.

## Privacy check

[`scripts/privacy_check.py`](../scripts/privacy_check.py) scans every file Git would publish for absolute home paths, e-mail addresses, private keys, age identities, SOPS ciphertext and common credential formats, and reports only file, line and rule. Maintainers can add a private deny-list of their own project and account names that stays outside the repository:

```sh
AREI_PRIVACY_DENYLIST=~/.config/arei/privacy-denylist.txt python scripts/privacy_check.py
gitleaks git --redact .
```

Run both before every push.

## Verifying a real installation

Tests prove behaviour on synthetic data. On a real installation, these show it working end to end:

```sh
arei validate --vault
arei status                      # exit 0: in sync; 8: drift; 7: recovery needed
arei doctor
arei hooks test                  # runs the installed hook with deny and allow cases
arei probe                       # handshake + tools/list against every server, with your credentials
arei probe --server github --call get_me
arei eval                        # your own checks from <config>/evals
```

`arei probe` exits 1 if any server is unreachable, unauthorised or unhealthy.
