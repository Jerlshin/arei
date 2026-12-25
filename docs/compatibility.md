# Compatibility

## Platforms

Each row states how it was established. *CI* means the full test suite runs on every push and pull request on GitHub-hosted runners (`ubuntu-latest`, `macos-latest` on Apple silicon, `windows-latest`; Python 3.11, 3.12 and 3.13). *Live* means a real installation with real clients and credentials was migrated, applied, probed and rolled back.

| Capability | macOS (Apple silicon) | Linux (x86-64) | Windows (native) | WSL |
|---|---|---|---|---|
| CLI, validation, plan/apply/rollback/recover | CI + live | CI | CI | as Linux, not separately tested |
| Encrypted vault and snapshots (`sops`, `age`) | CI + live | CI | CI | as Linux |
| Atomic replacement and file lock | `flock` | `flock` | `msvcrt.locking`, `os.replace` with retry on transient sharing violations | as Linux |
| Owner-only file modes | enforced (0600/0700) | enforced | not applicable: files inherit the directory's ACL (your profile directory is private by default) | enforced inside the distribution; not on `/mnt` drives |
| Rules file in clients | symlink | symlink | managed copy, checked by content (symlinks need Developer Mode or elevation) | symlink |
| Accident-guard hook | CI + live (all three clients) | CI | CI (hook process contract) | as Linux |
| Restricted launcher (`os-user`) | supported | supported | **unsupported, fails closed** | as Linux, `/mnt` not covered |
| `arei-memory` (SQLite FTS5) | CI + live | CI | CI | as Linux |

The hook command is written as a plain executable path with forward slashes, double-quoted with POSIX-safe escaping if it contains whitespace or shell metacharacters. Clients run hook commands through a shell, and on Windows Claude Code's shell is Git Bash, where an unquoted backslash is an escape character: AREI 3.0.0 wrote `C:\Users\you\.local\bin\arei-safety-hook.exe`, which ran as `C:Usersyou...` and failed with exit 127, so the guard never ran. `arei status` and `arei doctor` now report such Claude Code and Antigravity entries and `arei apply` rewrites their command, keeping every other field. Existing Codex hook entries are not rewritten, so Codex's hook trust is kept. `arei hooks test` runs the command through the client shell (`/bin/sh`, or Git Bash on Windows), as Claude Code does.

WSL and native Windows are different environments: inside WSL, AREI manages the Linux-side client configuration under the distribution's home directory, not the Windows one. Run AREI on the side where the clients run.

Python 3.11 or newer is required; the install scripts default to 3.12.

## Clients

Versions on the live installation used for verification: Claude Code 2.1, Codex CLI 0.173, Antigravity 1.5.

| Capability | Claude Code | Codex | Antigravity |
|---|---|---|---|
| Global MCP servers | `~/.claude.json` `mcpServers` | `~/.codex/config.toml` `[mcp_servers]` | `~/.gemini/config/mcp_config.json` |
| Per-project MCP servers | user file, keyed by repository root | `<project>/.codex/config.toml`; Codex reads it only after you trust the project | `<project>/.agents/mcp_config.json` |
| Credentials, user scope | values (owner-only file) | values (owner-only file) | values (owner-only file) |
| Credentials, project scope | n/a (per-project entries live in the user file) | environment references: `bearer_token_env_var`, `env_http_headers`, `env_vars` | none: servers requiring a credential are skipped, optional ones dropped (or `local-file`) |
| OAuth servers | client's own flow and token store | client's own flow and token store | client's own flow and token store |
| Per-client tool filtering | — | `enabled_tools` | `enabledTools`, `disabledTools` |
| Accident-guard hook | `PreToolUse` in `settings.json` | `PreToolUse` in `hooks.json` (requires Codex hook trust; `doctor` checks it) | pre-tool hook in `hooks.json` |
| Shared rules file | `CLAUDE.md` link | `AGENTS.md` link | `GEMINI.md` link |
| Several configuration directories | yes (`targets.claude_code.profiles`) | one | one, plus detection of secondary homes that share it |
| Skills | shared canonical directory (`~/.agents/skills`) linked into each configured mirror | same | same |
| Indexed by `arei-memory` | project memories | — | — |

`arei-memory` also indexes AREI global notes and each repository's `.arei/HANDOFF.md` (with its archive) and `.claude/RESUME.md`, and every client can call it as a command-line tool.

## What a session starts with

`arei context` adds up what each client loads before the first prompt, following the clients' documentation (read in December 2026):

| | Claude Code | Codex | Antigravity |
|---|---|---|---|
| Shared rules file | whole | whole | whole |
| Project files | `CLAUDE.md`, `.claude/CLAUDE.md` and `CLAUDE.local.md` in the folder and above; `AGENTS.md` only if there is none of these | `AGENTS.override.md` or `AGENTS.md`, from the repository root down to the folder | `AGENTS.md`, `GEMINI.md` (also in `.agents/`) and always-on `.agents/rules/`, from the repository root down to the folder |
| Skills | name and description (at most 1,536 characters each) | name and location; descriptions only with `omit_skill_descriptions = false` | name, path and description |
| MCP servers | tool names, and server instructions up to 4,096 characters | server instructions | tool names |
| MCP tool definitions | when first used | when first used, on models with tool search | when first used |

The clients' own system prompts, built-in tools, plugins and servers configured outside AREI are not counted. Servers that sign in through the client (OAuth) cannot be measured by `arei probe` and are listed as such.

## Server compatibility

`arei probe` checks servers independently of any client. On the live installation (16 registered servers), 13 reported *healthy*, one was skipped because its OAuth client values were not set, and two are OAuth-managed by the clients and therefore not probed. Authenticated tool calls (GitHub `get_me`, Hugging Face `hf_whoami`, arXiv `search_papers`) succeeded both through `arei probe --call` and from inside Claude Code.
