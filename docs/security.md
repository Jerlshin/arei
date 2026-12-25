# Security model

AREI manages configuration for agents that run with your full user privileges. This page states what it protects, how, and what it does not.

## Threat model

**In scope**

- Credentials leaking from the vault into places they should not be: project folders, Git, logs, command lines, snapshots, diagnostics.
- AREI damaging configuration it does not own: settings that clients or you wrote, unrelated MCP servers, comments and formatting.
- Partial or interrupted changes leaving clients in an inconsistent state.
- Configuration intended for one project or zone reaching another by accident (for example personal model-hub credentials appearing in employer work).
- Unpinned third-party server code changing underneath you.
- An agent accidentally running a catastrophic or clearly out-of-policy command.

**Out of scope**

- A malicious agent, model, MCP server, dependency or local process. Everything runs as the same OS user and can read the same files AREI can.
- Isolation between projects or zones. Zones are accident guards (see below).
- Compromise of the machine, the age identity or the accounts behind each credential.
- Credentials and tokens stored by the clients themselves (OAuth stores, keychains).

## Credentials

| Where | What AREI does |
|---|---|
| Vault | `secrets/secrets.sops.yaml`, encrypted with SOPS to the age recipients in `secrets/.sops.yaml`. `arei secrets set` reads values from a hidden prompt or stdin, never from argv. Before replacing the vault, AREI checks that your own identity is a recipient and that the new ciphertext decrypts to what was intended. |
| Process memory | Decrypted values exist only in the AREI process. They are never printed, logged or passed on a command line. Error text from subprocesses and probes is redacted. |
| User-scope files | `~/.claude.json`, `~/.codex/config.toml`, `~/.gemini/config/mcp_config.json`: values are written, files are owner-only (0600) and outside any Git work tree. This is a compatibility fallback: GUI-launched clients do not reliably inherit shell environment variables. |
| Project folders | **References only.** Codex gets native environment references (`bearer_token_env_var`, `env_http_headers`, `env_vars`). Antigravity has no reference mechanism, so servers that require a credential are skipped there and optional credentials are dropped. Files tracked by Git are never written; AREI-written workspace files are added to `.git/info/exclude`. |
| Opt-in `local-file` | `workspace_credentials: local-file` on a project writes values into its owner-only, Git-excluded workspace files. Validation refuses it outside `standard` zones; `arei doctor` reports it as a warning. |
| Snapshots | Payloads and manifests are age-encrypted (default). With `encryption: none` they are owner-only plaintext, the same exposure as the files they copy. |
| State | Ledger, journal and receipt hold paths, locators and hashes; never values. |
| OAuth servers | Each client runs its own OAuth flow and stores its own tokens. AREI never reads or copies them. |

`arei doctor` checks the posture: vault decryptability, age key file mode, credential-bearing files' modes (`permissions`), credential values in project folders (`workspace-secrets`), plaintext credentials left in the configuration directory (`plaintext-env`), and secondary homes that would expose shared configuration (`shared-home`, `shared-home-leaks`).

### If a credential leaks

AREI cannot revoke credentials. Rotate the credential with its issuer, then `arei secrets set NAME` and `arei apply`. Check agent transcripts and logs of every client for copies; they are outside AREI's control.

## Trust zones are accident guards

A trust zone maps directories to a classification:

| Classification | Enforced by AREI | Not enforced |
|---|---|---|
| `standard` | Memory search scope. | Everything else. |
| `guarded` | Memory search scope; listed MCP servers are not configured for projects in the zone; listed commands are denied by the hook. | File, network and credential access by the agent; tools other than the shell; commands hidden in scripts, aliases or interpreters. |
| `restricted` | AREI configures nothing and refuses `arei run` without a verified isolation backend. | Agents you launch by other means. |

A `guarded` zone is a reasonable way to avoid *accidentally* using personal compute or personal services from work repositories. It does not stop a determined agent or a prompt-injected one. Work that must not reach personal credentials, files or services needs real isolation: see [Restricted work](restricted-work.md).

## The accident-guard hook

`arei-safety-hook` is installed as a pre-tool-use hook in all three clients. It parses the shell command and denies a short list of actions: recursive deletion of `/`, the home directory or a protected folder, force-pushing `main`/`master`, reading private credential files, decrypting the vault, and zone-blocked commands. It covers Claude Code's `Bash`, `PowerShell` and `Monitor` tools and the shell tools of Codex and Antigravity, and checks Claude Code's `Read` and `Grep` and Antigravity's `read_file` against the protected files. Symbolic links are followed, and a linked worktree counts as part of its repository's zone wherever it is. Rules come only from `policies/safety.yaml` and `policies/trust-zones.yaml`.

It is defence in depth, not a boundary:

- Reading or searching a folder *above* a secrets folder (`rg x ~`, `tar czf cfg.tgz ~/.config`) is allowed: denying it would block ordinary searches and backups.
- Pipelines that filter a file list before deleting (`find ~ | grep -v keep | xargs rm -rf`), deletion through remote APIs and local branch deletion are not checked.
- It sees what a command string says. Scripts, aliases, interpreter one-liners (`python -c`), encodings, remote hosts (`ssh`), containers and values known only at run time pass.
- Other file tools, and Codex's, are not checked.
- It runs with the agent's privileges.
- It **fails open**: malformed input or an unreadable policy produces an allow with a diagnostic, because a broken guard must not stop all agent work. `arei doctor` and `arei hooks test` detect that state.

`arei hooks test` runs the installed hook binary with deny and allow cases for each client's payload format.

## Memory

`arei-memory` indexes Claude Code project memories, AREI global notes and per-repository handoff files. A hub's zone comes from the registered project whose path matches it, else the longest matching zone path, else `unclassified`. Visibility is decided from the real working directory; `--cwd` can only narrow it. Each zone has its own index file and only visible zones are opened, so a query never loads text from a zone it cannot see. Where the index folder cannot be written, as in a sandboxed agent, the index is built in memory for that one command.

Handoffs go to `.arei/HANDOFF.md` in the repository's main checkout. When that file exceeds 16 kB, `arei-memory handoff` keeps its last five entries and moves the older ones to `.arei/archive/`, a folder that ignores itself in Git. A log that Git tracks is only ever added to.

This is an application-level filter. Any process running as you can read every memory file directly. Within a zone, memories of all projects are visible to each other.

## Supply chain

- MCP launchers in the registry are pinned to exact versions (`uvx package==X`, `npx -y package@X`); `arei doctor` warns about unpinned ones and each entry records its provenance and data destination.
- AREI's own dependencies are locked in `uv.lock`; CI installs with `uv sync --locked` and audits the locked runtime set with `pip-audit`.
- CI actions are pinned by commit SHA. `sops`, `age` and `gitleaks` are downloaded from their releases and verified against SHA-256 digests.
- Installation uses an isolated `uv tool` environment; entry points run with that interpreter, not whichever Python is on `PATH` (`arei doctor` → `entrypoint`).

Remote MCP servers (GitHub, Exa, OpenAlex and others) receive whatever the agent sends them. Review each server's `data_destination` before adding it to a profile used for sensitive work.

## Residual risks

| Risk | Why it remains | Mitigation |
|---|---|---|
| Credential values in user-scope client files | GUI clients do not reliably inherit environment variables. | Owner-only files outside Git; `doctor` permission checks; references in project folders. |
| Agents read anything you can | Agents run as you. | Restricted work requires a dedicated OS account. |
| The hook can be bypassed | It reads one command string; it does not run or follow programs. | Labelled as an accident guard; rely on platform controls for anything that matters. |
| Client edits during an apply | Clients do not take AREI's lock. | Hash check before every replace, re-plan on change, journal and recovery. |
| Memory visibility is zone-wide | Projects in one zone share a visibility scope. | Put projects that must not see each other's memories in different zones. |
| Credentials in agent transcripts | Clients log tool inputs and outputs. | Outside AREI's control; rotate credentials that appear there. |

Report vulnerabilities as described in [SECURITY.md](../SECURITY.md).
