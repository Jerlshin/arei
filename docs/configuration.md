# Configuration reference

The configuration directory (default `~/.arei`; override with `$AREI_HOME` or `arei --config DIR`) holds plain YAML validated by the JSON Schemas in [`src/arei/schemas`](../src/arei/schemas). Every file carries `schema_version: 3`. Paths may use `~` and `${HOME}`.

```
manifest.yaml               client targets, secrets backend, snapshot settings, global profile
registry/mcps.yaml          MCP server definitions
registry/skills.yaml        skill directory and mirrors
profiles/*.yaml             named sets of servers and skills
projects.yaml               registered projects and their profiles
policies/trust-zones.yaml   zones: paths, classification, memory visibility, blocks
policies/safety.yaml        accident-guard hook rules
rules/AGENTS.md             shared rules file linked into every client
secrets/.sops.yaml          SOPS creation rules (age recipients)
secrets/secrets.sops.yaml   the encrypted vault
memory/global/              global memory notes
evals/                      your own evaluation scripts (`arei eval`)
state/                      ledger, journal, receipt, snapshots, lock, caches (never commit)
```

## manifest.yaml

```yaml
schema_version: 3
name: arei
global_profile: core              # servers every client gets everywhere
execution_mode: full-access-with-catastrophic-guardrails   # describes your posture; AREI never changes permission modes
secrets:
  backend: sops-age               # or: none
  vault_file: secrets/secrets.sops.yaml
  sops_config: secrets/.sops.yaml
  age_key_file: ~/.config/sops/age/keys.txt
snapshots:
  encryption: age                 # or: none (owner-only plaintext)
  retain: 20                      # apply snapshots kept; migration snapshots are never pruned
targets:
  claude_code:
    profiles:                     # one entry per Claude Code configuration directory
      - name: default
        config: ~/.claude.json
        settings: ~/.claude/settings.json
        rules: ~/.claude/CLAUDE.md
  codex:
    config: ~/.codex/config.toml
    hooks: ~/.codex/hooks.json
    rules: ~/.codex/AGENTS.md
  antigravity:
    config: ~/.gemini/config/mcp_config.json
    hooks: ~/.gemini/config/hooks.json
    rules: ~/.gemini/GEMINI.md
    workspace_mcp: true           # write <project>/.agents/mcp_config.json
memory:
  global_dir: memory/global
```

Remove a client's block to stop managing it (run `arei uninstall` first if AREI already wrote to it). A target whose files and directories do not exist is skipped with a note.

## registry/mcps.yaml

```yaml
servers:
  github:
    tier: core
    transport: http                       # http | stdio
    url: https://api.githubcopilot.com/mcp/
    headers:
      Authorization: "Bearer ${GITHUB_MCP_PAT}"
    auth: header                          # none | header | env | oauth
    provenance: {source: remote, publisher: GitHub, data_destination: api.githubcopilot.com}
    healthcheck: {timeout_sec: 15, min_tools: 20, expected_tools: [get_me]}
    adapters:
      codex:
        enabled_tools: [get_me, search_code]

  arxiv:
    transport: stdio
    command: uvx
    args: ["arxiv-mcp-server==0.8.2"]
    env: {}                               # values may reference ${VAULT_KEY}
    auth: none
```

- `${NAME}` references resolve from the vault at apply time. A server whose required credentials are missing is skipped with a diagnostic instead of being written half-configured.
- `auth: oauth` servers are written without credentials; each client performs its own OAuth flow.
- `healthcheck` drives `arei probe`: `min_tools` and `expected_tools` decide *healthy*.
- `adapters.<client>` holds client-specific fields (for example Codex `enabled_tools` and `startup_timeout_sec`, Antigravity `enabledTools` and `disabledTools`); `adapters.claude_profiles` limits a server to named Claude targets.

## profiles/*.yaml

```yaml
schema_version: 3
name: research-ml
description: ML experimentation and model hub
mcps: [huggingface]
skills: []
# blocked_mcps: [...]     servers this profile removes
# restricted: true        marks projects using it as restricted work
```

Bundled profiles: `core` (the global baseline: repowise, github, arxiv, openalex, exa, context7), `research-ml`, `scholarly-writing`, `web-qa`, `deep-web`, `aws-cloud`, `google-dev`, `gitlab`, `employer-guard`, `restricted`. `arei profile list` and `arei profile show NAME` show the effective sets.

## projects.yaml

```yaml
schema_version: 3
projects:
  - id: paper
    path: ${HOME}/research/paper
    profiles: [research-ml, scholarly-writing]
    worktrees: registered            # registered (default) | all
    workspace_credentials: reference # reference (default) | local-file
```

- `arei project add` and `arei project remove` edit this file in place and keep its comments.
- `worktrees: all` also writes Codex/Antigravity workspace files into every linked worktree of the repository.
- `workspace_credentials: local-file` writes credential values into the project's owner-only, Git-excluded workspace files, for clients that cannot read environment references. Allowed only in `standard` zones; `doctor` warns about it.

## policies/trust-zones.yaml

```yaml
schema_version: 3
default_zone: global-infra
home_memory_visibility: [research, personal]   # zones searchable when the working directory is exactly ~
zones:
  global-infra:
    classification: standard
    paths: ["${HOME}"]
    memory_visibility: [global-infra]
  research:
    classification: standard
    paths: ["${HOME}/research"]
    memory_visibility: [research, global-infra]
  employer:
    classification: guarded            # accident guards; NOT isolation
    paths: ["${HOME}/work/employer"]
    memory_visibility: [employer, global-infra]
    blocked_mcps: [huggingface]
    blocked_commands: [gpu-run, colab]
```

A path belongs to the zone with the longest matching prefix, and a linked Git worktree to the zone of its repository. `arei zones` lists zones; `arei zones PATH` shows the zone of a path. `blocked_mcps` keeps servers out of the zone's projects; it cannot take away a server that the global profile gives to every session, and `arei validate` warns about that combination. Classifications are explained in [Security model](security.md#trust-zones-are-accident-guards); the `isolation` block for restricted zones in [Restricted work](restricted-work.md).

## policies/safety.yaml

```yaml
schema_version: 3
zone_command_blocks: true          # apply zones' blocked_commands in the hook
catastrophic_denies:
  - id: no-force-push-main
    description: Force-push to or deletion of a protected branch
    check: force_push
    branches: [main, master]
```

A rule has either `check` or `regex`.

| `check` | Denies | Fields |
|---|---|---|
| `recursive_delete` | `rm -r`, `find -delete`, `Remove-Item -Recurse` on a listed directory or any directory above it | `paths` |
| `force_push` | force-pushing, deleting or mirroring a protected branch (`git push -f` with no refspec reads the current branch) | `branches` |
| `secret_read` | printing, copying or sending a listed file; on Claude Code also `Read` and `Grep` of it | `paths`, `dirs`, `exclude` |
| `vault_decrypt` | `sops` decrypt, edit or exec on a listed file | `paths` |

Checks parse the command: quoted text, comments, search patterns, commit messages and here-document bodies are data and never match. `bash -c`, `eval`, command substitutions, wrappers such as `sudo` and `env`, `cd` and simple variable assignments are followed. Symbolic links are resolved, so a protected folder is also protected under its other names. A value known only at run time (`rm -rf "$DIR"`) is not guessed.

`regex` rules are Python regular expressions matched against the **raw** command text, so they also match quoted text. Test changes with `arei hooks test`.

## registry/skills.yaml and profile skills

```yaml
schema_version: 3
canonical_dir: ~/.agents/skills        # seen by every session
library_dir: ~/.agents/skill-library   # seen by none until linked (default)
mirrors: [~/.claude/skills]
custom_skills: []                      # mirrored everywhere
```

A skill named in a non-global profile's `skills:` list, and not in `custom_skills`, is installed only in projects that use that profile: `arei apply` links it from `library_dir` into `<project>/.claude/skills/` and `<project>/.agents/skills/`, and excludes those links from Git locally. Removing the profile or project removes the links. AREI changes only links it created; `arei skills status` and `arei doctor` report a missing source, a conflicting file, or a skill that is still installed globally (which scoping cannot hide).

`arei rollback` restores native files, not links to skills or to the shared rules file: links always follow the configuration, so revert the profile and run `arei apply`. `arei uninstall` removes them.

## Environment variables

| Variable | Effect |
|---|---|
| `AREI_HOME` | Configuration directory (default `~/.arei`). |
| `AREI_REAL_HOME` | Overrides the detected home directory (tests and unusual layouts). AREI otherwise uses the account's real home, so wrappers that change `$HOME` do not redirect it. |
| `AREI_ZONE`, `AREI_PROJECT`, `AREI_RESTRICTED` | Set by `arei run` for the launched command. |
