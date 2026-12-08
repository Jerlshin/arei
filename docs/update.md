# Updating

## Updating AREI

```sh
cd arei
git pull
scripts/install.sh            # or .\scripts\install.ps1
arei validate --vault
arei plan                     # review what the new version would change
arei apply
arei doctor
```

The install scripts pass `--reinstall`. Without it, `uv tool install --force` can reuse a cached wheel when the version number has not changed, and the update silently does nothing.

Updating never rewrites your configuration directory. If a release changes the configuration schema, `arei validate` says so and `arei migrate` converts it, with a snapshot. Your registry, profiles, projects, zones and vault are yours; templates are only used by `arei init`.

The hook command in each client points to the stable `arei-safety-hook` entry point, so client hook trust (for example Codex's trusted hooks) survives a reinstall.

To go back to an earlier AREI version, check out the earlier tag or commit and run the install script again. Roll back configuration changes the newer version applied with `arei rollback` first if needed.

## Updating MCP server versions

Launchers in `registry/mcps.yaml` are pinned to exact versions so that the code an agent runs only changes when you decide:

```yaml
arxiv:
  command: uvx
  args: ["arxiv-mcp-server==0.8.2"]
  provenance: {source: pypi, package: arxiv-mcp-server, version: 0.8.2, data_destination: export.arxiv.org}
```

To update one server:

1. Read its release notes and check the new version's package page.
2. Change the version in `args` and `provenance.version`.
3. `arei probe --server arxiv` to check the new version starts, authenticates and lists the expected tools.
4. `arei plan`, then `arei apply`.

`arei doctor` warns about launchers without an exact version (`pinning`). Remote (HTTP) servers are versioned by their operators; AREI records their data destination instead.

## Rotating a credential

```sh
arei secrets set GITHUB_MCP_PAT     # hidden prompt; or: printf %s "$VALUE" | arei secrets set NAME --stdin
arei apply
arei probe --server github
```

`apply` updates every user-scope file that carries the value. Project folders hold references, so nothing there changes; restart the clients so they pick up the new environment where they read references.
