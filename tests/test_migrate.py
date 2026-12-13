"""v2 -> v3 migration against a synthetic v2 installation."""

from __future__ import annotations

import json
import tomllib

import pytest
import yaml
from conftest import IS_WINDOWS, SYNTHETIC, digest_tree, make_vault, requires_git, requires_sops, write

CORE = ["repowise", "github", "arxiv", "openalex", "exa", "context7"]


def v2_install(sb, *, vault: bool):
    h = sb.home
    a = sb.arei
    secrets = ({"backend": "sops-age", "vault_file": "secrets/secrets.sops.yaml", "age_key_file": "~/.config/sops/age/keys.txt"}
               if vault else {"backend": "none"})
    write(a / "manifest.yaml", yaml.safe_dump({
        "schema_version": 2, "name": "arei", "global_profile": "core", "execution_mode": "full-access-with-catastrophic-guardrails",
        "secrets": secrets,
        "targets": {
            "claude_code": {"profiles": [
                {"name": "default", "config": "~/.claude.json", "settings": "~/.claude/settings.json", "rules": "~/.claude/CLAUDE.md"},
                {"name": ".claude-work", "config": "~/.claude-work/.claude.json", "settings": "~/.claude-work/settings.json"}]},
            "codex": {"config": "~/.codex/config.toml", "hooks": "~/.codex/hooks.json", "rules": "~/.codex/AGENTS.md"},
            "antigravity": {"config": "~/.gemini/config/mcp_config.json", "hooks": "~/.gemini/config/hooks.json"}}}, sort_keys=False))
    servers = {
        "repowise": {"tier": "core", "transport": "stdio", "command": f"{h}/.local/bin/repowise", "args": ["mcp"],
                     "adapters": {"codex": {"startup_timeout_sec": 60.0},
                                  "claude_profiles": {".claude-work": {"env_overrides": {"CLAUDE_CONFIG_DIR": f"{h}/.claude-repowise"}}}}},
        "github": {"tier": "core", "transport": "http", "url": "https://api.githubcopilot.com/mcp/",
                   "headers": {"Authorization": "Bearer ${GITHUB_MCP_PAT}"}},
        "arxiv": {"tier": "core", "transport": "stdio", "command": "uvx", "args": ["arxiv-mcp-server"]},
        "openalex": {"tier": "core", "transport": "http", "url": "https://mcp.openalex.org/mcp", "auth_mode": "oauth2_dcr"},
        "exa": {"tier": "core", "transport": "http", "url": "https://mcp.exa.ai/mcp"},
        "context7": {"tier": "core", "transport": "stdio", "command": "npx", "args": ["-y", "@upstash/context7-mcp@latest"]},
        "huggingface": {"tier": "profile", "profiles": ["research-ml"], "transport": "http", "url": "https://huggingface.co/mcp",
                        "optional_headers": {"Authorization": "Bearer ${HF_TOKEN}"}},
        "tavily": {"tier": "profile", "profiles": ["web-qa"], "transport": "stdio", "command": "npx", "args": ["-y", "tavily-mcp@latest"],
                   "env": {"TAVILY_API_KEY": "${TAVILY_API_KEY}"}},
        "google-developer-knowledge": {"tier": "profile", "profiles": ["google-dev"], "enabled_when_secrets_present": ["DEVELOPERKNOWLEDGE_API_KEY"],
                                       "transport": "http", "url": "https://developerknowledge.googleapis.com/mcp",
                                       "headers": {"X-Goog-Api-Key": "${DEVELOPERKNOWLEDGE_API_KEY}"},
                                       "adapters": {"codex_env_http_headers": {"X-Goog-Api-Key": "DEVELOPERKNOWLEDGE_API_KEY"}}},
    }
    write(a / "registry/mcps.yaml", yaml.safe_dump({"schema_version": 2, "servers": servers}, sort_keys=False))
    write(a / "registry/skills.yaml", yaml.safe_dump({"schema_version": 2, "canonical_dir": "~/.agents/skills", "mirrors": [], "custom_skills": []}))
    for name, mcps, extra in (("core", CORE, {}), ("research-ml", ["huggingface"], {}), ("web-qa", ["tavily"], {}),
                              ("google-dev", ["google-developer-knowledge"], {}),
                              ("industry-isolated", [], {"blocked_mcps": ["huggingface"], "description": "air-gapped"})):
        write(a / f"profiles/{name}.yaml", yaml.safe_dump({"schema_version": 2, "name": name, "mcps": mcps, "skills": [], **extra}))
    write(a / "policies/trust-zones.yaml", yaml.safe_dump({"schema_version": 2, "zones": {
        "industry": {"paths": [f"{h}/Industry"], "memory_visibility": ["industry", "global-infra"], "blocked_commands": ["gpu-run"], "blocked_mcps": ["huggingface"]},
        "research": {"paths": [f"{h}/Research"], "memory_visibility": ["research", "global-infra"], "blocked_commands": [], "blocked_mcps": []},
        "global-infra": {"paths": [str(h), f"{h}/.arei"], "memory_visibility": ["global-infra"], "blocked_commands": [], "blocked_mcps": []}}}))
    write(a / "policies/safety.yaml", yaml.safe_dump({"schema_version": 2, "execution_defaults": {"codex": {"sandbox_mode": "danger-full-access"}},
                                                      "catastrophic_denies": [{"id": "no-home-rm", "description": "x",
                                                                               "regex": f"rm\\s+-rf\\s+({h})(\\s|$)"}]}))
    lab = h / "Research/Lab"
    work = h / "Industry/App"
    lab.mkdir(parents=True)
    work.mkdir(parents=True)
    write(a / "projects.yaml", yaml.safe_dump({"schema_version": 2, "projects": [
        {"id": "lab", "path": str(lab), "trust_zone": "research", "profiles": ["research-ml"]},
        {"id": "app", "path": str(work), "trust_zone": "industry", "profiles": ["industry-isolated", "web-qa"]}]}))
    write(a / "memory/index.sqlite", b"legacy index")
    write(a / ".gitignore", "# mine\nstate/\nmemory/index.sqlite\n")
    if vault:
        make_vault(sb)
    # Native files as v2 left them
    tok = SYNTHETIC
    claude_global = {"repowise": {"type": "stdio", "command": f"{h}/.local/bin/repowise", "args": ["mcp"], "env": {}},
                     "github": {"type": "http", "url": "https://api.githubcopilot.com/mcp/", "headers": {"Authorization": f"Bearer {tok['GITHUB_MCP_PAT']}"}},
                     "exa": {"type": "http", "url": "https://mcp.exa.ai/mcp"},
                     "mine": {"type": "stdio", "command": "mine"}}
    overlays = {lab.as_posix(): {"mcpServers": {"huggingface": {"type": "http", "url": "https://huggingface.co/mcp"},
                                          "google-developer-knowledge": {"type": "http", "url": "https://developerknowledge.googleapis.com/mcp",
                                                                         "headers": {"X-Goog-Api-Key": tok["DEVELOPERKNOWLEDGE_API_KEY"]}}}},
                h.as_posix(): {"mcpServers": {"huggingface": {"type": "http", "url": "https://huggingface.co/mcp"}}},
                work.as_posix(): {"mcpServers": {"tavily": {"type": "stdio", "command": "npx", "args": ["-y", "tavily-mcp@latest"], "env": {}}}},
                "/unregistered": {"mcpServers": {"exa": {"type": "http", "url": "https://mcp.exa.ai/mcp"}}}}
    for cfg in (h / ".claude.json", h / ".claude-work/.claude.json"):
        write(cfg, {"numStartups": 1, "mcpServers": claude_global, "projects": overlays})
    for st in (h / ".claude/settings.json", h / ".claude-work/settings.json"):
        write(st, {"hooks": {"PreToolUse": [{"matcher": "Bash|PowerShell", "hooks": [
            {"type": "command", "command": f"{h}/.local/bin/arei-safety-hook", "timeout": 5, "statusMessage": "AREI safety guard..."}]}]}})
    write(h / ".codex/config.toml", f'model = "x"\n\n[mcp_servers.github]\nurl = "https://api.githubcopilot.com/mcp/"\n'
                                     f'http_headers = {{ Authorization = "Bearer {tok["GITHUB_MCP_PAT"]}" }}\n\n[mcp_servers.node_repl]\ncommand = "node"\n')
    write(h / ".codex/hooks.json", {"hooks": {}})
    write(h / ".gemini/config/mcp_config.json", {"mcpServers": {"exa": {"disabled": False, "serverUrl": "https://mcp.exa.ai/mcp"}}})
    write(h / ".gemini/config/hooks.json", {})
    # v2 `profile apply` artifacts: home directory and the lab project (with an extra profile)
    write(a / "profile.yaml", yaml.safe_dump({"schema_version": 2, "trust_zone": "global-infra", "profiles": ["research-ml"],
                                              "active_domain_mcps": ["huggingface"]}))
    write(h / ".agents/mcp_config.json", {"mcpServers": {"huggingface": {"disabled": False, "serverUrl": "https://huggingface.co/mcp",
                                                                         "headers": {"Authorization": f"Bearer {tok['HF_TOKEN']}"}}}})
    write(lab / ".arei/profile.yaml", yaml.safe_dump({"schema_version": 2, "trust_zone": "research", "profiles": ["research-ml", "google-dev"],
                                                      "active_domain_mcps": ["huggingface", "google-developer-knowledge"]}))
    write(lab / ".agents/mcp_config.json", {"mcpServers": {"google-developer-knowledge": {
        "disabled": False, "serverUrl": "https://developerknowledge.googleapis.com/mcp", "headers": {"X-Goog-Api-Key": tok["DEVELOPERKNOWLEDGE_API_KEY"]}}}})
    write(lab / ".codex/config.toml", f'[mcp_servers.google-developer-knowledge]\nurl = "https://developerknowledge.googleapis.com/mcp"\n'
                                       f'http_headers = {{ X-Goog-Api-Key = "{tok["DEVELOPERKNOWLEDGE_API_KEY"]}" }}\n')
    return lab, work


def test_dry_run_changes_nothing(sb):
    v2_install(sb, vault=False)
    before = digest_tree(sb.home)
    r = sb.cli("migrate", "--dry-run")
    assert r.code == 0, r.err
    assert "industry-isolated' renamed" in r.out and "registered from v2" in r.out
    assert digest_tree(sb.home) == before


def test_conversion_is_valid_and_complete(sb):
    lab, work = v2_install(sb, vault=False)
    r = sb.cli("migrate")
    assert r.code == 0, r.err
    assert sb.cli("validate").code == 0
    a = sb.arei
    reg = yaml.safe_load((a / "registry/mcps.yaml").read_text())["servers"]
    assert reg["openalex"]["auth"] == "oauth" and "auth_mode" not in reg["openalex"]
    assert "adapters" not in reg["google-developer-knowledge"]
    assert reg["repowise"]["command"] == "${HOME}/.local/bin/repowise"
    zdoc = yaml.safe_load((a / "policies/trust-zones.yaml").read_text())
    assert zdoc["home_memory_visibility"] == ["research"]  # v2 behaviour; no 'personal' zone in this fixture
    zones = zdoc["zones"]
    assert zones["industry"]["classification"] == "guarded" and zones["research"]["classification"] == "standard"
    assert zones["industry"]["paths"] == ["${HOME}/Industry"]
    projects = {p["id"]: p for p in yaml.safe_load((a / "projects.yaml").read_text())["projects"]}
    assert projects["lab"]["profiles"] == ["research-ml", "google-dev"]
    assert projects["app"]["profiles"] == ["industry-guard", "web-qa"]
    assert projects["home"]["path"] == "${HOME}" and projects["home"]["profiles"] == ["research-ml"]
    assert not (a / "profile.yaml").exists() and not (lab / ".arei/profile.yaml").exists()
    assert not (a / "memory/index.sqlite").exists()
    gi = (a / ".gitignore").read_text()
    assert gi.startswith("# mine\nstate/\nmemory/index.sqlite\n") and "memory/index/" in gi.splitlines()
    assert (a / "profiles/industry-guard.yaml").exists() and not (a / "profiles/industry-isolated.yaml").exists()
    safety = yaml.safe_load((a / "policies/safety.yaml").read_text())
    assert "${HOME}" in safety["catastrophic_denies"][0]["regex"]
    ledger = json.loads((a / "state/ledger.json").read_text())["files"]
    claude = ledger[str(sb.home / ".claude.json")]["entries"]
    assert '["mcpServers", "github"]' in claude and '["mcpServers", "mine"]' not in claude
    assert any('"/unregistered"' in k for k in claude) is False


def test_migration_snapshot_restores_v2_files(sb):
    v2_install(sb, vault=False)
    before = digest_tree(sb.arei, skip=("state",))
    assert sb.cli("migrate").code == 0
    snap = json.loads((sb.arei / "state/receipt.json").read_text())["snapshot"]
    r = sb.cli("rollback", snap)
    assert r.code == 2 and "--exact" in r.err
    r = sb.cli("rollback", "--exact", snap)
    assert r.code == 0, r.err
    assert digest_tree(sb.arei, skip=("state",)) == before


def test_config_only_leaves_files_outside_the_config_dir(sb):
    lab, _ = v2_install(sb, vault=False)
    r = sb.cli("migrate", "--config-only")
    assert r.code == 0, r.err
    assert (lab / ".arei/profile.yaml").exists() and "--config-only" in r.out
    assert not (sb.arei / "profile.yaml").exists()  # inside the config dir: still removed
    assert sb.cli("validate").code == 0


def test_already_migrated_is_noop(sb):
    v2_install(sb, vault=False)
    assert sb.cli("migrate").code == 0
    r = sb.cli("migrate")
    assert r.code == 0 and "already schema v3" in r.out


@requires_sops
@requires_git
def test_first_apply_after_migration(sb):
    lab, work = v2_install(sb, vault=True)
    assert sb.cli("migrate").code == 0
    r = sb.cli("apply", "--dry-run")
    assert r.code == 0, r.out + r.err
    assert "CONFLICT" not in r.out
    r = sb.cli("apply")
    assert r.code == 0, r.err
    h = sb.home
    claude = json.loads((h / ".claude.json").read_text())
    # global entries updated in place; unmanaged entry untouched
    assert claude["mcpServers"]["context7"]["args"] == ["-y", "@upstash/context7-mcp@latest"]  # migrate keeps launchers; pinning is a reviewed edit
    assert claude["mcpServers"]["mine"] == {"type": "stdio", "command": "mine"}
    # lab keeps both servers (google-dev intent recovered from v2 metadata)
    assert set(claude["projects"][lab.as_posix()]["mcpServers"]) == {"huggingface", "google-developer-knowledge"}
    # home keeps its Claude overlay; the v2 home workspace file with a token is gone
    assert "huggingface" in claude["projects"][h.as_posix()]["mcpServers"]
    assert not (h / ".agents/mcp_config.json").exists()
    # the guarded employer project still has its capabilities, minus nothing blocked
    assert "tavily" in claude["projects"][work.as_posix()]["mcpServers"]
    # the unregistered overlay is left as it was
    assert claude["projects"]["/unregistered"]["mcpServers"]["exa"] == {"type": "http", "url": "https://mcp.exa.ai/mcp"}
    # v2 had written credentials into the lab's workspace files: kept, owner-only (local-file fallback)
    projects = {p["id"]: p for p in yaml.safe_load((sb.arei / "projects.yaml").read_text())["projects"]}
    assert projects["lab"]["workspace_credentials"] == "local-file"
    assert "workspace_credentials" not in projects["app"]  # guarded zone: references only
    agy = json.loads((lab / ".agents/mcp_config.json").read_text())["mcpServers"]
    assert agy["google-developer-knowledge"]["headers"]["X-Goog-Api-Key"] == SYNTHETIC["DEVELOPERKNOWLEDGE_API_KEY"]
    if not IS_WINDOWS:
        assert (lab / ".agents/mcp_config.json").stat().st_mode & 0o777 == 0o600
        assert (lab / ".codex/config.toml").stat().st_mode & 0o777 == 0o600
    checks = {c["id"]: c for c in json.loads(sb.cli("doctor", "--json").out)["checks"]}
    assert checks["workspace-secrets"]["level"] == "warn" and "local-file" in checks["workspace-secrets"]["message"]
    assert sb.cli("status").code == 0

    # Opting out removes every credential value from workspace files
    sb.edit_yaml("projects.yaml", lambda d: [p.pop("workspace_credentials", None) for p in d["projects"]])
    r = sb.cli("apply")
    assert r.code == 0, r.err
    for f in (lab / ".agents/mcp_config.json", lab / ".codex/config.toml"):
        text = f.read_text() if f.exists() else ""
        assert not any(v in text for v in SYNTHETIC.values())
    cx = tomllib.loads((lab / ".codex/config.toml").read_text())
    assert cx["mcp_servers"]["google-developer-knowledge"]["env_http_headers"] == {"X-Goog-Api-Key": "DEVELOPERKNOWLEDGE_API_KEY"}
    checks = {c["id"]: c for c in json.loads(sb.cli("doctor", "--json").out)["checks"]}
    assert checks["workspace-secrets"]["level"] == "ok"


@pytest.mark.parametrize("bad", ["schema_version: 7\n", "not: [valid\n"])
def test_unsupported_input_is_refused(sb, bad):
    write(sb.arei / "manifest.yaml", bad)
    assert sb.cli("migrate").code == 2


@pytest.mark.skipif(IS_WINDOWS, reason="symlinks need privileges on Windows")
def test_secondary_home_sharing_the_antigravity_config_is_detected(sb):
    import os

    v2_install(sb, vault=False)
    alt = sb.home / ".alt-account/.gemini"
    alt.mkdir(parents=True)
    os.symlink(sb.home / ".gemini/config", alt / "config")
    assert sb.cli("migrate").code == 0
    m = yaml.safe_load((sb.arei / "manifest.yaml").read_text())
    assert m["targets"]["antigravity"]["shared_homes"] == ["~/.alt-account"]
    bin_dir = sb.home / ".local/bin"
    bin_dir.mkdir(parents=True)
    (sb.home / ".alt-account/bin").mkdir()
    (sb.home / ".alt-account/bin/tool").write_text("#!/bin/sh\n")
    os.symlink(sb.home / ".alt-account/bin/tool", bin_dir / "tool")
    checks = {c["id"]: c for c in json.loads(sb.cli("doctor", "--json").out)["checks"]}
    assert checks["shared-home"]["level"] == "ok"
    assert checks["shared-home-leaks"]["level"] == "fail" and "tool" in checks["shared-home-leaks"]["message"]
    (bin_dir / "tool").unlink()
    checks = {c["id"]: c for c in json.loads(sb.cli("doctor", "--json").out)["checks"]}
    assert checks["shared-home-leaks"]["level"] == "ok"
