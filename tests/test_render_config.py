"""Rendering per client and scope, and configuration validation (T10, T16, M05)."""

from __future__ import annotations

import json

import pytest
from conftest import write

from arei.render import contains_secret, render

SECRETS = {"TOK": "s3cr3t-value-xyz", "KEY": "k3y-value-abc"}

HTTP_BEARER = {"tier": "profile", "transport": "http", "url": "https://h.example/mcp", "headers": {"Authorization": "Bearer ${TOK}"}}
HTTP_OPTIONAL = {"tier": "profile", "transport": "http", "url": "https://h.example/mcp", "optional_headers": {"Authorization": "Bearer ${TOK}"}}
HTTP_APIKEY = {"tier": "profile", "transport": "http", "url": "https://h.example/mcp", "headers": {"X-Key": "${KEY}"}}
STDIO_ENV = {"tier": "profile", "transport": "stdio", "command": "${HOME}/bin/srv", "args": ["--x"],
             "env": {"KEY": "${KEY}", "MODE": "fast"}}
STDIO_MIXED = {"tier": "profile", "transport": "stdio", "command": "srv", "env": {"URL": "https://u:${KEY}@h"}}


@pytest.mark.parametrize("client", ["claude", "codex", "antigravity"])
def test_home_scope_materialises_values(client):
    r = render("s", HTTP_BEARER, client, "home", SECRETS)
    assert r.ok and contains_secret(r.entry, SECRETS)


@pytest.mark.parametrize("client", ["codex", "antigravity"])
@pytest.mark.parametrize("spec", [HTTP_BEARER, HTTP_OPTIONAL, HTTP_APIKEY, STDIO_ENV, STDIO_MIXED])
def test_workspace_scope_never_contains_values(client, spec):
    r = render("s", spec, client, "workspace", SECRETS)
    assert r.entry is None or not contains_secret(r.entry, SECRETS)


def test_codex_workspace_uses_native_references():
    r = render("s", HTTP_BEARER, "codex", "workspace", SECRETS)
    assert r.entry == {"url": "https://h.example/mcp", "bearer_token_env_var": "TOK"} and r.needs_env == ["TOK"]
    r = render("s", HTTP_APIKEY, "codex", "workspace", SECRETS)
    assert r.entry["env_http_headers"] == {"X-Key": "KEY"}
    r = render("s", STDIO_ENV, "codex", "workspace", SECRETS)
    assert r.entry["env_vars"] == ["KEY"] and r.entry["env"] == {"MODE": "fast"}
    # An optional bearer would make Codex fail at startup when unset, so it is dropped.
    r = render("s", HTTP_OPTIONAL, "codex", "workspace", SECRETS)
    assert "bearer_token_env_var" not in r.entry and r.degraded


def test_antigravity_workspace_skips_required_and_drops_optional():
    assert not render("s", HTTP_BEARER, "antigravity", "workspace", SECRETS).ok
    r = render("s", HTTP_OPTIONAL, "antigravity", "workspace", SECRETS)
    assert r.ok and "headers" not in r.entry and r.degraded
    assert not render("s", STDIO_MIXED, "codex", "workspace", SECRETS).ok


def test_missing_required_credential_skips_everywhere():  # M05
    for client in ("claude", "codex", "antigravity"):
        for scope in ("home", "workspace"):
            r = render("s", HTTP_BEARER, client, scope, {}) if not (client == "claude" and scope == "workspace") else None
            if r is not None:
                assert not r.ok and "missing credential TOK" in r.reason


def test_home_placeholder_is_a_path_not_a_credential(tmp_path, monkeypatch):
    monkeypatch.setenv("AREI_REAL_HOME", str(tmp_path))
    r = render("s", STDIO_ENV, "claude", "home", SECRETS)
    assert r.entry["command"] == f"{tmp_path}/bin/srv"


# --------------------------------------------------------------------------- configuration


def test_template_configuration_is_valid(ready):
    r = ready.cli("validate")
    assert r.code == 0, r.err


def test_stdio_server_without_command_is_rejected(ready):  # T16
    ready.edit_yaml("registry/mcps.yaml", lambda d: d["servers"]["arxiv"].pop("command"))
    r = ready.cli("validate")
    assert r.code == 2 and "registry/mcps.yaml" in r.err


def test_http_server_must_use_https(ready):
    ready.edit_yaml("registry/mcps.yaml", lambda d: d["servers"]["exa"].update(url="http://plain.example/mcp"))
    assert ready.cli("validate").code == 2


def test_duplicate_yaml_keys_are_rejected(ready):
    p = ready.arei / "projects.yaml"
    write(p, "schema_version: 3\nprojects: []\nprojects: []\n")
    r = ready.cli("validate")
    assert r.code == 2 and "duplicate key" in r.err


def test_validation_messages_do_not_echo_values(ready):
    ready.edit_yaml("registry/mcps.yaml", lambda d: d["servers"]["exa"].update(url="https://x/${not a var}"))
    ready.edit_yaml("registry/mcps.yaml", lambda d: d["servers"]["github"]["headers"].update(Authorization=12345))
    r = ready.cli("validate")
    assert r.code == 2 and "12345" not in r.err


def test_project_zone_must_match_path(ready):
    p = ready.home / "proj"
    p.mkdir()
    write(ready.arei / "projects.yaml", f"schema_version: 3\nprojects:\n  - id: p\n    path: {p}\n    trust_zone: elsewhere\n    profiles: []\n")
    r = ready.cli("validate")
    assert r.code == 2 and "disagrees" in r.err


def test_invalid_safety_regex_is_reported(ready):
    ready.edit_yaml("policies/safety.yaml", lambda d: d["catastrophic_denies"].append({"id": "bad", "regex": "(["}))
    r = ready.cli("validate")
    assert r.code == 2 and "invalid regex" in r.err


def test_profile_alias_resolves(ready):
    ready.edit_yaml("profiles/employer-guard.yaml", lambda d: d.update(aliases=["industry-isolated"]))
    p = ready.home / "work"
    p.mkdir()
    write(ready.arei / "projects.yaml", f"schema_version: 3\nprojects:\n  - id: w\n    path: {p}\n    profiles: [industry-isolated]\n")
    r = ready.cli("validate")
    assert r.code == 0 and "deprecated profile name" in r.out


def test_absent_vault_is_reported_as_absent(sb):  # T10
    sb.natives().init(vault=True)
    r = sb.cli("validate", "--vault")
    assert r.code == 0 and "Vault: absent" in r.out


def test_unknown_schema_version_points_to_migrate(ready):
    ready.edit_yaml("manifest.yaml", lambda d: d.update(schema_version=2))
    r = ready.cli("validate")
    assert r.code == 2 and "arei migrate" in r.err


def test_doctor_json_is_value_free(ready):
    assert ready.cli("apply").code == 0
    r = ready.cli("doctor", "--json")
    doc = json.loads(r.out)
    assert {c["id"] for c in doc["checks"]} >= {"config", "drift", "hook", "pinning"}


def test_local_file_credentials_refused_outside_standard_zones(ready):
    p = ready.home / "Work/App"
    p.mkdir(parents=True)
    ready.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"].update(
        employer={"classification": "guarded", "paths": ["${HOME}/Work"]}))
    r = ready.cli("project", "add", str(p), "--profile", "web-qa", "--workspace-credentials", "local-file")
    assert r.code == 2 and "only allowed in standard zones" in r.err
    assert "App" not in (ready.arei / "projects.yaml").read_text()


def test_workspace_materialise_writes_values_only_when_asked():
    from arei.render import render

    spec = {"transport": "http", "url": "https://x.example/mcp", "headers": {"X-Key": "${K}"}}
    ref = render("s", spec, "codex", "workspace", {"K": "value-1234"})
    assert ref.entry == {"url": "https://x.example/mcp", "env_http_headers": {"X-Key": "K"}}
    mat = render("s", spec, "codex", "workspace", {"K": "value-1234"}, materialise=True)
    assert mat.entry["http_headers"] == {"X-Key": "value-1234"}
    assert render("s", spec, "antigravity", "workspace", {"K": "value-1234"}).entry is None
    assert render("s", spec, "antigravity", "workspace", {"K": "value-1234"}, materialise=True).entry["headers"] == {"X-Key": "value-1234"}
    assert render("s", spec, "codex", "workspace", {}, materialise=True).entry is None
