"""Vault handling with throwaway age identities (T12, T13) and the CLI surface."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys

import pytest
from conftest import IS_WINDOWS, ROOT, SYNTHETIC, digest_tree, make_vault, posix_only, requires_sops, write


@pytest.fixture
def vaulted(sb):
    sb.natives().init(vault=True)
    make_vault(sb)
    return sb


def set_secret(sb, key, value):
    return subprocess.run(
        [sys.executable, "-c", "import sys; from arei.cli import main; sys.exit(main(sys.argv[1:]))", "secrets", "set", key, "--stdin"],
        input=value, capture_output=True, text=True, timeout=60, env=dict(os.environ, PYTHONPATH=str(ROOT / "src")), cwd=sb.home)


@requires_sops
def test_apply_with_vault_materialises_home_scope_only(vaulted):
    r = vaulted.cli("apply")
    assert r.code == 0, r.err
    assert not any(v in r.out + r.err for v in SYNTHETIC.values())
    text = (vaulted.home / ".claude.json").read_text()
    assert SYNTHETIC["GITHUB_MCP_PAT"] in text
    if not IS_WINDOWS:
        assert (vaulted.home / ".claude.json").stat().st_mode & 0o077 == 0


@requires_sops
def test_secret_set_via_stdin_never_echoes(vaulted):
    p = set_secret(vaulted, "NEW_TOKEN", "value-should-not-appear-123")
    assert p.returncode == 0, p.stderr
    assert "value-should-not-appear-123" not in p.stdout + p.stderr
    r = vaulted.cli("secrets", "list")
    assert "NEW_TOKEN: set" in r.out and "value-should-not-appear-123" not in r.out
    assert b"value-should-not-appear-123" not in (vaulted.arei / "secrets/secrets.sops.yaml").read_bytes()
    if not IS_WINDOWS:
        assert (vaulted.arei / "secrets/secrets.sops.yaml").stat().st_mode & 0o777 == 0o600
    assert vaulted.cli("secrets", "unset", "NEW_TOKEN").code == 0
    assert "NEW_TOKEN" not in vaulted.cli("secrets", "list").out


def test_value_on_command_line_is_refused(ready):
    r = ready.cli("secrets", "set", "X", "--value", "leaky")
    assert r.code == 2 and "shell history" in r.err


@requires_sops
def test_wrong_identity_stops_before_writes(vaulted):  # T12
    key = vaulted.home / ".config/sops/age/keys.txt"
    key.unlink()
    subprocess.run(["age-keygen", "-o", str(key)], check=True, capture_output=True)
    before = digest_tree(vaulted.home, skip=(".arei/state",))
    r = vaulted.cli("apply")
    assert r.code == 5 and "can decrypt the vault" in r.err and "Traceback" not in r.err
    assert digest_tree(vaulted.home, skip=(".arei/state",)) == before


@requires_sops
def test_refuses_to_write_vault_for_foreign_recipients(vaulted):
    other = vaulted.home / "other.txt"
    subprocess.run(["age-keygen", "-o", str(other)], check=True, capture_output=True)
    rec = subprocess.run(["age-keygen", "-y", str(other)], check=True, capture_output=True, text=True).stdout.strip()
    write(vaulted.arei / "secrets/.sops.yaml", f"creation_rules:\n  - age: {rec}\n")
    p = set_secret(vaulted, "X", "y")
    assert p.returncode == 2 and "not a recipient" in p.stderr


def test_missing_sops_is_a_dependency_error(sb, monkeypatch):  # T13
    sb.natives().init(vault=True)
    write(sb.arei / "secrets/secrets.sops.yaml", "placeholder: ENC\n")
    write(sb.home / ".config/sops/age/keys.txt", "AGE-SECRET-KEY-PLACEHOLDER\n")
    monkeypatch.setenv("PATH", str(sb.home / "empty-bin"))
    before = digest_tree(sb.home, skip=(".arei/state",))
    r = sb.cli("apply")
    assert r.code == 5 and "'sops' executable not found" in r.err
    assert digest_tree(sb.home, skip=(".arei/state",)) == before


# --------------------------------------------------------------------------- CLI surface


def test_init_refuses_to_overwrite(ready):
    r = ready.cli("init")
    assert r.code == 4


def test_project_add_rejects_unknown_profile_without_writing(ready):
    p = ready.home / "x"
    p.mkdir()
    before = (ready.arei / "projects.yaml").read_bytes()
    r = ready.cli("project", "add", str(p), "--profile", "nope")
    assert r.code == 2 and (ready.arei / "projects.yaml").read_bytes() == before


def test_profile_apply_compat_registers_and_applies(ready):
    p = ready.home / "y"
    p.mkdir()
    r = ready.cli("profile", "apply", "web-qa", "--path", str(p))
    assert r.code == 0, r.err
    assert "playwright" in ready.json(".claude.json")["projects"][p.as_posix()]["mcpServers"]
    assert "y" in ready.cli("project", "list").out
    assert not (p / ".arei").exists()


def test_zones_output_does_not_claim_isolation(ready):
    ready.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"].update(
        employer={"classification": "guarded", "paths": ["${HOME}/w"], "blocked_mcps": ["huggingface"]}))
    r = ready.cli("zones")
    assert "not isolation" in r.out


def test_hooks_test_exercises_the_real_hook(ready, tmp_path):
    shim = tmp_path / ("hook.cmd" if IS_WINDOWS else "hook")
    if IS_WINDOWS:
        shim.write_text(f'@"{sys.executable}" -c "from arei.safety_hook import main; main()"\n')
    else:
        shim.write_text(f"#!/bin/sh\nexec '{sys.executable}' -c 'from arei.safety_hook import main; main()'\n")
        shim.chmod(0o755)
    os.environ["PYTHONPATH"] = str(ROOT / "src")
    from arei.paths import hook_command

    # Passed as AREI writes it into settings.json: the test runs it through the client shell.
    r = ready.cli("hooks", "test", "--command", hook_command(shim))
    assert r.code == 0, r.out
    assert r.out.count("[PASS]") == 6


def test_hooks_status_reports_installation(ready):
    r = ready.cli("hooks", "status")
    assert "missing" in r.out
    assert ready.cli("apply").code == 0
    r = ready.cli("hooks", "status")
    assert r.out.count("installed") >= 3


@posix_only
def test_rules_link_adds_links_and_never_overwrites_files(ready):
    write(ready.home / ".codex/AGENTS.md", "my own rules\n")
    r = ready.cli("rules", "link")
    assert r.code == 0
    assert (ready.home / ".claude/CLAUDE.md").is_symlink()
    assert (ready.home / ".gemini/GEMINI.md").is_symlink()
    assert (ready.home / ".codex/AGENTS.md").read_text() == "my own rules\n"
    st = ready.cli("rules", "status").out
    assert "conflict" in st
    assert st.count(" ok ") == 2


@posix_only
def test_rules_targets_do_not_collapse_linked_symlinks(ready):
    assert ready.cli("rules", "link").code == 0
    targets = [
        ready.home / ".claude/CLAUDE.md",
        ready.home / ".codex/AGENTS.md",
        ready.home / ".gemini/GEMINI.md",
    ]
    assert all(p.is_symlink() for p in targets)
    st = ready.cli("rules", "status")
    assert st.code == 0
    assert st.out.count(" ok ") == 3
    doc = json.loads(ready.cli("doctor", "--json").out)
    rules_checks = [c for c in doc["checks"] if c["id"] == "rules"]
    assert len(rules_checks) == 3
    assert ready.cli("uninstall").code == 0
    assert all(not p.exists() and not p.is_symlink() for p in targets)


@posix_only
def test_skills_sync_links_missing_only(ready):
    src = ready.home / "skills-src/alpha"
    src.mkdir(parents=True)
    write(src / "SKILL.md", "x")
    mirror = ready.home / ".claude/skills"
    mirror.mkdir(parents=True)
    (ready.home / ".agents/skills").mkdir(parents=True)
    ready.edit_yaml("registry/skills.yaml", lambda d: d.update(mirrors=["~/.claude/skills"], custom_skills=[{"name": "alpha", "source": "~/skills-src/alpha"}]))
    assert "missing" in ready.cli("skills", "status").out
    assert ready.cli("skills", "sync").code == 0
    assert (mirror / "alpha").is_symlink() and (ready.home / ".agents/skills/alpha").is_symlink()
    assert ready.cli("skills", "status").out.count("ok") == 2


def test_status_reports_drift_with_exit_8(ready):
    r = ready.cli("status")
    assert r.code == 8


def test_legacy_arei_sync_entrypoint(ready, monkeypatch):
    from arei import cli

    monkeypatch.setattr(sys, "argv", ["arei-sync", "--apply"])
    out = io.StringIO()
    import contextlib

    with contextlib.redirect_stdout(out):
        assert cli.legacy_sync_main() == 0
    assert "Applied" in out.getvalue()


@requires_sops
def test_doctor_detects_workspace_secret(vaulted):
    p = vaulted.home / "proj"
    p.mkdir()
    vaulted.add_project(p, "web-qa")
    write(p / ".agents/mcp_config.json", {"mcpServers": {"leak": {"env": {"K": SYNTHETIC["TAVILY_API_KEY"]}}}})
    r = vaulted.cli("doctor", "--json")
    checks = [c for c in json.loads(r.out)["checks"] if c["id"] == "workspace-secrets"]
    assert checks and checks[0]["level"] == "fail"
    assert SYNTHETIC["TAVILY_API_KEY"] not in r.out


def test_rules_link_and_uninstall_work_on_every_platform(ready):
    write(ready.home / ".codex/AGENTS.md", "my own rules\n")
    r = ready.cli("rules", "link")
    assert r.code == 0, r.err
    assert (ready.home / ".claude/CLAUDE.md").exists()
    assert (ready.home / ".codex/AGENTS.md").read_text(encoding="utf-8") == "my own rules\n"
    assert "conflict" in ready.cli("rules", "status").out
    assert ready.cli("uninstall").code == 0
    assert not (ready.home / ".claude/CLAUDE.md").exists()
    assert (ready.home / ".codex/AGENTS.md").read_text(encoding="utf-8") == "my own rules\n"


def test_portable_and_contract_str_handle_windows_paths(monkeypatch):
    from pathlib import PureWindowsPath

    from arei import config, paths

    monkeypatch.setattr(paths, "IS_WINDOWS", True)
    monkeypatch.setattr(config, "IS_WINDOWS", True)
    monkeypatch.setattr(paths, "real_home", lambda: PureWindowsPath(r"C:\Users\you"))
    monkeypatch.setattr(config, "real_home", lambda: PureWindowsPath(r"C:\Users\you"))
    assert config.portable(r"C:\Users\you\Documents\proj") == "${HOME}/Documents/proj"
    assert config.portable("c:/Users/you/Documents/proj") == "${HOME}/Documents/proj"
    assert config.portable(r"c:\users\you") == "${HOME}"
    assert paths.contract_str("C:/Users/you/.local/bin/arei-safety-hook.exe") == "~/.local/bin/arei-safety-hook.exe"
    assert paths.contract_str(r"c:\Users\you\.local\bin\arei-safety-hook.exe") == r"~\.local\bin\arei-safety-hook.exe"


def test_doctor_pinning_detects_windows_cmd_launchers(ready):
    ready.edit_yaml("registry/mcps.yaml", lambda d: d["servers"]["context7"].update(
        command=r"C:\Program Files\nodejs\npx.cmd", args=["-y", "@upstash/context7-mcp@latest"]))
    r = ready.cli("doctor", "--json")
    checks = {c["id"]: c for c in json.loads(r.out)["checks"]}
    assert checks["pinning"]["level"] == "warn" and "context7" in checks["pinning"]["message"]


def test_doctor_prints_only_what_needs_attention(ready):
    assert ready.cli("apply").code == 0
    short, full = ready.cli("doctor"), ready.cli("doctor", "--verbose")
    assert "[OK" not in short.out and "passed (--verbose lists all)" in short.out
    assert "[OK" in full.out and len(full.out.splitlines()) > len(short.out.splitlines())
    assert short.code == full.code


def test_doctor_names_credential_files_the_policy_misses(ready):
    write(ready.home / ".kaggle/kaggle.json", "{}")
    assert ready.cli("apply").code == 0

    def check():
        return next(c for c in json.loads(ready.cli("doctor", "--json").out)["checks"] if c["id"] == "credential-files")

    assert check()["level"] == "ok"
    ready.edit_yaml("policies/safety.yaml", lambda d: next(r for r in d["catastrophic_denies"] if r["id"] == "no-secret-read").update(
        paths=["${HOME}/.ssh/id_*"]))
    assert check()["level"] == "warn" and "kaggle.json" in check()["message"]


def test_doctor_reports_rules_that_load_twice(ready):
    proj = ready.home / "proj"
    proj.mkdir()
    ready.add_project(proj, "web-qa")
    assert ready.cli("apply").code == 0
    assert "load it twice" not in ready.cli("doctor").out
    write(proj / "AGENTS.md", (ready.arei / "rules/AGENTS.md").read_bytes())
    assert "load it twice: ~/proj/AGENTS.md" in ready.cli("doctor").out.replace("\\", "/")


@requires_sops
def test_doctor_decrypts_the_vault_once(vaulted, monkeypatch):
    from arei import secrets as sec

    runs = []
    real = sec.Vault._decrypt
    monkeypatch.setattr(sec.Vault, "_decrypt", lambda self: runs.append(1) or real(self))
    vaulted.cli("doctor")
    assert len(runs) == 1
