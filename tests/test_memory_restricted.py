"""Zone-scoped memory (T18-T20) and the fail-closed restricted launcher."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys

import pytest
from conftest import IS_WINDOWS, ROOT, posix_only, requires_git, write

from arei.config import load_config
from arei.errors import UnsupportedError


@pytest.fixture
def zoned(ready):
    def zones(d):
        d["zones"]["research"] = {"classification": "standard", "paths": ["${HOME}/Research"], "memory_visibility": ["research", "global-infra"]}
        d["zones"]["employer"] = {"classification": "guarded", "paths": ["${HOME}/Work"], "memory_visibility": ["employer", "global-infra"]}
    ready.edit_yaml("policies/trust-zones.yaml", zones)
    (ready.home / "Research/Demo").mkdir(parents=True)
    (ready.home / "Work/Client").mkdir(parents=True)
    hub = ready.home / ".claude/projects"
    slug = lambda p: str(p).replace("/", "-").replace(".", "-").replace("_", "-").replace(":", "-").replace("\\", "-")  # noqa: E731
    write(hub / f"{slug(ready.home / 'Research/Demo')}/memory/MEMORY.md", "research note about grouped split ablation")
    write(hub / f"{slug(ready.home / 'Work/Client')}/memory/MEMORY.md", "employer note about grouped billing")
    write(hub / f"{slug(ready.home / 'Work/Client')}/memory/api_token.md", "do not print")
    return ready


def test_search_is_scoped_to_visible_zones(zoned):  # T18
    r = zoned.memory("search", "grouped", cwd=zoned.home / "Research/Demo")
    assert r.code == 0 and "ablation" in r.out and "billing" not in r.out
    r = zoned.memory("search", "grouped", cwd=zoned.home / "Work/Client")
    assert "billing" in r.out and "ablation" not in r.out
    idx = zoned.arei / "memory/index"
    assert (idx / "research.sqlite").exists() and (idx / "employer.sqlite").exists()
    con = sqlite3.connect(idx / "research.sqlite")
    assert all("billing" not in body for (body,) in con.execute("select body from docs"))
    con.close()


def test_cwd_override_cannot_widen_visibility(zoned):
    r = zoned.memory("search", "grouped", "--cwd", str(zoned.home / "Work/Client"), cwd=zoned.home / "Research/Demo")
    assert r.code == 3 and "cannot widen" in r.err


def test_read_rejects_traversal_and_sensitive_names(zoned):
    research = zoned.home / "Research/Demo"
    r = zoned.memory("read", "Demo", "../../../.ssh/id_rsa", cwd=research)
    assert r.code in (2, 3)
    r = zoned.memory("read", "Client", "api_token.md", cwd=zoned.home / "Work/Client")
    assert r.code == 2 and "credentials" in r.err  # rejected input (v2-compatible), distinct from zone denial (3)
    r = zoned.memory("read", "Client", "MEMORY.md", cwd=research)
    assert r.code == 3 and "trust-zone" in r.err


def test_continuity_files_are_listed_and_searched(zoned):  # T19
    demo = zoned.home / "Research/Demo"
    write(demo / ".claude/RESUME.md", "separate continuity phrase")
    r = zoned.memory("list", cwd=demo)
    assert "RESUME.md" in r.out
    r = zoned.memory("search", "continuity phrase", cwd=demo)
    assert "continuity" in r.out


@requires_git
def test_handoff_goes_to_project_root_with_private_mode(zoned):  # T20
    from conftest import git

    demo = zoned.home / "Research/Demo"
    git(demo, "init", "-q")
    sub = demo / "src"
    sub.mkdir()
    r = zoned.memory("handoff", "verified state", "--agent", "test", "--next", "continue", cwd=sub)
    assert r.code == 0, r.err
    f = demo / ".arei/HANDOFF.md"
    assert f.is_file() and not (sub / ".arei").exists()
    if not IS_WINDOWS:
        assert f.stat().st_mode & 0o777 == 0o600
    assert "trust_zone: research" in f.read_text(encoding="utf-8") and "verified state" in f.read_text(encoding="utf-8")


def test_memory_read_and_search_emit_utf8_without_pythonutf8(zoned):
    """Piped stdout on Windows without PYTHONUTF8 must not crash on Unicode memory notes."""
    demo = zoned.home / "Research/Demo"
    slug = lambda p: str(p).replace("/", "-").replace(".", "-").replace("_", "-").replace(":", "-").replace("\\", "-")  # noqa: E731
    write(zoned.home / ".claude/projects" / slug(demo) / "memory/unicode.md", "pipeline \u2192 check \u2713 \u201cquoted\u201d\n")
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    env["PYTHONPATH"] = str(ROOT / "src")
    p = subprocess.run([sys.executable, "-c", "import sys; from arei.memory import main; sys.exit(main(sys.argv[1:]))",
                        "read", "Demo", "unicode.md"], cwd=demo, env=env, capture_output=True, timeout=30)
    assert p.returncode == 0, p.stderr
    assert "\u2192 check \u2713" in p.stdout.decode("utf-8")


def test_missing_command_in_arei_run_exits_6_without_traceback(ready):
    p = ready.subprocess_cli("run", "--", "arei-nonexistent-command-xyz")
    assert p.returncode == 6 and "command not found" in p.stderr and "Traceback" not in p.stderr


# --------------------------------------------------------------------------- restricted


@pytest.fixture
def restricted(ready):
    ready.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"].update(
        client={"classification": "restricted", "paths": ["${HOME}/Client"]}))
    (ready.home / "Client").mkdir()
    return ready


def test_restricted_launch_fails_closed_without_backend(restricted):
    from arei.restricted import run

    cfg = load_config(restricted.arei)
    with pytest.raises(UnsupportedError) as ei:
        run(cfg, ["echo", "hi"], cwd=restricted.home / "Client")
    assert ei.value.exit_code == 6 and "will not fall back" in (ei.value.hint or "")


def test_restricted_launch_cli_exit_code(restricted):
    p = restricted.subprocess_cli("run", "--", sys.executable, "-c", "print('ran')", cwd=restricted.home / "Client")
    assert p.returncode == 6 and "ran" not in p.stdout


def test_unrestricted_launch_runs_with_zone_env(ready):
    p = ready.subprocess_cli("run", "--", sys.executable, "-c", "import os; print(os.environ['AREI_ZONE'])")
    assert p.returncode == 0 and p.stdout.strip() == "global-infra"


@posix_only
def test_os_user_backend_checks(restricted):
    from arei.restricted import classify, verify_isolation

    personal = restricted.home / "personal-home"
    personal.mkdir()
    restricted.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"]["client"].update(
        isolation={"backend": "os-user", "user": "clientwork", "protected_paths": [str(personal)]}))
    cfg = load_config(restricted.arei)
    v = classify(cfg, restricted.home / "Client")
    assert v.restricted
    # Wrong account and personal files readable: refused, with both reasons.
    problems = verify_isolation(cfg, v, current_user="me")
    assert any("must run as OS account 'clientwork'" in p for p in problems) and any("readable" in p for p in problems)
    # Right account, but the personal home is really readable (checked with access(2), not mocked): refused.
    assert any("readable" in p for p in verify_isolation(cfg, v, current_user="clientwork"))
    # Right account and the personal home unreadable: verified.
    os.chmod(personal, 0o000)
    try:
        if os.access(personal, os.R_OK):  # running as root: permissions do not apply
            pytest.skip("access checks are bypassed for this user")
        assert verify_isolation(cfg, v, current_user="clientwork") == []
    finally:
        os.chmod(personal, 0o700)


def test_os_user_backend_requires_protected_paths(restricted):
    restricted.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"]["client"].update(
        isolation={"backend": "os-user", "user": "clientwork"}))
    assert restricted.cli("validate").code == 2


def test_os_user_backend_is_unsupported_on_windows(restricted, monkeypatch):
    from arei import restricted as r

    restricted.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"]["client"].update(
        isolation={"backend": "os-user", "user": "clientwork", "protected_paths": ["~/nothing"]}))
    cfg = load_config(restricted.arei)
    monkeypatch.setattr(r, "IS_WINDOWS", True)
    problems = r.verify_isolation(cfg, r.classify(cfg, restricted.home / "Client"), current_user="clientwork")
    assert problems and "unsupported on this platform" in problems[0]


def test_isolation_only_allowed_on_restricted_zones(ready):
    ready.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"]["global-infra"].update(isolation={"backend": "os-user", "user": "x", "protected_paths": ["~/x"]}))
    assert ready.cli("validate").code == 2


def test_profile_marks_project_restricted(ready):
    p = ready.home / "Secret"
    p.mkdir()
    ready.add_project(p, "restricted", pid="secret")
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    proc = subprocess.run([sys.executable, "-c", "import sys; from arei.cli import main; sys.exit(main(['run','--','true']))"],
                          cwd=p, env=env, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 6
