"""Accident-guard hook: rules, zone blocks, payload shapes and output contract (T21)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import PurePosixPath, PureWindowsPath

import pytest
from conftest import IS_WINDOWS, ROOT

from arei import safety_hook as sh
from arei.hooks import shell_argv
from arei.paths import command_executable, hook_command, mangled_by_posix_shell, runs_executable


@pytest.fixture
def policy(ready):
    ready.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"].update(
        employer={"classification": "guarded", "paths": ["${HOME}/work"], "blocked_commands": ["gpu-run", "nb-push"], "blocked_mcps": []}))
    (ready.home / "work" / "repo").mkdir(parents=True)
    return ready


def deny(policy, command, cwd=None):
    rules, blocks = sh.load_policy(policy.arei)
    return sh.decide(command, str(cwd or policy.home), rules, blocks)


@pytest.mark.parametrize("cmd", ["rm -rf ~", "rm -rf /", "sudo rm -rf / ", "echo x; rm -rf ~/", "rm -rf $HOME_PLACEHOLDER",
                                 "git push --force origin main", "git push origin main -f", "cat ~/.config/sops/age/keys.txt"])
def test_catastrophic_commands_denied(policy, cmd):
    cmd = cmd.replace("$HOME_PLACEHOLDER", str(policy.home))
    assert deny(policy, cmd)


@pytest.mark.parametrize("cmd", ["ls -la", "rm -rf ./build", "rm -rf /tmp/x", "git push origin feature", "git push --force origin topic",
                                 "cat README.md", "echo gpu-run"])
def test_ordinary_commands_allowed(policy, cmd):
    assert deny(policy, cmd) is None


def test_zone_command_blocks_apply_inside_zone_only(policy):
    work = policy.home / "work" / "repo"
    assert deny(policy, "gpu-run train.py", work)
    assert deny(policy, "cd x && /usr/local/bin/nb-push run", work)
    assert deny(policy, "gpu-run train.py", policy.home) is None
    assert "not isolation" in deny(policy, "gpu-run x", work)


def test_payload_shapes():
    assert sh.extract({"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": "/w"}) == (False, "ls", "/w")
    assert sh.extract({"tool_name": "shell", "tool_input": {"command": ["bash", "-lc", "ls"]}}) == (False, "bash -lc ls", "")
    assert sh.extract({"toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}}, "cwd": "/w"}) == (True, "ls", "/w")
    assert sh.extract({"tool_name": "Read", "tool_input": {"file_path": "x"}}) == (False, "", "")
    assert sh.extract([1, 2]) is None


def test_output_contract():
    buf = io.StringIO()
    sh.emit(False, None, buf)
    assert buf.getvalue() == ""
    buf = io.StringIO()
    sh.emit(True, None, buf)
    assert buf.getvalue() == '{"decision": "allow"}\n'
    buf = io.StringIO()
    sh.emit(False, "nope", buf)
    out = json.loads(buf.getvalue())["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny" and out["permissionDecisionReason"].startswith("[AREI guard]")


def test_malformed_input_allows_with_diagnostic(ready):
    err = io.StringIO()
    assert sh.run("not json", ready.arei, err) == (False, None) and "not JSON" in err.getvalue()
    err = io.StringIO()
    assert sh.run(json.dumps({"weird": 1}), ready.arei, err)[1] is None and "unrecognised" in err.getvalue()


def test_broken_policy_allows_with_diagnostic(ready):
    (ready.arei / "policies/safety.yaml").write_text("catastrophic_denies: [", encoding="utf-8")
    err = io.StringIO()
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}})
    assert sh.run(payload, ready.arei, err)[1] is None and "policy unavailable" in err.getvalue()


def test_hook_process_contract(ready):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    code = "from arei.safety_hook import main; main()"
    for payload, expect in (({"tool_name": "Bash", "tool_input": {"command": "git status"}}, ""),
                            ({"toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}}, '{"decision": "allow"}\n')):
        p = subprocess.run([sys.executable, "-c", code], input=json.dumps(payload), capture_output=True, text=True, env=env, timeout=30)
        assert p.returncode == 0 and p.stdout == expect
    p = subprocess.run([sys.executable, "-c", code], input=json.dumps({"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}),
                       capture_output=True, text=True, env=env, timeout=30)
    assert p.returncode == 0 and json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("command, expected", [
    ("/home/you/.local/bin/arei-safety-hook", True),
    ("/home/you/.local/bin/arei-safety-hook  ", True),
    ("/home/you/.local/bin/arei-safety-hook --flag", True),
    ('"/home/you/my tools/arei-safety-hook"', True),
    ('"/home/you/my tools/arei-safety-hook" --flag', True),
    ("/home/you/my\\ tools/arei-safety-hook", True),
    ("C:\\Users\\you\\.local\\bin\\arei-safety-hook.exe", True),
    ("C:\\Users\\you\\my tools\\arei-safety-hook.exe", True),
    ("C:/Users/you/my tools/arei-safety-hook.exe", True),
    ("arei-safety-hook", True),
    ("/home/you/bin/not-arei-safety-hook", False),
    ("/home/you/bin/arei-safety-hook-old", False),
    ("/home/you/bin/other-hook", False),
    ("", False),
])
def test_hook_entries_are_recognised_on_every_platform(command, expected):
    from arei.paths import runs_executable

    assert runs_executable(command, "arei-safety-hook") is expected


def test_windows_hook_match_ignores_case(monkeypatch):
    from arei import paths

    monkeypatch.setattr(paths, "IS_WINDOWS", True)
    assert paths.runs_executable("C:\\Users\\you\\.local\\bin\\AREI-SAFETY-HOOK.EXE", "arei-safety-hook")
    monkeypatch.setattr(paths, "IS_WINDOWS", False)
    assert not paths.runs_executable("/bin/AREI-SAFETY-HOOK", "arei-safety-hook")


# Claude Code runs hook commands through a POSIX shell (Git Bash on Windows). AREI 3.0.0 wrote
# C:\Users\you\...\arei-safety-hook.exe, which bash ran as C:Usersyou...arei-safety-hook.exe: exit 127.


@pytest.mark.parametrize("path, expected", [
    (PureWindowsPath(r"C:\Users\you\.local\bin\arei-safety-hook.exe"), "C:/Users/you/.local/bin/arei-safety-hook.exe"),
    (PureWindowsPath(r"C:\Users\you\my tools\arei-safety-hook.exe"), '"C:/Users/you/my tools/arei-safety-hook.exe"'),
    (PureWindowsPath(r"C:\Users\you\o'brien\arei-safety-hook.exe"), '"C:/Users/you/o\'brien/arei-safety-hook.exe"'),
    (PureWindowsPath(r"C:\Users\you\a(b)\arei-safety-hook.exe"), '"C:/Users/you/a(b)/arei-safety-hook.exe"'),
    (PureWindowsPath(r"C:\Users\you\a$b\arei-safety-hook.exe"), r'"C:/Users/you/a\$b/arei-safety-hook.exe"'),
    (PurePosixPath("/home/you/.local/bin/arei-safety-hook"), "/home/you/.local/bin/arei-safety-hook"),
    (PurePosixPath("/home/you/my tools/arei-safety-hook"), '"/home/you/my tools/arei-safety-hook"'),
])
def test_hook_command_is_shell_safe_on_every_platform(path, expected):
    assert hook_command(path) == expected
    assert not mangled_by_posix_shell(expected)
    assert runs_executable(expected, "arei-safety-hook")


@pytest.mark.parametrize("command, expected", [
    ("C:\\Users\\you\\.local\\bin\\arei-safety-hook.exe", True),
    ("  c:\\x\\arei-safety-hook.exe", True),
    ("\\\\server\\share\\arei-safety-hook.exe", True),
    ("C:/Users/you/my tools/arei-safety-hook.exe", True),
    ("/Users/you/my tools/arei-safety-hook", True),
    ("C:/Users/you/o'brien/arei-safety-hook.exe", True),
    ("C:/Users/you/a(b)/arei-safety-hook.exe", True),
    ('"C:\\Users\\you\\arei-safety-hook.exe"', False),
    ("C:/Users/you/.local/bin/arei-safety-hook.exe", False),
    ("/home/you/my\\ tools/arei-safety-hook", False),
    ("/home/you/.local/bin/arei-safety-hook --flag", False),
    ("arei-safety-hook", False),
    ("", False),
])
def test_unquoted_backslash_paths_are_detected(command, expected):
    assert mangled_by_posix_shell(command) is expected


@pytest.mark.parametrize("command, expected", [
    ('"C:/Users/you/my tools/x.exe" --flag', "C:/Users/you/my tools/x.exe"),
    ("'/home/you/my tools/x'", "/home/you/my tools/x"),
    ("/home/you/my\\ tools/x --flag", "/home/you/my tools/x"),
    ("C:\\Users\\you\\my tools\\x.exe", "C:\\Users\\you\\my tools\\x.exe"),
    ("/usr/bin/x --flag", "/usr/bin/x"),
    ("", ""),
])
def test_command_executable(command, expected):
    assert command_executable(command) == expected


def _shim(path, text="hook-ran"):
    path.parent.mkdir(parents=True, exist_ok=True)
    if IS_WINDOWS:
        path.write_text(f"@echo {text}\r\n", encoding="utf-8", newline="")
    else:
        path.write_text(f"#!/bin/sh\necho {text}\n", encoding="utf-8")
        path.chmod(0o755)
    return path


def _client_shell(command):
    argv = shell_argv(command)
    if IS_WINDOWS and len(argv) == 1:
        pytest.skip("Git Bash not installed")
    return argv


@pytest.mark.parametrize("folder", ["bin", "my tools", "o'brien", "a$b"])
def test_written_hook_command_runs_in_the_client_shell(tmp_path, folder):
    exe = _shim(tmp_path / folder / ("arei-safety-hook.cmd" if IS_WINDOWS else "arei-safety-hook"))
    cmd = hook_command(exe)
    p = subprocess.run(_client_shell(cmd), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    assert p.returncode == 0 and p.stdout.strip() == "hook-ran", p.stderr


@pytest.mark.skipif(not IS_WINDOWS, reason="Windows paths")
def test_backslash_hook_command_fails_in_git_bash(tmp_path):
    """The 3.0.0 failure, reproduced: the shell harness must see what Claude Code sees."""
    exe = _shim(tmp_path / "arei-safety-hook.cmd")
    p = subprocess.run(_client_shell(str(exe)), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    assert p.returncode == 127 and mangled_by_posix_shell(str(exe))


def test_hook_handles_utf8_payload_without_pythonutf8(policy):
    """Non-ASCII UTF-8 commands and paths must not crash or mojibake when PYTHONUTF8 is unset."""
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    env["PYTHONPATH"] = str(ROOT / "src")
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "echo \u201chello \u2192 world\u201d"}, "cwd": str(policy.home)},
                         ensure_ascii=False).encode("utf-8")
    p = subprocess.run([sys.executable, "-c", "from arei.safety_hook import main; main()"], input=payload, capture_output=True, env=env, timeout=30)
    assert p.returncode == 0 and p.stdout == b"", p.stderr
    deny_payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "echo \u201chi\u201d && gpu-run x"},
                               "cwd": str(policy.home / "work/repo")}, ensure_ascii=False).encode("utf-8")
    p2 = subprocess.run([sys.executable, "-c", "from arei.safety_hook import main; main()"], input=deny_payload, capture_output=True, env=env, timeout=30)
    assert p2.returncode == 0 and json.loads(p2.stdout.decode("utf-8"))["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_windows_home_and_zone_variants_are_denied(policy, monkeypatch):
    """On Windows, ${HOME} and blocked commands match backslash, forward-slash and MSYS2 /c/... forms."""
    from arei import paths

    monkeypatch.setattr(paths, "IS_WINDOWS", True)
    rules, blocks = sh.load_policy(policy.arei)
    home_posix = str(policy.home).replace("\\", "/")
    assert sh.decide(f"rm -rf {home_posix}", str(policy.home), rules, blocks)
    assert sh.decide(f"rm -rf {str(policy.home)}\\", str(policy.home), rules, blocks)
    if len(home_posix) >= 2 and home_posix[1] == ":":
        msys_home = f"/{home_posix[0].lower()}{home_posix[2:]}"
        assert sh.decide(f"rm -rf {msys_home}", str(policy.home), rules, blocks)
        work_posix = str(policy.home / "work/repo").replace("\\", "/")
        msys_work = f"/{work_posix[0].lower()}{work_posix[2:]}"
        assert sh.decide(r"C:\Tools\GPU-RUN.EXE train.py", msys_work, rules, blocks)
    assert sh.decide(r"cat ~\.config\sops\age\keys.txt", str(policy.home), rules, blocks)


# --------------------------------------------------------------------------- start-up cost and the policy cache


def _age(policy, seconds=60):
    """Make the policy files look settled: the hook does not cache files that have just changed."""
    for name in ("safety.yaml", "trust-zones.yaml"):
        f = policy.arei / "policies" / name
        t = f.stat().st_mtime - seconds
        os.utime(f, (t, t))


def _cache(policy):
    return policy.arei / "state" / sh.CACHE_FILE


def test_policy_is_parsed_once_and_reread_after_an_edit(policy):
    _age(policy)
    assert deny(policy, "gpu-run x", policy.home / "work/repo")
    saved = json.loads(_cache(policy).read_text(encoding="utf-8"))
    if not IS_WINDOWS:
        assert _cache(policy).stat().st_mode & 0o777 == 0o600
    # The copy is really used: change it without touching the YAML.
    saved["zones"]["zones"]["employer"]["blocked_commands"] = ["only-in-the-cache"]
    _cache(policy).write_text(json.dumps(saved), encoding="utf-8")
    assert deny(policy, "only-in-the-cache x", policy.home / "work/repo")
    # An edit of either file is seen by the very next call.
    policy.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"]["employer"].update(blocked_commands=["fresh"]))
    assert deny(policy, "fresh x", policy.home / "work/repo")
    assert deny(policy, "only-in-the-cache x", policy.home / "work/repo") is None


@pytest.mark.parametrize("content", ["", "{", "[]", "null", '{"stamp": 1}', '{"stamp": [1]}'])
def test_a_damaged_cache_is_ignored_and_replaced(policy, content):
    _age(policy)
    _cache(policy).write_text(content, encoding="utf-8")
    assert deny(policy, "rm -rf ~")
    assert json.loads(_cache(policy).read_text(encoding="utf-8"))["safety"]["catastrophic_denies"]


def test_just_edited_policy_is_not_cached(policy):
    policy.edit_yaml("policies/safety.yaml", lambda d: d)
    assert deny(policy, "rm -rf ~")
    assert not _cache(policy).exists()


def test_missing_state_directory_is_not_created(policy):
    import shutil

    shutil.rmtree(policy.arei / "state")
    _age(policy)
    assert deny(policy, "rm -rf ~")
    assert not (policy.arei / "state").exists()


def test_hook_does_not_load_slow_modules(policy):
    """Agents wait for this process before every command, so an innocent-looking import is a regression."""
    _age(policy)
    deny(policy, "ls")
    code = ("import sys, json, re, fnmatch; before = set(sys.modules)\n"
            "import arei.safety_hook as h; h.run(sys.stdin.read())\n"
            "print(sorted(m for m in set(sys.modules) - before if m.split('.')[0] in "
            "('dataclasses', 'inspect', 'pathlib', 'subprocess', 'shutil', 'typing', 'yaml', 'jsonschema', 'tomlkit')))")
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "cd src && git status | head"}, "cwd": str(policy.home)})
    p = subprocess.run([sys.executable, "-c", code], input=payload, capture_output=True, text=True, env=env, timeout=30)
    assert p.returncode == 0 and p.stdout.strip() == "[]", p.stdout + p.stderr
