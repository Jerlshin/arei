"""Accident-guard hook: rules, zone blocks, payload shapes and output contract (T21)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys

import pytest
from conftest import ROOT

from arei import safety_hook as sh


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
    ('"/home/you/my tools/arei-safety-hook"', True),
    ("C:\\Users\\you\\.local\\bin\\arei-safety-hook.exe", True),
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
