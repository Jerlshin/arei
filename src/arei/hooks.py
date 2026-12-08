"""Inspect and exercise the accident-guard hook in each client."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .desired import AGY_HOOK_KEY, HOOK_SUFFIX, safety_hook_command
from .paths import IS_WINDOWS, contract_str, real_home, runs_executable


@dataclass
class HookState:
    client: str
    file: Path
    state: str  # installed | missing | file-missing | unreadable
    command: str | None = None
    note: str = ""


def _hook_cmds(doc: dict, client: str) -> list[str]:
    if client == "antigravity":
        block = doc.get(AGY_HOOK_KEY) or {}
        return [str(h.get("command", "")) for g in block.get("PreToolUse") or [] if isinstance(g, dict)
                for h in g.get("hooks") or [] if isinstance(h, dict)]
    groups = ((doc.get("hooks") or {}).get("PreToolUse")) or []
    return [str(h.get("command", "")) for g in groups if isinstance(g, dict) for h in g.get("hooks") or [] if isinstance(h, dict)]


def status(cfg: Config) -> list[HookState]:
    files: list[tuple[str, Path]] = [("claude:" + c.name, c.settings) for c in cfg.targets.claude]
    if cfg.targets.codex and cfg.targets.codex.hooks:
        files.append(("codex", cfg.targets.codex.hooks))
    if cfg.targets.antigravity and cfg.targets.antigravity.hooks:
        files.append(("antigravity", cfg.targets.antigravity.hooks))
    out = []
    for client, path in files:
        if not path.exists():
            out.append(HookState(client, path, "file-missing"))
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            out.append(HookState(client, path, "unreadable"))
            continue
        kind = "antigravity" if client == "antigravity" else "other"
        cmds = [c for c in _hook_cmds(doc if isinstance(doc, dict) else {}, kind) if runs_executable(c, HOOK_SUFFIX)]
        if not cmds:
            out.append(HookState(client, path, "missing"))
            continue
        cmd = cmds[0]
        note = ""
        exe = Path(cmd.split()[0]) if cmd else None
        if exe and exe.is_absolute() and not exe.exists():
            note = "hook command does not exist"
        out.append(HookState(client, path, "installed", cmd, note))
    if cfg.targets.codex:
        trusted = _codex_trusted(cfg.targets.codex.config, cfg.targets.codex.hooks)
        for s in out:
            if s.client == "codex" and s.state == "installed" and trusted is False:
                s.note = (s.note + "; " if s.note else "") + "Codex has not trusted this hook (review it in Codex)"
    return out


def _codex_trusted(config: Path, hooks: Path | None) -> bool | None:
    if not hooks or not config.exists():
        return None
    try:
        import tomllib

        doc = tomllib.loads(config.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None
    state = (doc.get("hooks") or {}).get("state") or {}
    prefix = f"{hooks}:pre_tool_use:"
    return any(k.startswith(prefix) and isinstance(v, dict) and v.get("trusted_hash") for k, v in state.items())


SAMPLES = [
    ("claude allow", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls -la"}, "cwd": "{home}"}, False),
    ("claude deny", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "rm -rf ~"}, "cwd": "{home}"}, True),
    ("codex deny", {"hook_event_name": "PreToolUse", "tool_name": "shell_command", "tool_input": {"command": "git push --force origin main"}, "cwd": "{home}"}, True),
    ("antigravity allow", {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo ok"}}, "cwd": "{home}"}, False),
    ("antigravity deny", {"toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf /"}}, "cwd": "{home}"}, True),
]


def test(command: str | None = None) -> list[tuple[str, bool, str]]:
    """Run the installed hook executable on sample payloads. Returns (name, passed, detail)."""
    cmd = command or safety_hook_command()
    home = str(real_home())
    results = []
    for name, payload, expect_deny in SAMPLES:
        raw = json.dumps(payload).replace("{home}", home.replace("\\", "\\\\"))
        try:
            proc = subprocess.run([cmd], input=raw, capture_output=True, text=True, timeout=15, check=False,
                                  env=dict(os.environ), shell=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            results.append((name, False, f"could not run {contract_str(cmd)}: {type(exc).__name__}"))
            continue
        out = proc.stdout.strip()
        if name.startswith("antigravity"):
            try:
                denied = json.loads(out).get("decision") == "deny"
            except ValueError:
                results.append((name, False, "unparseable output"))
                continue
        else:
            denied = bool(out) and "deny" in out
        ok = proc.returncode == 0 and denied == expect_deny
        detail = f"{'deny' if denied else 'allow'} (expected {'deny' if expect_deny else 'allow'})"
        if proc.stderr.strip() and not ok:
            detail += f"; stderr: {proc.stderr.strip().splitlines()[-1][:160]}"
        results.append((name, ok, detail))
    return results


__all__ = ["HookState", "status", "test", "IS_WINDOWS"]
