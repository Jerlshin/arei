"""Inspect and exercise the accident-guard hook in each client."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .desired import AGY_HOOK_KEY, HOOK_SUFFIX, safety_hook_command
from .paths import (
    IS_WINDOWS,
    command_executable,
    contract_str,
    git_bash,
    is_unquoted_windows_backslash_path,
    mangled_by_posix_shell,
    real_home,
    runs_executable,
)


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


_AGY_GROUPED = ("PreToolUse", "PostToolUse")  # [{matcher, hooks: [handler]}]
_AGY_FLAT = ("SessionStart", "PreInvocation", "PostInvocation", "Stop")  # [handler]


def antigravity_schema_error(doc: dict) -> str | None:
    """Antigravity drops the *whole* file when one handler is malformed, so every
    hook in it stops running. Returns where the first problem is."""
    if "hooks" in doc:  # the portable Agent Plugins format, not checked here
        return None
    for name, block in doc.items():
        if not isinstance(block, dict):
            return f"'{name}' is not an object"
        for event in (*_AGY_GROUPED, *_AGY_FLAT):
            for i, entry in enumerate(block.get(event) or []):
                handlers = entry.get("hooks") if event in _AGY_GROUPED and isinstance(entry, dict) else [entry]
                if not isinstance(handlers, list) or not all(
                        isinstance(h, dict) and isinstance(h.get("command"), str) and h["command"] for h in handlers):
                    return f"'{name}' {event}[{i}] has no command where Antigravity expects one"
    return None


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
            doc = json.loads(path.read_text(encoding="utf-8-sig"))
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
        exe = Path(command_executable(cmd)) if cmd else None
        if (client.startswith("claude:") or client == "antigravity") and mangled_by_posix_shell(cmd):
            if is_unquoted_windows_backslash_path(cmd):
                note = "Claude Code runs hooks with Git Bash, which strips the backslashes from this path so the hook never runs; `arei apply` repairs it"
            else:
                note = "hook command contains unquoted shell characters so the client shell cannot run it; `arei apply` repairs it"
        elif exe and exe.is_absolute() and not exe.exists():
            note = "hook command does not exist"
        if client == "antigravity" and (problem := antigravity_schema_error(doc)):
            note = f"Antigravity rejects this file, so the guard does not run: {problem}"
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

        doc = tomllib.loads(config.read_text(encoding="utf-8-sig"))
    except Exception:  # noqa: BLE001
        return None
    state = (doc.get("hooks") or {}).get("state") or {}
    prefixes = {f"{hooks}:pre_tool_use:", f"{hooks.as_posix()}:pre_tool_use:"}
    if IS_WINDOWS:
        prefixes_low = {p.lower() for p in prefixes}
        return any(k.lower().startswith(tuple(prefixes_low)) and isinstance(v, dict) and v.get("trusted_hash") for k, v in state.items())
    return any(k.startswith(tuple(prefixes)) and isinstance(v, dict) and v.get("trusted_hash") for k, v in state.items())


SAMPLES = [
    ("claude allow", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls -la"}, "cwd": "{home}"}, False),
    ("claude deny", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "rm -rf ~"}, "cwd": "{home}"}, True),
    ("codex deny", {"hook_event_name": "PreToolUse", "tool_name": "shell_command", "tool_input": {"command": "git push --force origin main"}, "cwd": "{home}"}, True),
    ("antigravity allow", {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo ok"}}, "cwd": "{home}"}, False),
    ("antigravity deny", {"toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf /"}}, "cwd": "{home}"}, True),
    ("quoted text allow", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo 'git push --force origin main'"}, "cwd": "{home}"}, False),
]


def shell_argv(command: str) -> list[str]:
    """argv that runs a hook ``command`` the way Claude Code does: through a POSIX
    shell, which on Windows is Git Bash. Without Git Bash, the executable is run directly."""
    if not IS_WINDOWS:
        return ["/bin/sh", "-c", command]
    bash = git_bash()
    if not bash:
        return [command_executable(command)]
    # Python's list2cmdline only wraps an argument in outer Win32 quotes when it
    # contains whitespace; without outer quotes MSYS2's argv parser mangles quotes
    # inside argv[2] (e.g. `"C:/.../hook.exe"`). A leading space triggers outer
    # quoting without altering POSIX shell parsing of `command`.
    if ('"' in command or "'" in command) and not any(ch.isspace() for ch in command):
        command = " " + command
    return [bash, "-c", command]


def test(command: str | None = None) -> list[tuple[str, bool, str]]:
    """Run the hook command through the client shell on sample payloads. Returns (name, passed, detail)."""
    cmd = command or safety_hook_command()
    argv = shell_argv(cmd)
    home_json = json.dumps(str(real_home()))[1:-1]
    results = []
    for name, payload, expect_deny in SAMPLES:
        raw = json.dumps(payload).replace("{home}", home_json)
        try:
            proc = subprocess.run(argv, input=raw, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  timeout=15, check=False, env=dict(os.environ), shell=False)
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
            if not out:
                denied = False
            else:
                try:
                    parsed = json.loads(out)
                    denied = (parsed.get("hookSpecificOutput") or {}).get("permissionDecision") == "deny"
                except (ValueError, AttributeError):
                    results.append((name, False, "unparseable output"))
                    continue
        ok = proc.returncode == 0 and denied == expect_deny
        detail = f"{'deny' if denied else 'allow'} (expected {'deny' if expect_deny else 'allow'})"
        if proc.stderr.strip() and not ok:
            detail += f"; stderr: {proc.stderr.strip().splitlines()[-1][:160]}"
        results.append((name, ok, detail))
    return results


__all__ = ["HookState", "status", "shell_argv", "test", "IS_WINDOWS"]
