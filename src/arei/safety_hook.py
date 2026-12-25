"""AREI accident guard: a PreToolUse hook for Claude Code, Codex and Antigravity.

What it is: a check on what a shell command would do, run before the agent runs
it. It denies a short list of catastrophic or clearly out-of-policy actions
(recursive deletion of the home directory or above, force-pushing main, reading
private keys, decrypting the vault, personal compute from a guarded zone). On
Claude Code and Antigravity it also covers their file-reading tools for protected files.

What it is NOT: a security boundary. It cannot follow scripts, aliases,
interpreter one-liners, remote hosts or values that only exist at run time, and
it runs with the same privileges as the agent. Rules come from
``policies/safety.yaml`` and ``policies/trust-zones.yaml`` in the AREI config
directory; there is no second, hard-coded copy.

Failure behaviour: malformed input, an unknown payload shape or an unreadable
policy produce an *allow* with a diagnostic on stderr, because a broken guard
must not stop all agent work. ``arei doctor`` and ``arei hooks test`` report
such states.

Output contract (unchanged since v2):
* Claude Code / Codex: empty stdout to allow; ``hookSpecificOutput`` JSON with
  ``permissionDecision: deny`` to deny. Exit status 0 in both cases.
* Antigravity: ``{"decision": "allow"}`` or ``{"decision": "deny", ...}``.
"""

from __future__ import annotations

import contextlib
import json
import re
import shlex
import sys
from pathlib import Path

from . import guards

SHELL_TOOLS = {"Bash", "PowerShell", "shell_command", "exec_command", "shell", "local_shell"}
FILE_TOOLS = {"Read", "Grep", "NotebookRead"}


class _PolicyError(Exception):
    pass


def _home() -> str:
    from .paths import real_home

    return str(real_home())


def _home_regex() -> str:
    """Regex matching the real home directory in native and shell-translated forms."""
    from .paths import IS_WINDOWS

    raw = _home()
    if not IS_WINDOWS:
        return re.escape(raw)
    variants = [raw]
    posix = raw.replace("\\", "/")
    if posix not in variants:
        variants.append(posix)
    if len(posix) >= 2 and posix[1] == ":":
        msys = f"/{posix[0].lower()}{posix[2:]}"
        if msys not in variants:
            variants.append(msys)
    return "(?i:" + "|".join(re.escape(v) for v in variants) + ")"


def compile_rules(safety: dict, root: Path | None = None) -> list[guards.Rule]:
    """Load ``catastrophic_denies``. A rule has either ``check`` (structured, sees
    what a command does) or ``regex`` (matched against the raw text, quotes and
    all). ``${HOME}`` and ``${AREI_HOME}`` expand in both."""
    from .errors import ValidationError
    from .paths import config_dir

    home = _home()
    arei_home = str(root or config_dir())

    def path(value: str) -> str:
        return str(value).replace("${HOME}", home).replace("${AREI_HOME}", arei_home)

    rules = []
    for i, rule in enumerate(safety.get("catastrophic_denies") or []):
        rid = str(rule.get("id", f"rule-{i}"))
        where = f"policies/safety.yaml: catastrophic_denies[{i}] ({rid})"
        description = str(rule.get("description") or rid)
        check = rule.get("check")
        if check:
            if check not in guards.CHECKS:
                raise ValidationError(f"{where}: unknown check (expected one of {', '.join(guards.CHECKS)})")
            extra = {"branches": tuple(rule["branches"])} if rule.get("branches") else {}
            rules.append(guards.Rule(rid, description, check=check,
                                     paths=tuple(path(v) for v in rule.get("paths") or []),
                                     dirs=tuple(path(v) for v in rule.get("dirs") or []),
                                     exclude=tuple(rule.get("exclude") or []), **extra))
            continue
        if not rule.get("regex"):
            raise ValidationError(f"{where}: needs a `check` or a non-empty `regex`")  # "" would deny everything
        pattern = str(rule["regex"]).replace("${HOME}", _home_regex()).replace("${AREI_HOME}", re.escape(arei_home))
        try:
            rules.append(guards.Rule(rid, description, regex=re.compile(pattern)))
        except re.error as exc:
            raise ValidationError(f"{where}: invalid regex: {exc.msg}") from None
    return rules


def _zone_blocks(zones_doc: dict) -> list[tuple[list[str], str, list[str]]]:
    from .paths import canonical

    out = []
    for name, z in (zones_doc.get("zones") or {}).items():
        cmds = list(z.get("blocked_commands") or [])
        if cmds:
            out.append(([str(canonical(p)) for p in z.get("paths") or []], name, cmds))
    return out


def load_policy(root: Path | None = None):
    import yaml  # deferred: keeps the no-policy path cheap

    from .paths import config_dir

    root = root or config_dir()
    try:
        safety = yaml.safe_load((root / "policies" / "safety.yaml").read_text(encoding="utf-8-sig")) or {}
        zones = yaml.safe_load((root / "policies" / "trust-zones.yaml").read_text(encoding="utf-8-sig")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise _PolicyError(f"cannot read policy: {type(exc).__name__}") from None
    rules = compile_rules(safety, root)
    blocks = _zone_blocks(zones) if safety.get("zone_command_blocks", True) else []
    return rules, blocks


def extract(payload: dict) -> tuple[bool, str, str] | None:
    """Return (is_antigravity, command, cwd) or None for an unrecognised shape."""
    if not isinstance(payload, dict):
        return None
    if "toolCall" in payload:
        tc = payload.get("toolCall") or {}
        if not isinstance(tc, dict):
            return None
        cmd, cwd = "", ""
        if tc.get("name") == "run_command":
            args = tc.get("args") or {}
            args = args if isinstance(args, dict) else {}
            cmd = str(args.get("CommandLine") or "")
            cwd = str(args.get("Cwd") or "")
        cwd = cwd or str(payload.get("cwd") or "")
        wp = payload.get("workspacePaths")
        if not cwd and isinstance(wp, list) and wp:
            cwd = str(wp[0])
        return True, cmd, cwd
    if "tool_name" in payload or "hook_event_name" in payload:
        cmd, cwd = "", str(payload.get("cwd") or "")
        if str(payload.get("tool_name") or "") in SHELL_TOOLS:
            ti = payload.get("tool_input") or {}
            if isinstance(ti, dict):
                raw = ti.get("command") if ti.get("command") is not None else ti.get("cmd")
                cmd = shlex.join(map(str, raw)) if isinstance(raw, list) else str(raw or "")
                cwd = str(ti.get("workdir") or cwd)
        return False, cmd, cwd
    return None


def _normalize_cwd(cwd: str) -> str:
    from .paths import IS_WINDOWS, canonical

    if IS_WINDOWS:
        m = re.match(r"^/([A-Za-z])(/.*|$)", cwd)
        if m and not Path(cwd).exists():
            converted = f"{m.group(1).upper()}:{m.group(2) or '/'}"
            if Path(f"{m.group(1).upper()}:/").exists():
                cwd = converted
    return str(canonical(cwd))


def decide(command: str, cwd: str, rules, blocks, *, powershell: bool = False) -> str | None:
    """Return a deny reason, or None to allow."""
    from .paths import config_dir

    return guards.decide(command, _normalize_cwd(cwd) if cwd else "", rules, blocks, home=_home(), powershell=powershell,
                         env={"AREI_HOME": str(config_dir())})


def decide_file(tool: str, tool_input: dict, cwd: str, rules) -> str | None:
    """``Read``/``Grep`` on a protected file, without a shell command in sight."""
    target = str(tool_input.get("file_path") or tool_input.get("notebook_path") or tool_input.get("path") or "")
    if not target:
        return None
    if target.startswith("~"):
        target = _home() + target[1:]
    path = guards.absolute(target, _normalize_cwd(cwd) if cwd else None)
    for r in rules:
        if r.check == "secret_read" and path and guards.secret_match(path, "", r, recursive=tool == "Grep"):
            return f"{r.description}: '{target}' holds a private credential"
    return None


def emit(is_agy: bool, reason: str | None, out=None) -> None:
    out = out or sys.stdout
    if is_agy:
        if reason:
            out.write(json.dumps({"decision": "deny", "reason": f"[AREI guard] {reason}"}) + "\n")
        else:
            out.write('{"decision": "allow"}\n')
        return
    if reason:
        out.write(
            json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": f"[AREI guard] {reason}",
                    }
                }
            )
            + "\n"
        )


def _file_call(is_agy: bool, payload: dict) -> tuple[str, dict | None]:
    """(tool name, input) when the call reads a file without going through a shell."""
    if is_agy:
        call = payload.get("toolCall")
        args = call.get("args") if isinstance(call, dict) and call.get("name") == "read_file" else None
        return "Read", ({"file_path": args.get("Path")} if isinstance(args, dict) else None)
    tool = str(payload.get("tool_name") or "")
    return tool, (payload.get("tool_input") if tool in FILE_TOOLS else None)


def run(raw: str, root: Path | None = None, err=None) -> tuple[bool, str | None]:
    """Evaluate a raw payload. Returns (is_antigravity, deny_reason)."""
    err = err or sys.stderr
    try:
        payload = json.loads(raw) if raw.strip() else None
    except ValueError:
        err.write("arei-safety-hook: payload is not JSON; allowing\n")
        return False, None
    parsed = extract(payload) if payload is not None else None
    if parsed is None:
        if payload is not None:
            err.write("arei-safety-hook: unrecognised payload shape; allowing\n")
        return bool(isinstance(payload, dict) and "toolCall" in payload), None
    is_agy, command, cwd = parsed
    tool, tool_input = _file_call(is_agy, payload)
    if not command and not isinstance(tool_input, dict):
        return is_agy, None
    try:
        rules, blocks = load_policy(root)
    except Exception as exc:  # noqa: BLE001 - a broken guard must not block all work
        err.write(f"arei-safety-hook: policy unavailable ({exc}); allowing\n")
        return is_agy, None
    if isinstance(tool_input, dict):
        return is_agy, decide_file(tool, tool_input, cwd, rules)
    return is_agy, decide(command, cwd, rules, blocks, powershell=tool == "PowerShell")


def _read_stdin_utf8() -> str:
    buf = getattr(sys.stdin, "buffer", None)
    if buf is not None:
        return buf.read().decode("utf-8", errors="replace")
    return sys.stdin.read()


def main() -> None:
    from .paths import configure_stdio

    configure_stdio()
    try:
        raw = _read_stdin_utf8()
        is_agy, reason = run(raw)
        emit(is_agy, reason)
        sys.stdout.flush()
    except Exception as exc:  # noqa: BLE001 - a broken guard must never stop all agent work
        with contextlib.suppress(OSError):
            sys.stderr.write(f"arei-safety-hook: internal error ({type(exc).__name__}); allowing\n")
            sys.stderr.flush()
    sys.exit(0)


if __name__ == "__main__":
    main()


__all__ = ["compile_rules", "decide", "decide_file", "emit", "extract", "load_policy", "run", "main"]
