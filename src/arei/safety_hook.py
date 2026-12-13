"""AREI accident guard: a PreToolUse hook for Claude Code, Codex and Antigravity.

What it is: a fast pattern check on shell commands that an agent is about to
run. It denies a short list of catastrophic or clearly out-of-policy commands
(recursive deletion of / or the home directory, force-pushing main, printing
private keys, personal compute from a guarded zone).

What it is NOT: a security boundary. It sees one command string, cannot follow
scripts, aliases, encodings, interpreters or network calls made by other tools,
and runs with the same privileges as the agent. Rules come from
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
import sys
from pathlib import Path

SHELL_TOOLS = {"Bash", "PowerShell", "shell_command", "exec_command", "shell", "local_shell"}
_COMMAND_PREFIX = r"(?:^|[;&|(`]\s*|\$\(\s*|\b(?:sudo|env|exec|nohup|time|xargs)\s+)"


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


def compile_rules(safety: dict) -> list[tuple[str, re.Pattern[str], str]]:
    """Compile ``catastrophic_denies``. ``${HOME}`` expands to the escaped real home."""
    from .errors import ValidationError

    home = _home_regex()
    rules = []
    for i, rule in enumerate(safety.get("catastrophic_denies") or []):
        rid = str(rule.get("id", f"rule-{i}"))
        pattern = str(rule.get("regex", "")).replace("${HOME}", home)
        try:
            rules.append((rid, re.compile(pattern), str(rule.get("description") or rid)))
        except re.error as exc:
            raise ValidationError(f"policies/safety.yaml: catastrophic_denies[{i}] ({rid}): invalid regex: {exc.msg}") from None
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
    rules = compile_rules(safety)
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
        cmd = ""
        if tc.get("name") == "run_command":
            cmd = str((tc.get("args") or {}).get("CommandLine") or "")
        cwd = str(payload.get("cwd") or "")
        wp = payload.get("workspacePaths")
        if not cwd and isinstance(wp, list) and wp:
            cwd = str(wp[0])
        return True, cmd, cwd
    if "tool_name" in payload or "hook_event_name" in payload:
        cmd = ""
        if str(payload.get("tool_name") or "") in SHELL_TOOLS:
            ti = payload.get("tool_input") or {}
            if isinstance(ti, dict):
                raw = ti.get("command") if ti.get("command") is not None else ti.get("cmd")
                cmd = " ".join(map(str, raw)) if isinstance(raw, list) else str(raw or "")
        return False, cmd, str(payload.get("cwd") or "")
    return None


def _normalize_cwd(cwd: str) -> Path:
    from .paths import IS_WINDOWS, canonical

    if IS_WINDOWS:
        m = re.match(r"^/([A-Za-z])(/.*|$)", cwd)
        if m and not Path(cwd).exists():
            converted = f"{m.group(1).upper()}:{m.group(2) or '/'}"
            if Path(f"{m.group(1).upper()}:/").exists():
                cwd = converted
    return canonical(cwd)


def decide(command: str, cwd: str, rules, blocks) -> str | None:
    """Return a deny reason, or None to allow."""
    for _rid, rx, msg in rules:
        if rx.search(command):
            return msg
    if cwd and blocks:
        from .paths import IS_WINDOWS, is_within

        here = _normalize_cwd(cwd)
        best: tuple[int, str, list[str]] | None = None
        for prefixes, zone, cmds in blocks:
            for prefix in prefixes:
                if is_within(here, Path(prefix)) and (best is None or len(prefix) > best[0]):
                    best = (len(prefix), zone, cmds)
        if best:
            names = "|".join(re.escape(c) for c in best[2])
            ext = r"(?:\.(?:exe|cmd|bat|ps1))?" if IS_WINDOWS else ""
            flags = re.IGNORECASE if IS_WINDOWS else 0
            pat = _COMMAND_PREFIX + r"""["']?(?:\S*[\\/])?(?:""" + names + r")" + ext + r"""["']?(?:\s|$|;|&|\|)"""
            if re.search(pat, command, flags):
                return f"'{'/'.join(best[2])}' is blocked inside the '{best[1]}' zone (accident guard, not isolation)."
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
    if not command:
        return is_agy, None
    try:
        rules, blocks = load_policy(root)
    except Exception as exc:  # noqa: BLE001 - a broken guard must not block all work
        err.write(f"arei-safety-hook: policy unavailable ({exc}); allowing\n")
        return is_agy, None
    return is_agy, decide(command, cwd, rules, blocks)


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


__all__ = ["compile_rules", "decide", "emit", "extract", "load_policy", "run", "main"]
