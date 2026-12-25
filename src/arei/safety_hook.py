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

Speed: a new process runs this before every shell command and file read of every
agent, so start-up time is what matters. The hook imports as little as possible
and keeps the parsed policy files as JSON in ``state/policy-cache.json``, which
is used only while both files are unchanged.

Output contract (unchanged since v2):
* Claude Code / Codex: empty stdout to allow; ``hookSpecificOutput`` JSON with
  ``permissionDecision: deny`` to deny. Exit status 0 in both cases.
* Antigravity: ``{"decision": "allow"}`` or ``{"decision": "deny", ...}``.
"""

from __future__ import annotations

import json
import os
import re
import sys

from . import guards, paths

TYPE_CHECKING = False
if TYPE_CHECKING:
    from pathlib import Path

SHELL_TOOLS = {"Bash", "PowerShell", "Monitor", "shell_command", "exec_command", "shell", "local_shell"}
FILE_TOOLS = {"Read", "Grep", "NotebookRead"}
CACHE_FILE = "policy-cache.json"
_CACHE_FORMAT = 1
_SETTLED_NS = 2_000_000_000  # younger files may change again within one timestamp tick


class _PolicyError(Exception):
    pass


def _home_regex() -> str:
    """Regex matching the real home directory in native and shell-translated forms."""
    raw = paths.home_str()
    if not paths.IS_WINDOWS:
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


def compile_rules(safety: dict, root: Path | str | None = None) -> list[guards.Rule]:
    """Load ``catastrophic_denies``. A rule has either ``check`` (structured, sees
    what a command does) or ``regex`` (matched against the raw text, quotes and
    all). ``${HOME}`` and ``${AREI_HOME}`` expand in both."""
    from .errors import ValidationError

    home = paths.home_str()
    arei_home = str(root or paths.config_dir_str())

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
    out = []
    for name, z in (zones_doc.get("zones") or {}).items():
        cmds = list(z.get("blocked_commands") or [])
        if cmds:
            out.append(([paths.canonical_str(p) for p in z.get("paths") or []], name, cmds))
    return out


def _stamp(path: str) -> list[int]:
    st = os.stat(path)
    return [st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino]


def _policy_documents(root: str) -> tuple[dict, dict]:
    """``safety.yaml`` and ``trust-zones.yaml``, parsed. Loading PyYAML and parsing
    them takes longer than everything else the hook does, so the result is cached."""
    files = [os.path.join(root, "policies", name) for name in ("safety.yaml", "trust-zones.yaml")]
    cache = os.path.join(root, "state", CACHE_FILE)
    try:
        # Taken before reading: an edit in between changes the stamp of the next call.
        stamp = [_CACHE_FORMAT, *map(_stamp, files)]
    except OSError as exc:
        raise _PolicyError(f"cannot read policy: {type(exc).__name__}") from None
    try:
        with open(cache, encoding="utf-8") as fh:
            saved = json.load(fh)
        if saved["stamp"] == stamp:
            return saved["safety"], saved["zones"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    import yaml

    docs = []
    try:
        for path in files:
            with open(path, encoding="utf-8-sig") as fh:
                docs.append(yaml.safe_load(fh) or {})
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise _PolicyError(f"cannot read policy: {type(exc).__name__}") from None
    _save_cache(cache, stamp, docs)
    return docs[0], docs[1]


def _save_cache(cache: str, stamp: list, docs: list[dict]) -> None:
    """Best effort: without a cache the hook is slower, not different."""
    import time

    if time.time_ns() - max(stamp[1][0], stamp[2][0]) < _SETTLED_NS:
        return
    tmp = f"{cache}.{os.getpid()}.tmp"
    try:
        text = json.dumps({"stamp": stamp, "safety": docs[0], "zones": docs[1]})
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, cache)
    except (OSError, TypeError, ValueError):  # no state directory, or a value JSON cannot hold
        try:
            os.unlink(tmp)
        except OSError:
            pass


def load_policy(root: Path | None = None):
    root = str(root or paths.config_dir_str())
    safety, zones = _policy_documents(root)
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
                if isinstance(raw, list):
                    import shlex

                    raw = shlex.join(map(str, raw))
                cmd = str(raw or "")
                cwd = str(ti.get("workdir") or cwd)
        return False, cmd, cwd
    return None


def _normalize_cwd(cwd: str) -> str:
    if paths.IS_WINDOWS:
        m = re.match(r"^/([A-Za-z])(/.*|$)", cwd)
        if m and not os.path.exists(cwd):
            converted = f"{m.group(1).upper()}:{m.group(2) or '/'}"
            if os.path.exists(f"{m.group(1).upper()}:/"):
                cwd = converted
    return paths.canonical_str(cwd)


def decide(command: str, cwd: str, rules, blocks, *, powershell: bool = False) -> str | None:
    """Return a deny reason, or None to allow."""
    return guards.decide(command, _normalize_cwd(cwd) if cwd else "", rules, blocks, home=paths.home_str(), powershell=powershell,
                         env={"AREI_HOME": paths.config_dir_str()})


def decide_file(tool: str, tool_input: dict, cwd: str, rules) -> str | None:
    """``Read``/``Grep`` on a protected file, without a shell command in sight."""
    target = str(tool_input.get("file_path") or tool_input.get("notebook_path") or tool_input.get("path") or "")
    if not target:
        return None
    if target.startswith("~"):
        target = paths.home_str() + target[1:]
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
    """The hook process. Never returns: exits with status 0 whatever happens."""
    paths.configure_stdio()
    try:
        raw = _read_stdin_utf8()
        is_agy, reason = run(raw)
        emit(is_agy, reason)
        sys.stdout.flush()
    except Exception as exc:  # noqa: BLE001 - a broken guard must never stop all agent work
        try:
            sys.stderr.write(f"arei-safety-hook: internal error ({type(exc).__name__}); allowing\n")
        except OSError:
            pass
    try:
        sys.stderr.flush()
    except OSError:
        pass
    os._exit(0)  # everything is flushed; tearing the interpreter down would only add latency


if __name__ == "__main__":
    main()


__all__ = ["compile_rules", "decide", "decide_file", "emit", "extract", "load_policy", "run", "main"]
