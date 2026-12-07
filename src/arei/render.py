"""Render registry server specs into each client's native entry format.

Credential policy (see docs/security.md):

* ``home`` scope (user-level files under the home directory, outside any Git
  work tree, written owner-only): credential values are materialised. This is
  a documented local compatibility fallback; Claude Code and Antigravity GUI
  sessions do not reliably inherit shell environment variables.
* ``workspace`` scope (files inside a project directory): credential values
  are never written. Codex receives native environment references
  (``bearer_token_env_var``, ``env_http_headers``, ``env_vars``). Antigravity
  has no reference mechanism, so servers that *require* a credential are
  skipped there and optional credentials are dropped.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .config import template_vars
from .paths import expand_str

CLIENTS = ("claude", "codex", "antigravity")
_BEARER_RE = re.compile(r"^Bearer \$\{([A-Z][A-Z0-9_]*)\}$")
_EXACT_RE = re.compile(r"^\$\{([A-Z][A-Z0-9_]*)\}$")


@dataclass
class Rendered:
    name: str
    entry: dict | None
    reason: str | None = None  # why entry is None
    needs_env: list[str] = field(default_factory=list)  # client env vars required at runtime
    degraded: list[str] = field(default_factory=list)  # optional credentials not delivered

    @property
    def ok(self) -> bool:
        return self.entry is not None


def required_vars(spec: dict) -> list[str]:
    out: list[str] = []
    for fld in ("headers", "env"):
        for v in (spec.get(fld) or {}).values():
            out += template_vars(v)
    out += list(spec.get("enabled_when_secrets_present") or [])
    return list(dict.fromkeys(out))


def optional_vars(spec: dict) -> list[str]:
    out: list[str] = []
    for fld in ("optional_headers", "optional_env"):
        for v in (spec.get(fld) or {}).values():
            out += template_vars(v)
    return list(dict.fromkeys(out))


def credential_vars(spec: dict) -> list[str]:
    return list(dict.fromkeys(required_vars(spec) + optional_vars(spec)))


def _subst(value: str, secrets: dict[str, str]) -> tuple[str, list[str]]:
    missing: list[str] = []

    def sub(m: re.Match[str]) -> str:
        v = secrets.get(m.group(1))
        if not v:
            missing.append(m.group(1))
            return ""
        return v

    return re.sub(r"\$\{((?!HOME\}|AREI_HOME\})[A-Z][A-Z0-9_]*)\}", sub, value), missing


def _materialise(spec: dict, req_field: str, opt_field: str, secrets: dict[str, str]) -> tuple[dict[str, str], list[str], list[str]]:
    """Return (values, missing_required, dropped_optional)."""
    out: dict[str, str] = {}
    missing: list[str] = []
    dropped: list[str] = []
    for k, v in (spec.get(req_field) or {}).items():
        val, miss = _subst(expand_str(v), secrets)
        if miss:
            missing += miss
        out[k] = val
    for k, v in (spec.get(opt_field) or {}).items():
        val, miss = _subst(expand_str(v), secrets)
        if miss:
            dropped.append(k)
            continue
        out[k] = val
    return out, missing, dropped


def render(name: str, spec: dict, client: str, scope: str, secrets: dict[str, str], *, claude_profile: str | None = None,
           materialise: bool = False) -> Rendered:
    """Render one client entry.

    ``materialise`` (workspace scope only) writes credential values instead of
    references: the explicit ``workspace_credentials: local-file`` fallback.
    """
    if client not in CLIENTS:
        raise ValueError(client)
    gate = [v for v in spec.get("enabled_when_secrets_present") or [] if not secrets.get(v)]
    if (scope == "home" or materialise) and gate:
        return Rendered(name, None, f"missing credential {', '.join(gate)}")
    if scope == "workspace" and not materialise:
        return _render_workspace(name, spec, client, secrets)
    return _render_home(name, spec, client, secrets, claude_profile)


def _render_home(name: str, spec: dict, client: str, secrets: dict[str, str], claude_profile: str | None) -> Rendered:
    http = spec["transport"] == "http"
    if http:
        values, missing, dropped = _materialise(spec, "headers", "optional_headers", secrets)
    else:
        values, missing, dropped = _materialise(spec, "env", "optional_env", secrets)
    if missing:
        return Rendered(name, None, f"missing credential {', '.join(dict.fromkeys(missing))}")
    degraded = [f"optional credential for {k} not set" for k in dropped]
    url = spec.get("url")
    command = expand_str(spec["command"]) if not http else None
    args = [expand_str(a) for a in spec.get("args") or []]

    if client == "claude":
        if http:
            entry: dict = {"type": "http", "url": url}
            if values:
                entry["headers"] = values
        else:
            env = dict(values)
            overrides = ((spec.get("adapters") or {}).get("claude_profiles") or {}).get(claude_profile or "", {}).get("env_overrides")
            if overrides:
                env.update({k: expand_str(v) for k, v in overrides.items()})
            entry = {"type": "stdio", "command": command, "args": args, "env": env}
        return Rendered(name, entry, degraded=degraded)

    if client == "antigravity":
        if http:
            entry = {"disabled": False, "serverUrl": url}
            if values:
                entry["headers"] = values
        else:
            entry = {"args": args, "command": command, "disabled": False}
            if values:
                entry["env"] = values
        entry.update(_agy_adapter(spec))
        return Rendered(name, entry, degraded=degraded)

    # codex
    cx = dict((spec.get("adapters") or {}).get("codex") or {})
    if http:
        entry = {"url": url, **cx}
        if values:
            entry["http_headers"] = values
    else:
        entry = {"command": command}
        if args:
            entry["args"] = args
        if spec.get("codex_env_vars"):
            entry["env_vars"] = list(spec["codex_env_vars"])
        entry.update(cx)
        if values:
            entry["env"] = values
    return Rendered(name, entry, degraded=degraded)


def _agy_adapter(spec: dict) -> dict:
    a = (spec.get("adapters") or {}).get("antigravity") or {}
    return {k: list(v) for k, v in a.items()}


def _render_workspace(name: str, spec: dict, client: str, secrets: dict[str, str]) -> Rendered:
    # The vault is the credential source of truth for every scope: a server whose
    # required credential is not in the vault is skipped everywhere, not only
    # where values would be written.
    absent = [v for v in required_vars(spec) if not secrets.get(v)]
    if absent:
        return Rendered(name, None, f"missing credential {', '.join(absent)}")
    http = spec["transport"] == "http"
    req_field, opt_field = ("headers", "optional_headers") if http else ("env", "optional_env")
    static: dict[str, str] = {}
    needs: list[str] = []
    degraded: list[str] = []
    cx_refs: dict = {}

    def handle(k: str, v: str, required: bool) -> str | None:
        vars_ = template_vars(v)
        if not vars_:
            static[k] = expand_str(v)
            return None
        if client == "antigravity":
            if required:
                return f"{k} needs a credential and Antigravity workspace config has no secret-reference mechanism"
            degraded.append(f"optional credential for {k} not delivered (workspace scope)")
            return None
        # codex references
        if http:
            m = _BEARER_RE.match(v)
            if m and k.lower() == "authorization":
                if required:
                    cx_refs["bearer_token_env_var"] = m.group(1)
                    needs.append(m.group(1))
                else:  # an unset bearer_token_env_var is a startup error in Codex
                    degraded.append(f"optional bearer credential {m.group(1)} not delivered (workspace scope)")
                return None
            m = _EXACT_RE.match(v)
            if m:
                cx_refs.setdefault("env_http_headers", {})[k] = m.group(1)
                if required:
                    needs.append(m.group(1))
                return None
        else:
            m = _EXACT_RE.match(v)
            if m and m.group(1) == k:
                cx_refs.setdefault("env_vars", [])
                if k not in cx_refs["env_vars"]:
                    cx_refs["env_vars"].append(k)
                if required:
                    needs.append(k)
                return None
        if required:
            return f"{k} combines a credential with other text, which Codex cannot express as an environment reference"
        degraded.append(f"optional credential for {k} not delivered (workspace scope)")
        return None

    for k, v in (spec.get(req_field) or {}).items():
        why = handle(k, v, True)
        if why:
            return Rendered(name, None, why)
    for k, v in (spec.get(opt_field) or {}).items():
        handle(k, v, False)
    gate = list(spec.get("enabled_when_secrets_present") or [])
    if gate and client == "antigravity":
        return Rendered(name, None, "requires credentials that Antigravity workspace config cannot reference")
    for g in gate:
        if g not in needs and client == "codex" and not http:
            cx_refs.setdefault("env_vars", [])
            if g not in cx_refs["env_vars"]:
                cx_refs["env_vars"].append(g)
            needs.append(g)

    url = spec.get("url")
    command = expand_str(spec["command"]) if not http else None
    args = [expand_str(a) for a in spec.get("args") or []]
    if client == "antigravity":
        if http:
            entry: dict = {"disabled": False, "serverUrl": url}
            if static:
                entry["headers"] = static
        else:
            entry = {"args": args, "command": command, "disabled": False}
            if static:
                entry["env"] = static
        entry.update(_agy_adapter(spec))
        return Rendered(name, entry, degraded=degraded)
    if client == "claude":  # pragma: no cover - Claude overlays are home-scope
        raise ValueError("Claude project overlays are rendered in home scope")
    cx = dict((spec.get("adapters") or {}).get("codex") or {})
    if http:
        entry = {"url": url, **cx}
        if "bearer_token_env_var" in cx_refs:
            entry["bearer_token_env_var"] = cx_refs["bearer_token_env_var"]
        if static:
            entry["http_headers"] = static
        if cx_refs.get("env_http_headers"):
            entry["env_http_headers"] = cx_refs["env_http_headers"]
    else:
        entry = {"command": command}
        if args:
            entry["args"] = args
        env_vars = list(dict.fromkeys(list(spec.get("codex_env_vars") or []) + cx_refs.get("env_vars", [])))
        if env_vars:
            entry["env_vars"] = env_vars
        entry.update(cx)
        if static:
            entry["env"] = static
    return Rendered(name, entry, needs_env=list(dict.fromkeys(needs)), degraded=degraded)


def contains_secret(obj, secrets: dict[str, str]) -> bool:
    """True if any secret value (len >= 4) appears anywhere in ``obj``."""
    import json

    blob = json.dumps(obj, ensure_ascii=False)
    return any(len(v) >= 4 and v in blob for v in secrets.values())
