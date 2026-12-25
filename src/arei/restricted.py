"""Fail-closed launcher policy for restricted work.

A project is *restricted* when its trust zone is classified ``restricted`` or
one of its profiles sets ``restricted: true``. AREI then:

* configures no MCP servers for it (``arei apply`` removes any it owned), and
* refuses ``arei run`` unless an enforced isolation backend verifies.

The only backend is ``os-user``: restricted work must run under a dedicated
operating-system account, and the personal account's AREI configuration,
vault and age identity must be unreadable from it. Separation then comes
from OS file permissions, which hold whatever the agent does. Every check
that cannot be completed counts as a failure; nothing falls back to
unrestricted execution.

Process sandboxes (sandbox-exec, Landlock, AppContainer) are not used: agent
CLIs need broad network and file access, so a profile tight enough to matter
breaks them and one loose enough to work does not isolate. See
docs/restricted-work.md.
"""

from __future__ import annotations

import getpass
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .desired import compose
from .errors import UnsupportedError
from .paths import IS_WINDOWS, canonical, contract_str, expand_path, find_executable


@dataclass
class Verdict:
    restricted: bool
    zone: str
    project: str | None
    reasons: list[str]


def classify(cfg: Config, cwd: Path) -> Verdict:
    zone = cfg.session_zone(cwd)
    proj = cfg.session_project(cwd)
    reasons = []
    z = cfg.zones.get(zone)
    if z and z.restricted:
        reasons.append(f"zone '{zone}' is classified restricted")
    if proj:
        _, _, restricted = compose(cfg, list(proj.profiles), zone)
        if restricted and not (z and z.restricted):
            reasons.append(f"project '{proj.id}' uses a restricted profile")
    return Verdict(bool(reasons), zone, proj.id if proj else None, reasons)


def verify_isolation(cfg: Config, verdict: Verdict, *, current_user: str | None = None, readable=None) -> list[str]:
    """Return problems; empty means the backend verified."""
    readable = readable or (lambda p: os.access(p, os.R_OK))
    z = cfg.zones.get(verdict.zone)
    iso = (z.isolation if z else None) or {}
    if not iso:
        return ["no isolation backend is configured for this zone (zones.<name>.isolation)"]
    if iso.get("backend") != "os-user":
        return [f"unknown isolation backend {iso.get('backend')!r}"]
    if IS_WINDOWS:
        # os.access() ignores Windows ACLs, so unreadability cannot be verified here.
        return ["the os-user backend cannot verify file access control on Windows; restricted work is unsupported on this platform"]
    problems = []
    want = iso.get("user")
    if not want:
        problems.append("isolation.user is not set")
    try:
        me = current_user or getpass.getuser()
    except Exception:  # noqa: BLE001 - unknown identity is a failure, not a pass
        me = None
    if not me:
        problems.append("cannot determine the current OS account")
    elif want and me != want:
        problems.append(f"restricted work must run as OS account '{want}', not '{me}'")
    # The paths to protect belong to the *personal* account (its home, vault, age key, agent
    # state); this account's own configuration cannot name them, so they must be listed.
    protected = [expand_path(p) for p in iso.get("protected_paths") or []]
    if not protected:
        problems.append("isolation.protected_paths must list the personal account's sensitive paths (for example its home directory)")
    for p in protected:
        try:
            exists = p.exists()
        except OSError:
            exists = True  # cannot even stat: treat as present and check readability below
        if exists and readable(p):
            problems.append(f"{contract_str(str(p))} is readable from this account; the personal account's files must not be")
    return problems


def run(cfg: Config, argv: list[str], *, cwd: Path | None = None) -> int:
    if not argv:
        raise UnsupportedError("nothing to run", hint="usage: arei run -- <command> [args...]")
    here = canonical(cwd or Path.cwd())
    verdict = classify(cfg, here)
    env = dict(os.environ, AREI_ZONE=verdict.zone)
    if verdict.project:
        env["AREI_PROJECT"] = verdict.project
    if verdict.restricted:
        problems = verify_isolation(cfg, verdict)
        if problems:
            raise UnsupportedError(
                "restricted work cannot be launched: " + "; ".join(verdict.reasons) + ". Isolation check failed: " + "; ".join(problems),
                hint="restricted work needs a dedicated OS account (see docs/restricted-work.md); AREI will not fall back to unrestricted execution",
            )
        env["AREI_RESTRICTED"] = "1"
    if IS_WINDOWS:
        exe = find_executable(argv[0]) or argv[0]
        try:
            return subprocess.call([exe, *argv[1:]], env=env)
        except FileNotFoundError:
            raise UnsupportedError(f"command not found: {argv[0]}") from None
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        os.execvpe(argv[0], argv, env)  # noqa: S606 - argv is the user's own command, no shell
    except FileNotFoundError:
        raise UnsupportedError(f"command not found: {argv[0]}") from None
    return 0  # pragma: no cover
