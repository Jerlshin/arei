"""Platform-aware location and executable discovery.

The *real* home is used rather than ``$HOME`` because secondary agent
launchers (for example a wrapper that runs an agent with ``HOME`` pointing at a
mirror directory) must not redirect AREI to a different configuration. Tests
and alternative layouts set ``AREI_REAL_HOME`` explicitly instead of patching
interpreter internals.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
from pathlib import Path

IS_WINDOWS = os.name == "nt"

_PLACEHOLDER_RE = re.compile(r"\$\{(HOME|AREI_HOME)\}")


def real_home() -> Path:
    override = os.environ.get("AREI_REAL_HOME")
    if override:
        return Path(override)
    if not IS_WINDOWS:
        try:
            import pwd

            return Path(pwd.getpwuid(os.getuid()).pw_dir)
        except (ImportError, KeyError):
            pass
    return Path.home()


def config_dir() -> Path:
    override = os.environ.get("AREI_HOME")
    return Path(override) if override else real_home() / ".arei"


def platform_id() -> str:
    """Return ``macos``, ``linux``, ``wsl`` or ``windows``."""
    if IS_WINDOWS:
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if os.environ.get("WSL_DISTRO_NAME"):
        return "wsl"
    try:
        release = Path("/proc/sys/kernel/osrelease").read_text(encoding="utf-8").lower()
    except OSError:
        release = ""
    return "wsl" if "microsoft" in release else "linux"


def expand_str(value: str) -> str:
    """Expand ``~``/``~/`` prefixes and ``${HOME}``/``${AREI_HOME}`` tokens.

    Other ``${VAR}`` tokens are left untouched: they are credential
    references resolved by the renderer, never by path expansion.
    """
    home = str(real_home())
    if value == "~":
        value = home
    elif value.startswith("~/") or value.startswith("~\\"):
        value = home + value[1:]

    def _sub(match: re.Match[str]) -> str:
        return home if match.group(1) == "HOME" else str(config_dir())

    return _PLACEHOLDER_RE.sub(_sub, value)


def expand_path(value: str | os.PathLike[str]) -> Path:
    return Path(expand_str(os.fspath(value)))


def contract_str(value: str) -> str:
    """Inverse of :func:`expand_str` for display and portable output."""
    home = str(real_home())
    if value == home:
        return "~"
    for sep in ("/", "\\"):
        if value.startswith(home + sep):
            return "~" + value[len(home):]
    return value


def canonical(path: str | os.PathLike[str]) -> Path:
    """Absolute, symlink-resolved path (does not require existence)."""
    return Path(os.path.realpath(os.path.abspath(expand_path(path))))


def is_within(child: Path, parent: Path) -> bool:
    child_c, parent_c = canonical(child), canonical(parent)
    if IS_WINDOWS:
        a, b = str(child_c).lower(), str(parent_c).lower()
        return a == b or a.startswith(b.rstrip("\\") + "\\")
    return child_c == parent_c or parent_c in child_c.parents


def find_executable(name: str) -> str | None:
    """Locate ``name`` on PATH plus the conventional user bin directory."""
    if os.path.isabs(name) or os.sep in name or (os.altsep and os.altsep in name):
        candidate = expand_str(name)
        return candidate if os.path.isfile(candidate) and os.access(candidate, os.X_OK) else None
    found = shutil.which(name)
    if found:
        return found
    extra = os.pathsep.join(
        str(p) for p in (real_home() / ".local" / "bin", real_home() / ".cargo" / "bin") if p.is_dir()
    )
    return shutil.which(name, path=extra) if extra else None


_WINDOWS_LAUNCHER_SUFFIXES = (".exe", ".cmd", ".bat")


def runs_executable(command: str, name: str) -> bool:
    """True if a hook ``command`` runs the executable ``name``.

    Compares the last path component, ignoring surrounding quotes and a
    Windows launcher suffix (uv installs ``name.exe`` there), so the same
    hook entry is recognised on every platform. Case-insensitive on Windows.
    """
    c = command.strip()
    if len(c) >= 2 and c[0] == c[-1] and c[0] in "\"'":
        c = c[1:-1]
    base = re.split(r"[\\/]", c)[-1]
    if base.lower().endswith(_WINDOWS_LAUNCHER_SUFFIXES):
        base = base.rsplit(".", 1)[0]
    return base.lower() == name.lower() if IS_WINDOWS else base == name
