"""Platform-aware location and executable discovery.

The *real* home is used rather than ``$HOME`` because secondary agent
launchers (for example a wrapper that runs an agent with ``HOME`` pointing at a
mirror directory) must not redirect AREI to a different configuration. Tests
and alternative layouts set ``AREI_REAL_HOME`` explicitly instead of patching
interpreter internals.

The accident-guard hook imports this module in a fresh interpreter before every
tool call. Modules that take milliseconds to load (``pathlib``, ``shutil``,
``subprocess``) are therefore imported where they are used, and the ``*_str``
functions give the hook plain strings.
"""

from __future__ import annotations

import os
import re
import sys

TYPE_CHECKING = False
if TYPE_CHECKING:
    from pathlib import Path, PurePath

IS_WINDOWS = os.name == "nt"
IS_MACOS = sys.platform == "darwin"


def configure_stdio() -> None:
    """Force UTF-8 on real standard streams so Windows codepages never crash or mojibake I/O."""
    for name in ("stdin", "stdout", "stderr"):
        stream = getattr(sys, name, None)
        reconf = getattr(stream, "reconfigure", None)
        if reconf is not None:
            try:
                reconf(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def home_str() -> str:
    override = os.environ.get("AREI_REAL_HOME")
    if override:
        return os.path.normpath(override)
    if not IS_WINDOWS:
        try:
            import pwd

            return pwd.getpwuid(os.getuid()).pw_dir
        except (ImportError, KeyError):
            pass
    return os.path.expanduser("~")


def real_home() -> Path:
    from pathlib import Path

    return Path(home_str())


def config_dir_str() -> str:
    override = os.environ.get("AREI_HOME")
    return os.path.normpath(override) if override else os.path.join(home_str(), ".arei")


def config_dir() -> Path:
    from pathlib import Path

    return Path(config_dir_str())


def platform_id() -> str:
    """Return ``macos``, ``linux``, ``wsl`` or ``windows``."""
    if IS_WINDOWS:
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if os.environ.get("WSL_DISTRO_NAME"):
        return "wsl"
    try:
        with open("/proc/sys/kernel/osrelease", encoding="utf-8") as fh:
            release = fh.read().lower()
    except OSError:
        release = ""
    return "wsl" if "microsoft" in release else "linux"


def expand_str(value: str) -> str:
    """Expand ``~``/``~/`` prefixes and ``${HOME}``/``${AREI_HOME}`` tokens.

    Other ``${VAR}`` tokens are left untouched: they are credential
    references resolved by the renderer, never by path expansion.
    """
    if value == "~":
        return home_str()
    if value.startswith(("~/", "~\\")):
        value = home_str() + value[1:]
    if "${HOME}" in value:
        value = value.replace("${HOME}", home_str())
    return value.replace("${AREI_HOME}", config_dir_str()) if "${AREI_HOME}" in value else value


def expand_path(value: str | os.PathLike[str]) -> Path:
    from pathlib import Path

    return Path(expand_str(os.fspath(value)))


def contract_str(value: str) -> str:
    """Inverse of :func:`expand_str` for display and portable output."""
    home = str(real_home())
    if value == home:
        return "~"
    for sep in ("/", "\\"):
        if value.startswith(home + sep):
            return "~" + value[len(home):]
    if IS_WINDOWS:
        home_norm = home.replace("\\", "/").rstrip("/")
        val_norm = value.replace("\\", "/")
        if val_norm.lower() == home_norm.lower():
            return "~"
        if val_norm.lower().startswith(home_norm.lower() + "/"):
            return "~" + value[len(home_norm):]
    return value


def canonical_str(path: str | os.PathLike[str]) -> str:
    """Absolute, symlink-resolved path (does not require existence)."""
    resolved = os.path.realpath(os.path.abspath(expand_str(os.fspath(path))))
    if IS_WINDOWS and len(resolved) >= 2 and resolved[1] == ":":
        resolved = resolved[0].upper() + resolved[1:]
    return resolved


def canonical(path: str | os.PathLike[str]) -> Path:
    from pathlib import Path

    return Path(canonical_str(path))


def path_key(path: str | os.PathLike[str]) -> str:
    """Case- and separator-normalised lookup key on Windows; exact string on POSIX."""
    s = os.fspath(path)
    return os.path.normcase(os.path.normpath(s)) if IS_WINDOWS else s


def is_within(child: Path, parent: Path) -> bool:
    child_c, parent_c = canonical(child), canonical(parent)
    if IS_WINDOWS:
        a, b = str(child_c).lower(), str(parent_c).lower()
        return a == b or a.startswith(b.rstrip("\\") + "\\")
    return child_c == parent_c or parent_c in child_c.parents


def find_executable(name: str) -> str | None:
    """Locate ``name`` on PATH plus the conventional user bin directory."""
    import shutil

    if os.path.isabs(name) or os.sep in name or (os.altsep and os.altsep in name):
        candidate = expand_str(name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
        return shutil.which(candidate)
    found = shutil.which(name)
    if found:
        return found
    extra = os.pathsep.join(
        str(p) for p in (real_home() / ".local" / "bin", real_home() / ".cargo" / "bin") if p.is_dir()
    )
    return shutil.which(name, path=extra) if extra else None


_WINDOWS_LAUNCHER_SUFFIXES = (".exe", ".cmd", ".bat")
# Patterns stay strings: compiling them on import would cost every hook call.
_SAFE_UNQUOTED = r"[A-Za-z0-9_./:-]+"
_WINDOWS_BACKSLASH_PATH = r"(?:[A-Za-z]:\\|\\\\)"
_UNQUOTED_POSIX_META = r"""['"()&;|<>$`*?\[\]!#{}]"""


def _strip_exe_suffix(base: str) -> str:
    if base.lower().endswith(_WINDOWS_LAUNCHER_SUFFIXES):
        return base.rsplit(".", 1)[0]
    return base


def _looks_like_unquoted_space_path(c: str) -> bool:
    if re.search(r"\\\s", c):
        return False
    first = c.split()[0]
    rest = c[len(first):].lstrip()
    if not rest or rest.startswith(("-", "/", "~")) or re.match(r"^[A-Za-z]:[\\/]", rest):
        return False
    if "/" not in rest and "\\" not in rest:
        return False
    if first.lower().endswith(_WINDOWS_LAUNCHER_SUFFIXES):
        return False
    return first.startswith("/") or bool(re.match(r"^[A-Za-z]:/", first))


def _name_matches(candidate_path: str, name: str) -> bool:
    if not candidate_path:
        return False
    base = _strip_exe_suffix(re.split(r"[\\/]", candidate_path)[-1])
    return base.lower() == name.lower() if IS_WINDOWS else base == name


def command_executable(command: str) -> str:
    """The executable a hook ``command`` names: its first shell word, or its leading quoted string.

    Also handles POSIX backslash-escaped spaces (``/home/you/my\\ tools/x``) and
    unquoted paths containing spaces when there are no trailing option flags.
    """
    c = command.strip()
    if not c:
        return ""
    if c[0] == "'":
        end = c.find("'", 1)
        return c[1:end] if end > 0 else c[1:]
    if c[0] == '"':
        i = 1
        out: list[str] = []
        while i < len(c):
            ch = c[i]
            if ch == "\\" and i + 1 < len(c) and c[i + 1] in ('"', "$", "`", "\\"):
                out.append(c[i + 1])
                i += 2
                continue
            if ch == '"':
                break
            out.append(ch)
            i += 1
        return "".join(out)
    # Unquoted Windows backslash path (possibly containing spaces, without option flags)
    if re.match(_WINDOWS_BACKSLASH_PATH, c):
        parts = re.split(r"\s+(?=-)", c, maxsplit=1)
        return parts[0].strip()
    # Unquoted POSIX path with backslash-escaped spaces
    if re.search(r"\\\s", c):
        out = []
        i = 0
        while i < len(c):
            if c[i] == "\\" and i + 1 < len(c):
                out.append(c[i + 1])
                i += 2
            elif c[i].isspace():
                break
            else:
                out.append(c[i])
                i += 1
        return "".join(out)
    # Unquoted forward-slash path that accidentally contains spaces (no option flags)
    if _looks_like_unquoted_space_path(c):
        return re.split(r"\s+(?=-)", c, maxsplit=1)[0].strip()
    return c.split()[0]


def runs_executable(command: str, name: str) -> bool:
    """True if a hook ``command`` runs the executable ``name``.

    Compares the last path component of the command's executable, ignoring
    surrounding quotes, trailing arguments and a Windows launcher suffix
    (uv installs ``name.exe`` there), so the same hook entry is recognised on
    every platform. Case-insensitive on Windows.
    """
    exe = command_executable(command)
    if _name_matches(exe, name):
        return True
    c = command.strip()
    if c and c[0] not in ('"', "'") and _name_matches(c, name):
        return True
    return False


def hook_command(executable: PurePath) -> str:
    """Render an executable path as a hook ``command`` that every client shell runs.

    Clients hand hook commands to a shell, and on Windows Claude Code's shell is
    Git Bash, where an unquoted backslash is an escape character:
    ``C:\\Users\\you\\x.exe`` reaches it as ``C:Usersyoux.exe`` and fails with exit
    127. Forward slashes are accepted by bash, PowerShell, cmd.exe and
    ``CreateProcess`` alike. Paths containing whitespace or shell metacharacters
    are double-quoted with POSIX-safe escaping.
    """
    s = executable.as_posix()
    if re.fullmatch(_SAFE_UNQUOTED, s):
        return s
    escaped = s.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")
    return f'"{escaped}"'


def is_unquoted_windows_backslash_path(command: str) -> bool:
    """True if ``command`` starts with an unquoted backslash Windows path."""
    return bool(re.match(_WINDOWS_BACKSLASH_PATH, command.strip()))


def mangled_by_posix_shell(command: str) -> bool:
    """True if a POSIX shell (``/bin/sh`` or Git Bash on Windows) cannot run ``command`` as written.

    Detects unquoted backslash Windows paths (``C:\\Users\\you\\...``), unquoted paths
    with spaces (``C:/Users/you/my tools/x.exe`` or ``/Users/you/my tools/x``),
    and unquoted shell metacharacters inside the executable path. Properly quoted
    paths, plain forward-slash paths, POSIX backslash-escaped paths such as
    ``/home/you/my\\ tools/x``, and commands with arguments are unaffected.
    """
    c = command.strip()
    if not c:
        return False
    if is_unquoted_windows_backslash_path(c):
        return True
    if c[0] in ('"', "'"):
        return False
    if _looks_like_unquoted_space_path(c):
        return True
    exe_token = re.split(r"(?<!\\)\s+", c, maxsplit=1)[0]
    if re.search(_UNQUOTED_POSIX_META, exe_token):
        return True
    return False


def _bash_under(root: Path) -> str | None:
    for rel in (("bin", "bash.exe"), ("usr", "bin", "bash.exe")):
        cand = root.joinpath(*rel)
        if cand.is_file():
            return str(cand)
    return None


def git_bash() -> str | None:
    """Git Bash on Windows, located the way Claude Code locates it for hooks.

    ``CLAUDE_CODE_GIT_BASH_PATH`` wins; otherwise ``bin\\bash.exe`` (or
    ``usr\\bin\\bash.exe``) of the Git installation providing ``git`` on PATH
    (including Scoop/Chocolatey shims via ``git --exec-path``), falling back to
    standard Windows Git install locations. A bare ``bash`` from PATH is not
    used: on Windows it is often the WSL launcher, a different environment.
    """
    import shutil
    import subprocess
    from pathlib import Path

    override = (os.environ.get("CLAUDE_CODE_GIT_BASH_PATH") or "").strip().strip('"')
    if override and os.path.isfile(override):
        return override
    git = shutil.which("git")
    if git:
        exe = Path(git).resolve()
        # git.exe lives in <Git>\cmd, <Git>\bin or <Git>\mingw64\bin.
        for root in (exe.parent.parent, exe.parent.parent.parent):
            found = _bash_under(root)
            if found:
                return found
        # Scoop / Chocolatey shims don't live inside <Git>; ask git itself.
        try:
            proc = subprocess.run(
                [git, "--exec-path"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5, check=False
            )
            if proc.returncode == 0 and proc.stdout.strip():
                p = Path(proc.stdout.strip())
                for parent in p.parents:
                    found = _bash_under(parent)
                    if found:
                        return found
        except (OSError, subprocess.TimeoutExpired):
            pass
    # Standard Git for Windows installation locations.
    candidates: list[Path] = []
    for env_var in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env_var)
        if base:
            candidates.append(Path(base) / "Git")
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        candidates.append(Path(local_app) / "Programs" / "Git")
    candidates.append(real_home() / "scoop" / "apps" / "git" / "current")
    for root in candidates:
        found = _bash_under(root)
        if found:
            return found
    return None
