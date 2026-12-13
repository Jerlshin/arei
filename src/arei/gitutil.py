"""Minimal Git queries used for project identity and worktree handling."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .paths import canonical, find_executable


@dataclass(frozen=True)
class RepoInfo:
    toplevel: Path  # root of the work tree containing the query path
    common_dir: Path  # shared .git directory (same for all linked worktrees)
    main_root: Path  # root of the main work tree
    worktrees: tuple[Path, ...]  # all non-bare work tree roots, main first


def _git(args: list[str], cwd: Path) -> str | None:
    git = find_executable("git")
    if not git:
        return None
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    try:
        proc = subprocess.run([git, *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=10, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout if proc.returncode == 0 else None


@lru_cache(maxsize=256)
def repo_info(path: Path) -> RepoInfo | None:
    path = canonical(path)
    if not path.is_dir():
        return None
    out = _git(["rev-parse", "--show-toplevel", "--git-common-dir"], path)
    if not out:
        return None
    lines = out.splitlines()
    if len(lines) < 2:
        return None
    top = canonical(lines[0])
    common = Path(lines[1])
    common = canonical(common if common.is_absolute() else path / common)
    roots: list[Path] = []
    wt = _git(["worktree", "list", "--porcelain"], path) or ""
    cur: dict[str, str] = {}
    for line in wt.splitlines() + [""]:
        if not line.strip():
            if cur.get("worktree") and "bare" not in cur and "prunable" not in cur:
                roots.append(canonical(cur["worktree"]))
            cur = {}
            continue
        key, _, val = line.partition(" ")
        cur[key] = val or "1"
    main = roots[0] if roots else (common.parent if common.name == ".git" else top)
    if top not in roots:
        roots.append(top)
    existing = tuple(r for r in dict.fromkeys(roots) if r.is_dir())
    return RepoInfo(top, common, main, existing)


def is_tracked(root: Path, rel: str) -> bool:
    out = _git(["ls-files", "--error-unmatch", "--", rel], root)
    return out is not None


def is_ignored(root: Path, rel: str) -> bool:
    """True if Git ignores ``rel`` (via .gitignore, info/exclude or core.excludesFile)."""
    git = find_executable("git")
    if not git:
        return False
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    try:
        proc = subprocess.run([git, "check-ignore", "-q", "--", rel], cwd=root, capture_output=True, timeout=10, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def clear_cache() -> None:
    repo_info.cache_clear()
