"""Shared rules file and skill mirrors.

Both only ever *add* links. An existing regular file or directory at a
destination is reported as a conflict and left alone. On Windows, where
symlinks need Developer Mode or elevation, the rules file is written as a
managed copy instead and checked by content.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .fsutil import atomic_symlink, atomic_write
from .paths import IS_WINDOWS, canonical, contract_str, expand_path

COPY_MARKER = "<!-- managed copy of AREI rules/AGENTS.md; edit the original and run `arei rules link` -->\n"


@dataclass
class LinkState:
    dest: Path
    state: str  # ok | missing | stale-copy | conflict | broken
    detail: str = ""


def rules_targets(cfg: Config) -> list[Path]:
    out = [c.rules for c in cfg.targets.claude if c.rules]
    for t in (cfg.targets.codex, cfg.targets.antigravity):
        if t and t.rules:
            out.append(t.rules)
    seen: set[Path] = set()
    uniq: list[Path] = []
    for p in out:
        # Resolve parent symlinks / Windows drive casing without dereferencing
        # the leaf symlink itself (all linked rules point to the same AGENTS.md).
        ep = expand_path(p)
        key = canonical(ep.parent) / ep.name
        if key not in seen:
            seen.add(key)
            uniq.append(p)
    return uniq


def rules_source(cfg: Config) -> Path:
    return cfg.root / "rules" / "AGENTS.md"


def rules_status(cfg: Config) -> list[LinkState]:
    src = rules_source(cfg)
    out = []
    for dest in rules_targets(cfg):
        if not dest.parent.is_dir():
            continue  # client not installed
        if dest.is_symlink():
            if not dest.exists():
                out.append(LinkState(dest, "broken", "symlink target missing"))
            elif canonical(dest) == canonical(src):
                out.append(LinkState(dest, "ok"))
            else:
                out.append(LinkState(dest, "conflict", f"links to {contract_str(os.path.realpath(dest))}"))
        elif dest.exists():
            try:
                text = dest.read_text(encoding="utf-8")
            except OSError:
                text = ""
            if text.startswith(COPY_MARKER):
                same = src.exists() and text[len(COPY_MARKER):] == src.read_text(encoding="utf-8")
                out.append(LinkState(dest, "ok" if same else "stale-copy"))
            else:
                out.append(LinkState(dest, "conflict", "a regular file that AREI does not manage"))
        else:
            out.append(LinkState(dest, "missing"))
    return out


def rules_pending(cfg: Config) -> list[Path]:
    """Places `arei apply` links the rules file into. Anything already there, a
    dangling link included, is left to an explicit `arei rules link`."""
    if not rules_source(cfg).is_file():
        return []
    return [s.dest for s in rules_status(cfg) if s.state in ("missing", "stale-copy")]


def _link_rules(src: Path, dest: Path) -> None:
    if IS_WINDOWS:
        if dest.is_symlink():
            dest.unlink()
        atomic_write(dest, (COPY_MARKER + src.read_text(encoding="utf-8")).encode("utf-8"), mode=0o644)
    else:
        atomic_symlink(str(src), dest)


def link_pending_rules(cfg: Config) -> int:
    pending = rules_pending(cfg)
    for dest in pending:
        _link_rules(rules_source(cfg), dest)
    return len(pending)


def rules_link(cfg: Config, *, dry_run: bool = False) -> list[LinkState]:
    src = rules_source(cfg)
    if not src.exists():
        return [LinkState(src, "missing", "rules/AGENTS.md not found in the AREI config directory")]
    results = []
    for st in rules_status(cfg):
        if st.state in ("missing", "broken", "stale-copy"):
            if not dry_run:
                _link_rules(src, st.dest)
            results.append(LinkState(st.dest, "linked" if not dry_run else "would-link"))
        else:
            results.append(st)
    return results


# --------------------------------------------------------------------------- skills


def skills_status(cfg: Config) -> list[LinkState]:
    sk = cfg.skills or {}
    if not sk:
        return []
    canonical_dir = expand_path(sk.get("canonical_dir") or "~/.agents/skills")
    mirrors = [expand_path(m) for m in sk.get("mirrors") or []]
    out = []
    for s in sk.get("custom_skills") or []:
        name = s["name"]
        src = expand_path(s["source"]) if s.get("source") else canonical_dir / name
        if not src.exists():
            out.append(LinkState(src, "broken", f"skill '{name}': source missing"))
            continue
        for d in [canonical_dir, *mirrors]:
            dest = d / name
            if canonical(dest.parent) / dest.name == canonical(src.parent) / src.name:
                continue
            if dest.is_symlink() and not dest.exists():
                out.append(LinkState(dest, "broken", f"skill '{name}'"))
            elif dest.exists():
                same = canonical(dest) == canonical(src)
                out.append(LinkState(dest, "ok" if same else "conflict", f"skill '{name}'" + ("" if same else ": a different copy")))
            elif d.is_dir():
                out.append(LinkState(dest, "missing", f"skill '{name}'"))
    return out


def skills_sync(cfg: Config, *, dry_run: bool = False) -> list[LinkState]:
    sk = cfg.skills or {}
    by_name = {s["name"]: s for s in sk.get("custom_skills") or []}
    canonical_dir = expand_path(sk.get("canonical_dir") or "~/.agents/skills")
    out = []
    for st in skills_status(cfg):
        if st.state == "missing":
            name = st.dest.name
            spec = by_name.get(name, {})
            src = expand_path(spec["source"]) if spec.get("source") else canonical_dir / name
            if not dry_run:
                if IS_WINDOWS:
                    out.append(LinkState(st.dest, "missing", "symlinks unavailable on Windows; copy the skill manually"))
                    continue
                atomic_symlink(str(src), st.dest)
            out.append(LinkState(st.dest, "linked" if not dry_run else "would-link", st.detail))
        else:
            out.append(st)
    return out
