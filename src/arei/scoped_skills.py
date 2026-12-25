"""Profile-scoped skills: install a skill only in the projects that ask for it.

A skill named by a non-global profile (and not listed in ``custom_skills``,
which are mirrored everywhere) is *scoped*. ``arei apply`` links it into every
registered project that uses the profile: ``.claude/skills/<name>`` for Claude
Code and ``.agents/skills/<name>`` for Codex and Antigravity.

Scoping only works if the skill is not also installed globally, so its source
belongs in ``library_dir``, which no client reads. AREI reports a scoped skill
that is still global instead of pretending it is scoped.

Ownership: only symlinks recorded in ``state/skill-links.json``, still pointing
where AREI pointed them, are ever removed or changed. Real files, directories
and other people's links are reported and left alone.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .config import Config
from .fsutil import atomic_symlink, atomic_write, secure_mkdir
from .paths import canonical, contract_str, expand_path, is_within

DEFAULT_LIBRARY = "~/.agents/skill-library"
CLAUDE_SKILLS = (".claude", "skills")
AGENTS_SKILLS = (".agents", "skills")  # read by Codex and Antigravity


@dataclass(frozen=True)
class Link:
    target: str
    skill: str
    project: str


@dataclass
class Change:
    kind: str  # create | adopt | retarget | remove | forget | conflict
    path: Path
    link: Link
    detail: str = ""

    @property
    def material(self) -> bool:
        return self.kind in ("create", "retarget", "remove")


@dataclass
class LinkPlan:
    changes: list[Change] = field(default_factory=list)
    records: dict[str, Link] = field(default_factory=dict)  # ownership after a successful apply

    @property
    def writes(self) -> list[Change]:
        return [c for c in self.changes if c.material]


# --------------------------------------------------------------------------- what is scoped


def library_dir(cfg: Config) -> Path:
    return expand_path((cfg.skills or {}).get("library_dir") or DEFAULT_LIBRARY)


def global_skill_dirs(cfg: Config) -> list[Path]:
    """Folders whose skills every session of some client sees."""
    sk = cfg.skills or {}
    dirs = [expand_path(sk.get("canonical_dir") or "~/.agents/skills")]
    dirs += [expand_path(m) for m in sk.get("mirrors") or []]
    dirs += [c.settings.parent / "skills" for c in cfg.targets.claude]
    return list(dict.fromkeys(dirs))


def scoped_names(cfg: Config, profile: str) -> list[str]:
    """The skills that ``profile`` installs per project rather than everywhere."""
    everywhere = set(cfg.profiles[cfg.global_profile].skills)
    everywhere |= {s["name"] for s in (cfg.skills or {}).get("custom_skills") or []}
    if profile == cfg.global_profile:
        return []
    return [n for n in cfg.profiles[profile].skills if n not in everywhere]


def source_of(cfg: Config, name: str) -> tuple[Path | None, bool]:
    """(directory holding SKILL.md, whether a client already sees it everywhere)."""
    if not name or name in (".", "..") or "/" in name or "\\" in name:
        return None, False
    seen_globally = any((d / name / "SKILL.md").is_file() for d in global_skill_dirs(cfg))
    library = library_dir(cfg) / name
    if (library / "SKILL.md").is_file():
        return library, seen_globally
    for d in global_skill_dirs(cfg):
        if (d / name / "SKILL.md").is_file():
            return d / name, True
    return None, False


# --------------------------------------------------------------------------- planning


def _manifest_path(cfg: Config) -> Path:
    return cfg.state_dir / "skill-links.json"


def load_records(cfg: Config) -> dict[str, Link]:
    try:
        doc = json.loads(_manifest_path(cfg).read_text(encoding="utf-8"))
        return {p: Link(v["target"], v["skill"], v["project"]) for p, v in doc["links"].items()}
    except FileNotFoundError:
        return {}
    except (ValueError, KeyError, TypeError):
        from .errors import ValidationError

        raise ValidationError("state/skill-links.json is damaged",
                              hint="delete it; `arei apply` re-adopts links that are already correct") from None


def _save_records(cfg: Config, records: dict[str, Link]) -> None:
    secure_mkdir(cfg.state_dir)
    doc = {"schema_version": 1, "links": {p: vars(v) for p, v in sorted(records.items())}}
    atomic_write(_manifest_path(cfg), (json.dumps(doc, indent=2) + "\n").encode("utf-8"), mode=0o600)


def _points_to(path: Path, target: str) -> bool:
    try:
        return path.is_symlink() and os.path.normcase(os.readlink(path)).removeprefix("\\\\?\\") == os.path.normcase(target)
    except OSError:
        return False


def _leaks_globally(cfg: Config, path: Path) -> bool:
    """True if ``path`` sits (through symlinked parents) inside a global skills folder."""
    parent = canonical(path.parent)
    return any(is_within(parent, canonical(d)) for d in global_skill_dirs(cfg) if d.exists())


def plan_links(cfg: Config, desired: dict[Path, Link], frozen: set[str]) -> LinkPlan:
    managed = load_records(cfg)
    plan = LinkPlan()
    for path, link in sorted(desired.items()):
        key, old = str(path), managed.get(str(path))
        if _leaks_globally(cfg, path):
            plan.changes.append(Change("conflict", path, link, "the project's skills folder is a global one"))
        elif _points_to(path, link.target):
            plan.records[key] = link
            if old is None:
                plan.changes.append(Change("adopt", path, link))
        elif old and _points_to(path, old.target):
            plan.records[key] = link
            plan.changes.append(Change("retarget", path, link))
        elif path.is_symlink() or path.exists():
            plan.changes.append(Change("conflict", path, link, "something AREI does not own is already there"))
        else:
            plan.records[key] = link
            plan.changes.append(Change("create", path, link))
    wanted = {str(p) for p in desired}
    for key, link in sorted(managed.items()):
        if key in wanted:
            continue
        path = Path(key)
        if link.project in frozen:
            plan.records[key] = link
        elif _points_to(path, link.target):
            plan.changes.append(Change("remove", path, link))
        else:
            plan.changes.append(Change("forget", path, link, "changed or removed since AREI created it"))
    return plan


def describe(plan: LinkPlan) -> list[str]:
    symbol = {"create": "+", "retarget": "~", "remove": "-", "conflict": "!", "forget": "?"}
    lines = [f"    {symbol[c.kind]} skill {c.link.skill} @ {c.link.project}  ({contract_str(str(c.path))})"
             + (f"  {c.detail}" if c.detail else "") for c in plan.changes if c.kind in symbol]
    return ["project skills", *lines] if lines else []


# --------------------------------------------------------------------------- execution


def apply_links(cfg: Config, plan: LinkPlan, out=print) -> int:
    """Make the links match ``plan``. Safe to repeat after an interruption:
    ownership is recorded before anything is created."""
    before = load_records(cfg)
    if plan.writes:
        _save_records(cfg, {**before, **plan.records})
    done = 0
    failed: list[str] = []
    records = dict(plan.records)
    for c in plan.writes:
        try:
            if c.kind == "remove":
                if not _points_to(c.path, c.link.target):
                    continue
                c.path.unlink()
                for folder in (c.path.parent, c.path.parent.parent):
                    try:
                        folder.rmdir()  # only succeeds when empty
                    except OSError:
                        break
            else:
                c.path.parent.mkdir(parents=True, exist_ok=True)
                atomic_symlink(c.link.target, c.path)
            done += 1
        except OSError as exc:
            failed.append(f"{contract_str(str(c.path))}: {exc.strerror or type(exc).__name__}")
            if c.kind == "remove":
                records[str(c.path)] = c.link
            else:
                records.pop(str(c.path), None)
    if records != before:
        _save_records(cfg, records)
    for line in failed:
        out(f"  WARN: could not update skill link {line}")
    return done


__all__ = ["AGENTS_SKILLS", "CLAUDE_SKILLS", "Change", "Link", "LinkPlan", "apply_links", "describe", "library_dir",
           "load_records", "plan_links", "scoped_names", "source_of"]
