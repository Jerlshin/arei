"""arei-memory: zone-scoped search over agent memories and handoff notes.

Sources (read-only; native files are never moved or edited):
  * Claude Code project memories: ``<claude projects dir>/<slug>/memory/*.md``
  * AREI global notes: ``<config>/memory/global/*.md``
  * Repository continuity files at the current project root:
    ``.arei/HANDOFF.md`` and ``.claude/RESUME.md``

Zone of a memory hub, in order of authority:
  1. the registered project (``projects.yaml``) whose path slug equals the hub
     name;
  2. the longest trust-zone path whose slug prefixes the hub name;
  3. ``unclassified``.

Visibility comes from the zone of the *real* working directory.
``--cwd`` can only narrow it (the requested zone must already be visible).
Each zone has its own FTS5 index file, and only visible zones are indexed or
opened, so one query never co-locates bodies from zones it cannot see.

This is an application-level filter for convenience and accident
prevention. Every file remains readable by any process running as the same
OS user; see docs/security.md.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import os
import re
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from .config import UNCLASSIFIED, Config, load_config
from .errors import AccessDenied, AreiError, ValidationError
from .fsutil import FileLock, secure_mkdir
from .gitutil import repo_info
from .paths import IS_WINDOWS, canonical, configure_stdio, contract_str, find_executable, is_within, real_home

SENSITIVE_NAME_RE = re.compile(r"(api[-_]?key|secret|token|credential|password|private[-_]?key)", re.IGNORECASE)
CONTINUITY_FILES = (".arei/HANDOFF.md", ".claude/RESUME.md")


def slug(path: Path | str) -> str:
    """Claude Code's project directory naming: every non-alphanumeric char -> '-'."""
    return re.sub(r"[^A-Za-z0-9]", "-", str(path))


@dataclass(frozen=True)
class Hub:
    name: str
    zone: str
    dir: Path
    project: str | None
    kind: str  # claude | arei-global | repo

    def files(self) -> list[Path]:
        if self.kind == "repo":
            return [self.dir / rel for rel in CONTINUITY_FILES if (self.dir / rel).is_file()]
        try:
            return sorted(f for f in self.dir.iterdir() if f.is_file() and f.suffix == ".md")
        except OSError:
            return []


class Memory:
    def __init__(self, cfg: Config, cwd: Path | None = None, requested_cwd: str | None = None):
        self.cfg = cfg
        self.real_cwd = canonical(cwd or Path.cwd())
        self.real_zone = cfg.zone_for(self.real_cwd)
        self.visible = self._visible_for(self.real_cwd, self.real_zone)
        self.cwd, self.zone = self.real_cwd, self.real_zone
        if requested_cwd:
            target = canonical(requested_cwd)
            tz = cfg.zone_for(target)
            if tz not in self.visible:
                raise AccessDenied(
                    f"--cwd cannot widen visibility: zone '{tz}' is not visible from the current zone '{self.real_zone}'"
                )
            self.cwd, self.zone = target, tz
            self.visible = self.visible & self._visible_for(target, tz)
        self.index_dir = cfg.root / "memory" / "index"

    def _visible_for(self, path: Path, zone: str) -> frozenset[str]:
        z = self.cfg.zones.get(zone)
        vis = set(z.memory_visibility if z else {zone}) | {zone}
        if canonical(path) == canonical(real_home()) and self.cfg.home_memory_visibility:
            vis |= set(self.cfg.home_memory_visibility)
        return frozenset(vis)

    # ------------------------------------------------------------- hubs
    def classify(self, hub_name: str) -> tuple[str, str | None]:
        key = hub_name.lower() if IS_WINDOWS else hub_name
        for p in self.cfg.projects:
            ps = slug(p.path)
            if (ps.lower() if IS_WINDOWS else ps) == key:
                return self.cfg.zone_for(p.path), p.id
        best, best_len = UNCLASSIFIED, -1
        for zone in self.cfg.zones.values():
            for prefix in zone.paths:
                s = slug(prefix)
                sk = s.lower() if IS_WINDOWS else s
                if (key == sk or key.startswith(sk + "-")) and len(s) > best_len:
                    best, best_len = zone.name, len(s)
        return best, None

    def project_root(self) -> Path:
        info = repo_info(self.cwd)
        if info:
            return info.toplevel
        proj = self.cfg.project_for(self.cwd)
        return proj.path if proj else self.cwd

    def hubs(self, *, include_invisible: bool = False) -> list[Hub]:
        out: list[Hub] = []
        if self.cfg.memory_global_dir.is_dir():
            out.append(Hub("arei-global", self.cfg.default_zone, self.cfg.memory_global_dir, None, "arei-global"))
        seen: set[Path] = set()
        for d in self.cfg.memory_claude_dirs:
            cd = canonical(d)
            if cd in seen or not cd.is_dir():
                continue
            seen.add(cd)
            for mem in sorted(cd.glob("*/memory")):
                if not mem.is_dir() or not any(f.suffix == ".md" for f in mem.iterdir() if f.is_file()):
                    continue
                zone, pid = self.classify(mem.parent.name)
                out.append(Hub(mem.parent.name, zone, mem, pid, "claude"))
        root = self.project_root()
        if any((root / rel).is_file() for rel in CONTINUITY_FILES):
            proj = self.cfg.project_for(root)
            out.append(Hub(f"repo:{proj.id if proj else root.name}", self.cfg.zone_for(root), root, proj.id if proj else None, "repo"))
        return out if include_invisible else [h for h in out if h.zone in self.visible]

    # ------------------------------------------------------------- index
    def _db(self, zone: str) -> sqlite3.Connection:
        secure_mkdir(self.index_dir)
        path = self.index_dir / f"{zone}.sqlite"
        new = not path.exists()
        if new:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
            os.close(fd)
        conn = sqlite3.connect(str(path), timeout=5.0)
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            "CREATE VIRTUAL TABLE IF NOT EXISTS docs USING fts5("
            "path UNINDEXED, hub, project UNINDEXED, filename, body, sha UNINDEXED, "
            "tokenize='unicode61 remove_diacritics 2')"
        )
        return conn

    def sync(self, *, force: bool = False) -> dict[str, int]:
        """Bring each visible zone's index in line with its sources. Returns docs per zone."""
        by_zone: dict[str, list[tuple[Hub, Path]]] = {z: [] for z in self.visible}
        for hub in self.hubs():
            for f in hub.files():
                if SENSITIVE_NAME_RE.search(f.name):
                    continue
                by_zone.setdefault(hub.zone, []).append((hub, f))
        counts: dict[str, int] = {}
        lock = FileLock(self.index_dir / ".lock", timeout=15.0)
        secure_mkdir(self.index_dir)
        with lock:
            for zone, items in by_zone.items():
                conn = self._db(zone)
                try:
                    with conn:
                        if force:
                            conn.execute("DELETE FROM docs")
                        existing = {row[0]: row[1] for row in conn.execute("SELECT path, sha FROM docs")}
                        seen: set[str] = set()
                        for hub, f in items:
                            sp = str(f)
                            seen.add(sp)
                            try:
                                data = f.read_bytes()
                            except OSError:
                                continue
                            sha = hashlib.sha256(data + hub.name.encode() + (hub.project or "").encode()).hexdigest()
                            if existing.get(sp) == sha:
                                continue
                            conn.execute("DELETE FROM docs WHERE path = ?", (sp,))
                            conn.execute(
                                "INSERT INTO docs(path, hub, project, filename, body, sha) VALUES (?,?,?,?,?,?)",
                                (sp, hub.name, hub.project or "", f.name, data.decode("utf-8", errors="replace"), sha),
                            )
                        for stale in set(existing) - seen:
                            conn.execute("DELETE FROM docs WHERE path = ?", (stale,))
                    counts[zone] = conn.execute("SELECT COUNT(*) FROM docs").fetchone()[0]
                finally:
                    conn.close()
        return counts

    def search(self, query: str, *, project: str | None, limit: int) -> list[tuple[str, str, str, str]]:
        tokens = [t for t in query.split() if t.strip()]
        if not tokens:
            raise ValidationError("empty search query")
        expr = " AND ".join('"' + t.replace('"', '""') + '"' for t in tokens)
        self.sync()
        rows: list[tuple[float, str, str, str, str]] = []
        for zone in sorted(self.visible):
            path = self.index_dir / f"{zone}.sqlite"
            if not path.exists():
                continue
            conn = self._db(zone)
            try:
                sql = "SELECT bm25(docs), hub, filename, path, snippet(docs, 4, '[', ']', '...', 18) FROM docs WHERE docs MATCH ?"
                params: list = [expr]
                if project:
                    sql += " AND (project = ? OR hub = ?)"
                    params += [project, project]
                sql += " ORDER BY bm25(docs) LIMIT ?"
                params.append(limit)
                for score, hub, fn, p, snip in conn.execute(sql, params):
                    rows.append((score, zone, f"{hub}/{fn}", p, " ".join(snip.split())))
            except sqlite3.OperationalError as exc:
                raise ValidationError(f"search failed: {exc}") from None
            finally:
                conn.close()
        rows.sort(key=lambda r: r[0])
        return [(z, label, p, s) for _, z, label, p, s in rows[:limit]]

    def find_hub(self, needle: str) -> Hub:
        all_hubs = self.hubs(include_invisible=True)
        exact = [h for h in all_hubs if needle in (h.name, h.project)]
        candidates = exact or [h for h in all_hubs if needle.lower().replace("_", "-") in h.name.lower()]
        if not candidates:
            raise ValidationError(f"no memory hub matches '{needle}'")
        visible = [h for h in candidates if h.zone in self.visible]
        if not visible:
            raise AccessDenied(f"access denied by trust-zone policy: '{needle}' is in zone '{candidates[0].zone}', not visible from '{self.zone}'")
        if len(visible) > 1:
            names = ", ".join(h.name for h in visible[:8])
            raise ValidationError(f"'{needle}' matches several hubs ({names}); use the full hub name or project id")
        return visible[0]

    def read(self, needle: str, filename: str, *, allow_sensitive: bool) -> tuple[Hub, Path, str]:
        hub = self.find_hub(needle)
        if hub.kind == "repo":
            allowed = {Path(rel).name: hub.dir / rel for rel in CONTINUITY_FILES}
            target = allowed.get(filename)
            if not target or not target.is_file():
                raise ValidationError(f"'{filename}' is not a continuity file in {hub.name}")
        else:
            if filename in ("", ".", "..") or "/" in filename or "\\" in filename or "\x00" in filename:
                raise AccessDenied("memory file names must be plain file names")
            target = hub.dir / filename
            if not target.exists() and not filename.endswith(".md"):
                target = hub.dir / f"{filename}.md"
            if not is_within(target, hub.dir) or not canonical(target).is_file():
                raise ValidationError(f"memory file '{filename}' not found in {hub.name}")
        if SENSITIVE_NAME_RE.search(target.name) and not allow_sensitive:
            # Exit 2 (rejected input), as in v2: callers distinguish it from a trust-zone denial (3).
            raise ValidationError(f"refused to print '{target.name}' (file name suggests credentials); pass --allow-sensitive to override")
        return hub, target, target.read_text(encoding="utf-8", errors="replace")


# --------------------------------------------------------------------------- handoff


def _git(args: list[str], cwd: Path) -> str:
    git = find_executable("git")
    if not git:
        return ""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    try:
        r = subprocess.run([git, *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=5, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return r.stdout.strip() if r.returncode == 0 else ""


def write_handoff(mem: Memory, summary: str, agent: str, next_steps: str) -> Path:
    root = mem.project_root()
    proj = mem.cfg.project_for(root)
    out_dir = root / ".arei"
    if not out_dir.exists():
        secure_mkdir(out_dir)
    path = out_dir / "HANDOFF.md"
    branch = _git(["rev-parse", "--abbrev-ref", "HEAD"], root) or "n/a"
    commit = _git(["rev-parse", "HEAD"], root) or "n/a"
    now = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    entry = (
        f"\n## Handoff - {now}\n"
        f"- **Agent (self-reported):** {agent}\n"
        f"- **Project:** {proj.id if proj else root.name}\n"
        f"- **Trust zone:** {mem.cfg.zone_for(root)}\n"
        f"- **Worktree:** {contract_str(str(root))}\n"
        f"- **Branch / commit:** `{branch}` / `{commit}`\n"
        f"- **Verified state:** {summary}\n"
    )
    if next_steps:
        entry += f"- **Next actions:** {next_steps}\n"
    with FileLock(out_dir / ".handoff.lock", timeout=10.0):
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
        new = not path.exists()
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            if new:
                fh.write(
                    f"---\nschema_version: 3\nproject_id: {proj.id if proj else root.name}\n"
                    f"trust_zone: {mem.cfg.zone_for(root)}\n---\n\n# Cross-agent handoff log\n"
                )
            fh.write(entry)
            fh.flush()
            os.fsync(fh.fileno())
    return path


# --------------------------------------------------------------------------- CLI


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="arei-memory", description="Zone-scoped memory search and handoff notes")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("reindex", help="Rebuild the indexes of the zones visible from here")
    r.add_argument("--cwd")
    pr = sub.add_parser("projects", help="List memory hubs visible from here")
    pr.add_argument("--cwd")
    ls = sub.add_parser("list", help="List memory files for the current project, or a named hub")
    ls.add_argument("project", nargs="?")
    ls.add_argument("--cwd")
    s = sub.add_parser("search", help="Full-text search across visible zones")
    s.add_argument("query")
    s.add_argument("--project", help="Restrict to one project id or hub name")
    s.add_argument("--limit", type=int, default=20)
    s.add_argument("--cwd")
    s.add_argument("--timing", action="store_true", help="Print elapsed time")
    rd = sub.add_parser("read", help="Print one memory file")
    rd.add_argument("project")
    rd.add_argument("filename")
    rd.add_argument("--allow-sensitive", action="store_true")
    rd.add_argument("--cwd")
    h = sub.add_parser("handoff", help="Append a handoff entry to <project root>/.arei/HANDOFF.md")
    h.add_argument("summary")
    h.add_argument("--agent", default="agent")
    h.add_argument("--next", dest="next_steps", default="")
    h.add_argument("--cwd")
    return p


def main(argv: list[str] | None = None) -> int:
    configure_stdio()
    args = _parser().parse_args(argv)
    try:
        cfg = load_config()
        mem = Memory(cfg, requested_cwd=args.cwd)
        legacy = cfg.root / "memory" / "index.sqlite"
        if legacy.exists():
            print(f"note: legacy all-zone index {contract_str(str(legacy))} still exists; `arei migrate` removes it", file=sys.stderr)
        if args.cmd == "reindex":
            counts = mem.sync(force=True)
            print("Rebuilt indexes: " + (", ".join(f"{z}={n}" for z, n in sorted(counts.items())) or "none"))
        elif args.cmd == "projects":
            hubs = mem.hubs()
            print(f"Zone: {mem.zone} (visible: {', '.join(sorted(mem.visible))}) - {len(hubs)} hub(s)")
            for h in hubs:
                print(f"  [{h.zone:12s}] {h.name:70s} ({len(h.files()):2d} files)")
        elif args.cmd == "list":
            hubs = [mem.find_hub(args.project)] if args.project else _hubs_for_cwd(mem)
            if not hubs:
                print(f"No memory hub for this directory in zone '{mem.zone}'.")
            for h in hubs:
                print(f"[{h.zone}] {h.name} ({contract_str(str(h.dir))})")
                for f in h.files():
                    flag = " [sensitive name: guarded]" if SENSITIVE_NAME_RE.search(f.name) else ""
                    print(f"  - {f.relative_to(h.dir).as_posix() if h.kind == 'repo' else f.name}{flag}")
        elif args.cmd == "search":
            t0 = time.perf_counter()
            rows = mem.search(args.query, project=args.project, limit=args.limit)
            if not rows:
                print(f"No matches in visible zones {sorted(mem.visible)} (zone={mem.zone}).")
            for zone, label, _path, snip in rows:
                print(f"[{zone}] {label}: {snip}")
            if args.timing:
                print(f"({(time.perf_counter() - t0) * 1000:.0f} ms)", file=sys.stderr)
        elif args.cmd == "read":
            hub, target, text = mem.read(args.project, args.filename, allow_sensitive=args.allow_sensitive)
            print(f"# [{hub.zone}] {hub.name} / {target.name}\n")
            print(text)
        elif args.cmd == "handoff":
            path = write_handoff(mem, args.summary, args.agent, args.next_steps)
            print(f"Recorded handoff in {contract_str(str(path))}")
        return 0
    except AreiError as exc:
        print(f"arei-memory: {exc}", file=sys.stderr)
        if exc.hint:
            print(f"hint: {exc.hint}", file=sys.stderr)
        return exc.exit_code


def _hubs_for_cwd(mem: Memory) -> list[Hub]:
    root = mem.project_root()
    want = {slug(root).lower() if IS_WINDOWS else slug(root)}
    proj = mem.cfg.project_for(root)
    out = [
        h for h in mem.hubs()
        if (h.name.lower() if IS_WINDOWS else h.name) in want or (proj and h.project == proj.id) or (h.kind == "repo")
    ]
    if not out:
        base = root.name.lower().replace("_", "-")
        out = [h for h in mem.hubs() if base and h.kind == "claude" and h.name.lower().endswith(base)]
    return out


if __name__ == "__main__":
    sys.exit(main())
