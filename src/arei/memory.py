"""arei-memory: zone-scoped search over agent memories and handoff notes.

Sources (read-only; native files are never moved or edited):
  * Claude Code project memories: ``<claude projects dir>/<slug>/memory/*.md``
  * AREI global notes: ``<config>/memory/global/*.md``
  * Repository continuity files at the current project root:
    ``.arei/HANDOFF.md``, its archive and ``.claude/RESUME.md``

Agents pay for every character they read, so output is bounded: ``brief`` sums up
where a project stands, a long ``HANDOFF.md`` keeps its latest entries only (older
ones move to the archive), handoff entries are found and read one at a time, and
long files are cut unless ``--all`` is given.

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
import os
import re
import sqlite3
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from functools import cached_property
from pathlib import Path

from .config import UNCLASSIFIED, Config, front_matter, load_config
from .errors import AccessDenied, ValidationError, run_command
from .fsutil import ConcurrentChange, FileLock, atomic_write, secure_mkdir, sha256_bytes
from .gitutil import is_tracked, repo_info
from .paths import IS_WINDOWS, canonical, configure_stdio, contract_str, find_executable, is_within, real_home

SENSITIVE_NAME_RE = re.compile(r"(api[-_]?key|secret|token|credential|password|private[-_]?key)", re.IGNORECASE)
HANDOFF, ARCHIVE, RESUME = ".arei/HANDOFF.md", ".arei/archive/handoffs.md", ".claude/RESUME.md"
CONTINUITY_FILES = (HANDOFF, ARCHIVE, RESUME)
ENTRY_RE = re.compile(r"^## Handoff - (\S+)", re.MULTILINE)
MAX_LOG = 16_000  # bytes, about 4,000 tokens; a longer HANDOFF.md ...
KEEP_ENTRIES = 5  # ... keeps this many entries
MAX_READ = 24_000  # characters `read` prints without --all, about 6,000 tokens
INDEX_FORMAT = 2  # raise when the tables or the tokenizer change; indexes are then rebuilt


def slug(path: Path | str) -> str:
    """Claude Code's project directory naming: every non-alphanumeric char -> '-'."""
    return re.sub(r"[^A-Za-z0-9]", "-", str(path))


def split_entries(text: str) -> tuple[str, list[tuple[str, str]]]:
    """A handoff log as (text before the first entry, [(time, entry)])."""
    marks = list(ENTRY_RE.finditer(text))
    if not marks:
        return text, []
    ends = [m.start() for m in marks[1:]] + [len(text)]
    return text[:marks[0].start()], [(m[1], text[m.start():end]) for m, end in zip(marks, ends, strict=True)]


def shorten(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit - 3].rstrip() + "..."


def summary(path: Path) -> str:
    """What a note is about: its description, or its first line of text."""
    if text := front_matter(path).get("description"):
        return str(text)
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            lines = [ln.strip() for ln in fh.read(2048).splitlines()]
    except OSError:
        return ""
    return next((ln.lstrip("#-* ") for ln in lines if ln.lstrip("#-* ")), "")


@dataclass(frozen=True)
class Hub:
    name: str
    zone: str
    dir: Path
    project: str | None
    kind: str  # claude | arei-global | repo
    label: str  # short name to show and to type; the full name works too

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
        self.real_zone = cfg.session_zone(self.real_cwd)
        self.visible = self._visible_for(self.real_cwd, self.real_zone)
        self.cwd, self.zone = self.real_cwd, self.real_zone
        if requested_cwd:
            target = canonical(requested_cwd)
            tz = cfg.session_zone(target)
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

    def _label(self, hub_name: str, zone: str) -> str:
        """The hub's folder within its zone: ``paper`` for ``~/research/paper``."""
        folders = [real_home(), *(self.cfg.zones[zone].paths if zone in self.cfg.zones else ())]
        inside = [f for f in folders if f"{hub_name}-".lower().startswith(f"{slug(canonical(f))}-".lower())]
        if not inside:
            return hub_name
        folder = max(inside, key=lambda f: len(str(f)))
        rest = hub_name[len(slug(canonical(folder))):].strip("-")
        return rest or ("home" if canonical(folder) == canonical(real_home()) else folder.name)

    def project_root(self) -> Path:
        """Root of the current project; in a linked worktree that of the main checkout."""
        if info := repo_info(self.cwd):
            return info.main_root
        proj = self.cfg.project_for(self.cwd)
        return proj.path if proj else self.cwd

    def project_name(self) -> str:
        proj = self.cfg.session_project(self.cwd)
        return proj.id if proj else self.project_root().name

    def log_root(self) -> Path:
        """Folder with the handoff log and resume note that apply here. A linked worktree is
        removed one day, so it shares those of the main checkout, unless it has a log of its
        own (one that Git tracks belongs to the branch)."""
        info = repo_info(self.cwd)
        return info.toplevel if info and (info.toplevel / HANDOFF).is_file() else self.project_root()

    def hubs(self) -> list[Hub]:
        return [h for h in self.all_hubs if h.zone in self.visible]

    @cached_property
    def all_hubs(self) -> list[Hub]:
        """Hubs of every zone, for telling "not visible from here" from "does not exist"."""
        out: list[Hub] = []
        if self.cfg.memory_global_dir.is_dir():
            out.append(Hub("arei-global", self.cfg.default_zone, self.cfg.memory_global_dir, None, "arei-global", "arei-global"))
        seen: set[Path] = set()
        for d in self.cfg.memory_claude_dirs:
            cd = canonical(d)
            if cd in seen or not cd.is_dir():
                continue
            seen.add(cd)
            for mem in sorted(cd.glob("*/memory")):
                if not mem.is_dir() or not any(f.suffix == ".md" for f in mem.iterdir() if f.is_file()):
                    continue
                name = mem.parent.name
                zone, pid = self.classify(name)
                out.append(Hub(name, zone, mem, pid, "claude", self._label(name, zone)))
        root = self.log_root()
        if any((root / rel).is_file() for rel in CONTINUITY_FILES):
            proj, name = self.cfg.session_project(self.cwd), f"repo:{self.project_name()}"
            out.append(Hub(name, self.zone, root, proj.id if proj else None, "repo", name))
        labels = [h.label for h in out]
        return [replace(h, label=h.name) if labels.count(h.label) > 1 else h for h in out]

    # ------------------------------------------------------------- index
    @contextmanager
    def index(self, *, force: bool = False) -> Iterator[dict[str, sqlite3.Connection]]:
        """An up-to-date index of each visible zone, by zone name. Only files that changed
        are read again."""
        sources: dict[str, list[tuple[Hub, Path]]] = {z: [] for z in self.visible}
        for hub in self.hubs():
            sources[hub.zone] += [(hub, f) for f in hub.files() if not SENSITIVE_NAME_RE.search(f.name)]
        conns: dict[str, sqlite3.Connection] = {}

        def build(where: Path | None) -> None:
            for zone, files in sources.items():
                conns[zone] = conn = _open_index(where / f"{zone}.sqlite" if where else None)
                self._update(conn, files, force)
                # Read this state from here on, whatever sessions in other projects index meanwhile.
                conn.execute("BEGIN")
                conn.execute("SELECT 1 FROM files LIMIT 1").fetchone()

        try:
            try:
                secure_mkdir(self.index_dir)
                with FileLock(self.index_dir / ".lock", timeout=15.0):
                    build(self.index_dir)
            except (OSError, sqlite3.DatabaseError):
                # A sandboxed agent may not write there. Search still works, a little slower.
                for conn in conns.values():
                    conn.close()
                build(None)
            yield conns
        finally:
            for conn in conns.values():
                conn.close()

    def _update(self, conn: sqlite3.Connection, files: list[tuple[Hub, Path]], force: bool) -> None:
        with conn:
            if force:
                conn.execute("DELETE FROM docs")
                conn.execute("DELETE FROM files")
            known = dict(conn.execute("SELECT path, stamp FROM files"))
            seen: set[str] = set()
            for hub, f in files:
                try:
                    st = f.stat()
                    stamp = f"{st.st_mtime_ns} {st.st_ctime_ns} {st.st_size} {hub.label} {hub.project}"
                    if known.get(str(f)) != stamp:
                        self._index(conn, hub, f, f.read_text(encoding="utf-8", errors="replace"))
                        conn.execute("INSERT OR REPLACE INTO files VALUES (?, ?)", (str(f), stamp))
                except OSError:
                    continue
                seen.add(str(f))
            for gone in set(known) - seen:
                conn.execute("DELETE FROM docs WHERE path = ?", (gone,))
                conn.execute("DELETE FROM files WHERE path = ?", (gone,))

    @staticmethod
    def _index(conn: sqlite3.Connection, hub: Hub, path: Path, text: str) -> None:
        """Replace what is indexed for one file. A handoff log is one document per entry."""
        parts = [(path.name, text)]
        if hub.kind == "repo" and (entries := split_entries(text)[1]):
            parts = [(f"{path.name}@{when[:16]}", entry) for when, entry in entries]
        conn.execute("DELETE FROM docs WHERE path = ?", (str(path),))
        conn.executemany("INSERT INTO docs(path, hub, project, filename, body) VALUES (?,?,?,?,?)",
                         [(str(path), hub.label, hub.project or "", name, body) for name, body in parts])

    def search(self, query: str, *, project: str | None, limit: int) -> tuple[list[tuple[str, str, str]], bool]:
        """([(zone, hub/file, snippet)], whether every word had to match). Tries whole
        words (in any inflection), then prefixes, then any of the words."""
        words = ['"' + t.replace('"', '""') + '"' for t in query.split()]
        if not words:
            raise ValidationError("empty search query")
        hub = self.find_hub(project) if project else None
        prefixes = [f"{w}*" for w in words]
        with self.index() as conns:
            rows = _query(conns, " AND ".join(words), hub, limit) or _query(conns, " AND ".join(prefixes), hub, limit)
            if rows or len(words) == 1:
                return rows, True
            return _query(conns, " OR ".join(prefixes), hub, limit), False

    def find_hub(self, needle: str) -> Hub:
        hubs = self.all_hubs
        exact = [h for h in hubs if needle in (h.name, h.label)] or [h for h in hubs if needle == h.project]
        candidates = exact or [h for h in hubs if needle.lower().replace("_", "-") in h.name.lower()]
        if not candidates:
            raise ValidationError(f"no memory hub matches '{needle}'")
        visible = [h for h in candidates if h.zone in self.visible]
        if not visible:
            raise AccessDenied(f"access denied by trust-zone policy: '{needle}' is in zone '{candidates[0].zone}', not visible from '{self.zone}'")
        if len(visible) > 1:
            names = ", ".join(h.label for h in visible[:8])
            raise ValidationError(f"'{needle}' matches several hubs ({names}); use the full hub name or project id")
        return visible[0]

    def read(self, needle: str, filename: str, *, allow_sensitive: bool) -> tuple[Hub, Path, str]:
        """One file, or with ``HANDOFF.md@TIME`` the entries of a handoff log from that time."""
        hub = self.find_hub(needle)
        if hub.kind == "repo":
            filename, _, when = filename.partition("@")
            allowed = {Path(rel).name: hub.dir / rel for rel in CONTINUITY_FILES}
            target = allowed.get(filename)
            if not target or not target.is_file():
                raise ValidationError(f"'{filename}' is not a continuity file in {hub.name}")
            if when:
                # The entry may have moved to the archive since it was found.
                for f in dict.fromkeys((target, *(hub.dir / rel for rel in (HANDOFF, ARCHIVE)))):
                    text = f.read_text(encoding="utf-8", errors="replace") if f.is_file() else ""
                    if found := [entry for time_, entry in split_entries(text)[1] if time_.startswith(when)]:
                        return hub, f, "\n".join(e.strip() for e in found) + "\n"
                raise ValidationError(f"no handoff entry from '{when}' in {hub.name}")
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


def _open_index(path: Path | None) -> sqlite3.Connection:
    """The index in ``path``, or a new one in memory. An index is a cache: one in another
    format is emptied, a damaged one is deleted (and rebuilt by the next search)."""
    if path and not path.exists():
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
    conn = sqlite3.connect(str(path) if path else ":memory:", timeout=5.0)
    try:
        if path:
            conn.execute("PRAGMA journal_mode=WAL")
        if conn.execute("PRAGMA user_version").fetchone()[0] != INDEX_FORMAT:
            with conn:
                conn.execute("DROP TABLE IF EXISTS docs")
                conn.execute("DROP TABLE IF EXISTS files")
                conn.execute("CREATE TABLE files (path TEXT PRIMARY KEY, stamp TEXT)")
                # porter: "hook" also finds "hooks" and "hooked"
                conn.execute("CREATE VIRTUAL TABLE docs USING fts5(path UNINDEXED, hub, project UNINDEXED, filename, body, "
                             "tokenize='porter unicode61 remove_diacritics 2')")
                conn.execute(f"PRAGMA user_version = {INDEX_FORMAT}")
    except sqlite3.DatabaseError as exc:
        conn.close()
        if path and not isinstance(exc, sqlite3.OperationalError):
            path.unlink(missing_ok=True)
        raise
    return conn


def _query(conns: dict[str, sqlite3.Connection], expr: str, hub: Hub | None, limit: int) -> list[tuple[str, str, str]]:
    # A hit in the file name says more than one in the text.
    sql = ("SELECT bm25(docs, 0, 1, 0, 5, 1) AS score, hub, filename, snippet(docs, 4, '[', ']', '...', 18) "
           "FROM docs WHERE docs MATCH ?")
    params: list = [expr]
    if hub:
        sql += " AND (hub = ? OR (project != '' AND project = ?))"
        params += [hub.label, hub.project or ""]
    rows: list[tuple[int, float, str, str, str]] = []
    try:
        for zone, conn in sorted(conns.items()):
            for rank, (score, label, name, snip) in enumerate(conn.execute(sql + " ORDER BY score LIMIT ?", [*params, limit])):
                rows.append((rank, score, zone, f"{label}/{name}", " ".join(snip.split())))
    except sqlite3.OperationalError as exc:
        raise ValidationError(f"search failed: {exc}") from None
    # Scores depend on what else an index holds, so zones are merged by rank.
    return [row[2:] for row in sorted(rows, key=lambda r: r[:2])[:limit]]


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


def write_handoff(mem: Memory, summary: str, agent: str, next_steps: str) -> tuple[Path, int]:
    """Add an entry to the project's log. Returns the log, and how many entries moved to the archive."""
    root, name = mem.log_root(), mem.project_name()
    repo = repo_info(mem.cwd)
    checkout = repo.toplevel if repo else root
    path = root / HANDOFF
    if not path.parent.exists():
        secure_mkdir(path.parent)
    head = _git(["rev-parse", "HEAD", "--abbrev-ref", "HEAD"], checkout).split()
    commit, branch = head if len(head) == 2 else ("n/a", "n/a")
    now = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    entry = (
        f"\n## Handoff - {now}\n"
        f"- **Agent (self-reported):** {agent}\n"
        f"- **Project:** {name}\n"
        f"- **Trust zone:** {mem.zone}\n"
        f"- **Worktree:** {contract_str(str(checkout))}\n"
        f"- **Branch / commit:** `{branch}` / `{commit}`\n"
        f"- **Verified state:** {summary}\n"
    )
    if next_steps:
        entry += f"- **Next actions:** {next_steps}\n"
    with FileLock(path.parent / ".handoff.lock", timeout=10.0):
        moved = _archive_older(root)
        new = not path.exists()
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            if new:
                fh.write(f"---\nschema_version: 3\nproject_id: {name}\ntrust_zone: {mem.zone}\n---\n\n# Cross-agent handoff log\n")
            fh.write(entry)
            fh.flush()
            os.fsync(fh.fileno())
    return path, moved


def _archive_older(root: Path) -> int:
    """Move all but the latest entries of a long log to the archive, and return how many.
    Agents that open HANDOFF.md should find where things stand, not months of history."""
    path, archive = root / HANDOFF, root / ARCHIVE
    if not path.is_file() or path.stat().st_size <= MAX_LOG or is_tracked(root, HANDOFF):
        return 0  # a log that Git tracks is a shared record: only ever added to
    data = path.read_bytes()
    head, entries = split_entries(data.decode("utf-8", "surrogateescape"))
    older, latest = ([text for _, text in part] for part in (entries[:1 - KEEP_ENTRIES], entries[1 - KEEP_ENTRIES:]))
    if not older:
        return 0
    if not archive.parent.exists():
        secure_mkdir(archive.parent)
        atomic_write(archive.parent / ".gitignore", b"*\n")  # as private as the log was
    try:
        kept = archive.read_bytes().decode("utf-8", "surrogateescape")
    except FileNotFoundError:
        kept = "# Earlier handoff entries, oldest first\n\n"
    # Archive first: if this is interrupted, entries are in both files, never in neither.
    atomic_write(archive, (kept + "".join(e for e in older if e not in kept)).encode("utf-8", "surrogateescape"))
    try:
        atomic_write(path, (head + "".join(latest)).encode("utf-8", "surrogateescape"), expect_sha=sha256_bytes(data))
    except ConcurrentChange:
        return 0  # someone is editing the log; it stays as it is until the next entry
    return len(older)


# --------------------------------------------------------------------------- brief

_FIELD_RE = re.compile(r"^- \*\*([^*]+):\*\* ?", re.MULTILINE)


def _fields(entry: str) -> dict[str, str]:
    marks = list(_FIELD_RE.finditer(entry))
    ends = [m.start() for m in marks[1:]] + [len(entry)]
    return {m[1]: entry[m.end():end].strip() for m, end in zip(marks, ends, strict=False)}


def _last_handoff(mem: Memory, room: int) -> list[str]:
    path = mem.log_root() / HANDOFF
    if not path.is_file():
        return []
    entries = split_entries(path.read_text(encoding="utf-8", errors="replace"))[1]
    if not entries:
        return [f"{HANDOFF} has no entries in the usual format; {path.stat().st_size:,} bytes."]
    when, entry = entries[-1]
    f = _fields(entry)
    branch, _, commit = f.get("Branch / commit", "").replace("`", "").partition(" / ")
    since = _git(["rev-list", "--count", f"{commit}..HEAD"], mem.cwd) if re.fullmatch(r"[0-9a-f]{7,64}", commit) else ""
    age = "" if since in ("", "0") else f" ({since} commits since)"
    out = [f"Last handoff: {when[:16].replace('T', ' ')} by {f.get('Agent (self-reported)', '?')}, {branch or '?'} at {commit[:9] or '?'}{age}"]
    state, todo = f.get("Verified state", ""), f.get("Next actions", "")
    if not state:  # written by hand
        state = entry.partition("\n")[2]
    half = room // 2
    out.append(f"  State: {shorten(state, room - min(len(todo), half))}")
    if todo:
        out.append(f"  Next: {shorten(todo, max(half, room - len(state)))}")
    if len(state) + len(todo) > room:
        out.append(f"  (cut; `arei-memory read repo:{mem.project_name()} HANDOFF.md@{when[:16]}` prints it all)")
    return out


_COMMON_FOLDERS = {"api", "app", "backend", "client", "code", "docs", "frontend", "lib", "main", "project", "repo", "server", "src", "web"}


def brief(mem: Memory, *, max_notes: int = 20) -> str:
    """Where the current project stands, in about a thousand tokens at most."""
    root, name = mem.project_root(), mem.project_name()
    out = [f"{name} (zone {mem.zone}) in {contract_str(str(root))}"]
    if handoff := _last_handoff(mem, 1600):
        out += ["", *handoff]
    resume = mem.log_root() / RESUME
    if resume.is_file():
        out += ["", f"{RESUME}: {shorten(resume.read_text(encoding='utf-8', errors='replace'), 600)}"]
    shared = [h for h in mem.hubs() if h.kind == "arei-global"]
    notes = [(h, f) for h in _hubs_for_cwd(mem) + shared if h.kind != "repo"
             for f in h.files() if f.name != "MEMORY.md" and not SENSITIVE_NAME_RE.search(f.name)]
    if notes:
        notes.sort(key=lambda n: -n[1].stat().st_mtime)
        one = notes[0][0].label if len({h for h, _ in notes}) == 1 else ""
        out += ["", f"Notes, newest first (`arei-memory read {one or 'HUB'} FILE`):"]
        out += [f"  {'' if one else h.label + ' '}{f.name}: {shorten(summary(f), 110)}" for h, f in notes[:max_notes]]
        if len(notes) > max_notes:
            out.append(f"  and {len(notes) - max_notes} more (`arei-memory list`)")
    else:
        folder = root.parent.name if root.name.lower() in _COMMON_FOLDERS else root.name
        hits = mem.search(re.sub(r"[^\w-]+", " ", folder).strip() or name, project=None, limit=10)[0]
        related = [(label, snip) for _zone, label, snip in hits if not label.startswith(f"repo:{name}/")][:3]
        if related:
            out += ["", f"No notes for this folder. Others that mention {folder}:"]
            out += [f"  {label}: {shorten(snip, 140)}" for label, snip in related]
    if len(out) == 1:
        out.append("No handoff, resume note or memory for this folder yet.")
    return "\n".join(out)


# --------------------------------------------------------------------------- CLI


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="arei-memory", description="Zone-scoped memory search and handoff notes")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("brief", help="Where the current project stands: last handoff, resume note and list of notes (start here)")
    b.add_argument("--cwd")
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
    s.add_argument("--limit", type=int, default=10)
    s.add_argument("--cwd")
    s.add_argument("--timing", action="store_true", help="Print elapsed time")
    rd = sub.add_parser("read", help="Print one memory file, or one entry of a handoff log")
    rd.add_argument("project", help="hub or project, as printed by search and list")
    rd.add_argument("filename", help="file name; HANDOFF.md@TIME prints one entry")
    rd.add_argument("--all", action="store_true", help=f"print files longer than {MAX_READ:,} characters in full")
    rd.add_argument("--allow-sensitive", action="store_true")
    rd.add_argument("--cwd")
    h = sub.add_parser("handoff", help="Append a handoff entry to <project root>/.arei/HANDOFF.md")
    h.add_argument("summary")
    h.add_argument("--agent", default="agent")
    h.add_argument("--next", dest="next_steps", default="")
    h.add_argument("--cwd")
    return p


def _parse(argv: list[str]) -> argparse.Namespace:
    """Values may start with a dash, as Claude Code's hub names do (``-Users-me-x``), and
    argparse would take them for options. All options here are long ones, except ``-h``."""
    args = _parser().parse_args([" " + a if re.match(r"-[^-\s]\S", a) else a for a in argv])
    for name, value in vars(args).items():
        if isinstance(value, str) and value.startswith(" -"):
            setattr(args, name, value[1:])
    return args


def main(argv: list[str] | None = None) -> int:
    configure_stdio()
    args = _parse(sys.argv[1:] if argv is None else argv)
    return run_command("arei-memory", lambda: _run(args))


def _run(args: argparse.Namespace) -> int:
    cfg = load_config()
    mem = Memory(cfg, requested_cwd=args.cwd)
    legacy = cfg.root / "memory" / "index.sqlite"
    if legacy.exists():
        print(f"note: legacy all-zone index {contract_str(str(legacy))} still exists; `arei migrate` removes it", file=sys.stderr)
    if args.cmd == "brief":
        print(brief(mem))
    elif args.cmd == "reindex":
        with mem.index(force=True) as conns:
            counts = {zone: conn.execute("SELECT COUNT(*) FROM files").fetchone()[0] for zone, conn in conns.items()}
        print("Rebuilt indexes: " + (", ".join(f"{z}={n}" for z, n in sorted(counts.items())) or "none"))
    elif args.cmd == "projects":
        hubs = mem.hubs()
        print(f"Zone: {mem.zone} (visible: {', '.join(sorted(mem.visible))}) - {len(hubs)} hub(s)")
        for h in hubs:
            print(f"  [{h.zone}] {h.label} ({len(h.files())} files)")
    elif args.cmd == "list":
        hubs = [mem.find_hub(args.project)] if args.project else _hubs_for_cwd(mem)
        if not hubs:
            print(f"No notes for this folder (zone {mem.zone}).")
            base = slug(mem.project_root().name).lower()  # the folder may have been moved
            hubs = [h for h in mem.hubs() if h.kind == "claude" and base not in _COMMON_FOLDERS and h.name.lower().endswith(f"-{base}")]
        for h in hubs:
            print(f"[{h.zone}] {h.label} ({contract_str(str(h.dir))})")
            for f in h.files():
                if SENSITIVE_NAME_RE.search(f.name):
                    about = " [sensitive name: guarded]"
                else:
                    about = f": {shorten(summary(f), 110)}" if h.kind != "repo" else f" ({f.stat().st_size:,} bytes)"
                print(f"  - {f.relative_to(h.dir).as_posix() if h.kind == 'repo' else f.name}{about}")
    elif args.cmd == "search":
        t0 = time.perf_counter()
        rows, every_word = mem.search(args.query, project=args.project, limit=args.limit)
        if not rows:
            print(f"No matches in visible zones {sorted(mem.visible)} (zone={mem.zone}).")
        elif not every_word:
            print("Nothing has all of these words; closest matches:")
        for zone, label, snip in rows:
            print(f"[{zone}] {label}: {snip}")
        if args.timing:
            print(f"({(time.perf_counter() - t0) * 1000:.0f} ms)", file=sys.stderr)
    elif args.cmd == "read":
        hub, target, text = mem.read(args.project, args.filename, allow_sensitive=args.allow_sensitive)
        print(f"# [{hub.zone}] {hub.label} / {target.name}\n")
        if len(text) > MAX_READ and not args.all:
            newest = target.name in (Path(HANDOFF).name, Path(ARCHIVE).name)  # these grow at the end
            left = len(text) - MAX_READ
            text = text[-MAX_READ:] if newest else text[:MAX_READ]
            print(f"({left:,} {'earlier' if newest else 'more'} characters left out; search for what you need, or pass --all)\n")
        print(text)
    elif args.cmd == "handoff":
        path, moved = write_handoff(mem, args.summary, args.agent, args.next_steps)
        print(f"Recorded handoff in {contract_str(str(path))}" + (f"; {moved} older entries moved to {ARCHIVE}" if moved else ""))
    return 0


def _hubs_for_cwd(mem: Memory) -> list[Hub]:
    """The hubs of the current project."""
    own = slug(mem.project_root())  # Claude Code keeps one folder of notes per repository, for all its worktrees
    proj = mem.cfg.session_project(mem.cwd)
    same = (lambda name: name.lower() == own.lower()) if IS_WINDOWS else (lambda name: name == own)
    return [h for h in mem.hubs() if h.kind == "repo" or same(h.name) or (proj and h.project == proj.id)]


if __name__ == "__main__":
    sys.exit(main())
