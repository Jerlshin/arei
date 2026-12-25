"""Zone-scoped memory (T18-T20) and the fail-closed restricted launcher."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys

import pytest
from conftest import IS_WINDOWS, ROOT, posix_only, requires_git, write

from arei import memory
from arei.config import load_config
from arei.errors import UnsupportedError


@pytest.fixture
def zoned(ready):
    def zones(d):
        d["zones"]["research"] = {"classification": "standard", "paths": ["${HOME}/Research"], "memory_visibility": ["research", "global-infra"]}
        d["zones"]["employer"] = {"classification": "guarded", "paths": ["${HOME}/Work"], "memory_visibility": ["employer", "global-infra"]}
    ready.edit_yaml("policies/trust-zones.yaml", zones)
    (ready.home / "Research/Demo").mkdir(parents=True)
    (ready.home / "Work/Client").mkdir(parents=True)
    hub = ready.home / ".claude/projects"
    slug = lambda p: str(p).replace("/", "-").replace(".", "-").replace("_", "-").replace(":", "-").replace("\\", "-")  # noqa: E731
    write(hub / f"{slug(ready.home / 'Research/Demo')}/memory/MEMORY.md", "research note about grouped split ablation")
    write(hub / f"{slug(ready.home / 'Work/Client')}/memory/MEMORY.md", "employer note about grouped billing")
    write(hub / f"{slug(ready.home / 'Work/Client')}/memory/api_token.md", "do not print")
    return ready


def test_search_is_scoped_to_visible_zones(zoned):  # T18
    r = zoned.memory("search", "grouped", cwd=zoned.home / "Research/Demo")
    assert r.code == 0 and "ablation" in r.out and "billing" not in r.out
    r = zoned.memory("search", "grouped", cwd=zoned.home / "Work/Client")
    assert "billing" in r.out and "ablation" not in r.out
    idx = zoned.arei / "memory/index"
    assert (idx / "research.sqlite").exists() and (idx / "employer.sqlite").exists()
    con = sqlite3.connect(idx / "research.sqlite")
    assert all("billing" not in body for (body,) in con.execute("select body from docs"))
    con.close()


def test_cwd_override_cannot_widen_visibility(zoned):
    r = zoned.memory("search", "grouped", "--cwd", str(zoned.home / "Work/Client"), cwd=zoned.home / "Research/Demo")
    assert r.code == 3 and "cannot widen" in r.err


def test_read_rejects_traversal_and_sensitive_names(zoned):
    research = zoned.home / "Research/Demo"
    r = zoned.memory("read", "Demo", "../../../.ssh/id_rsa", cwd=research)
    assert r.code in (2, 3)
    r = zoned.memory("read", "Client", "api_token.md", cwd=zoned.home / "Work/Client")
    assert r.code == 2 and "credentials" in r.err  # rejected input (v2-compatible), distinct from zone denial (3)
    r = zoned.memory("read", "Client", "MEMORY.md", cwd=research)
    assert r.code == 3 and "trust-zone" in r.err


def test_continuity_files_are_listed_and_searched(zoned):  # T19
    demo = zoned.home / "Research/Demo"
    write(demo / ".claude/RESUME.md", "separate continuity phrase")
    r = zoned.memory("list", cwd=demo)
    assert "RESUME.md" in r.out
    r = zoned.memory("search", "continuity phrase", cwd=demo)
    assert "continuity" in r.out


@requires_git
def test_handoff_goes_to_project_root_with_private_mode(zoned):  # T20
    from conftest import git

    demo = zoned.home / "Research/Demo"
    git(demo, "init", "-q")
    sub = demo / "src"
    sub.mkdir()
    r = zoned.memory("handoff", "verified state", "--agent", "test", "--next", "continue", cwd=sub)
    assert r.code == 0, r.err
    f = demo / ".arei/HANDOFF.md"
    assert f.is_file() and not (sub / ".arei").exists()
    if not IS_WINDOWS:
        assert f.stat().st_mode & 0o777 == 0o600
    assert "trust_zone: research" in f.read_text(encoding="utf-8") and "verified state" in f.read_text(encoding="utf-8")


def test_memory_read_and_search_emit_utf8_without_pythonutf8(zoned):
    """Piped stdout on Windows without PYTHONUTF8 must not crash on Unicode memory notes."""
    demo = zoned.home / "Research/Demo"
    slug = lambda p: str(p).replace("/", "-").replace(".", "-").replace("_", "-").replace(":", "-").replace("\\", "-")  # noqa: E731
    write(zoned.home / ".claude/projects" / slug(demo) / "memory/unicode.md", "pipeline \u2192 check \u2713 \u201cquoted\u201d\n")
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    env["PYTHONPATH"] = str(ROOT / "src")
    p = subprocess.run([sys.executable, "-c", "import sys; from arei.memory import main; sys.exit(main(sys.argv[1:]))",
                        "read", "Demo", "unicode.md"], cwd=demo, env=env, capture_output=True, timeout=30)
    assert p.returncode == 0, p.stderr
    assert "\u2192 check \u2713" in p.stdout.decode("utf-8")


# --------------------------------------------------------------------------- finding notes


@pytest.fixture
def notes(zoned):
    demo = zoned.home / "Research/Demo"
    hub = zoned.home / ".claude/projects" / memory.slug(demo) / "memory"
    write(hub / "leakage.md", "---\nname: leakage\ndescription: Groups must not cross splits\n---\nWe hooked the loader.\n")
    write(hub / "odd.md", "---\nname: odd\ndescription: Fix: the colon is not quoted\n---\ntext\n")
    zoned.demo, zoned.hub = demo, hub
    return zoned


@pytest.mark.parametrize("query", ["hook", "hooks", "HOOKED", "hook loader", "load"])
def test_search_finds_other_forms_of_a_word(notes, query):
    r = notes.memory("search", query, cwd=notes.demo)
    assert "leakage.md" in r.out and "closest" not in r.out


def test_search_falls_back_to_some_of_the_words(notes):
    r = notes.memory("search", "loader zebra", cwd=notes.demo)
    assert "closest matches" in r.out and "leakage.md" in r.out
    assert "No matches" in notes.memory("search", "zebra", cwd=notes.demo).out


def test_list_says_what_each_note_is_about(notes):
    r = notes.memory("list", cwd=notes.demo)
    assert "leakage.md: Groups must not cross splits" in r.out and "odd.md: Fix: the colon is not quoted" in r.out


def test_names_that_start_with_a_dash_are_accepted(notes):
    name = notes.hub.parent.name
    assert name.startswith("-") or IS_WINDOWS
    for args in (("list", name), ("read", name, "leakage"), ("search", "hook", "--project", name)):
        r = notes.memory(*args, cwd=notes.demo)
        assert r.code == 0 and "leakage" in r.out, r.err


def test_printed_hub_names_can_be_typed_back(notes):
    """A hub is shown as its folder within the zone; the project id and the full name work too."""
    notes.add_project(notes.demo, "research-ml", pid="my-demo")
    write(notes.home / ".claude/projects" / memory.slug(notes.home) / "memory/a.md", "x")
    shown = [ln.split("] ", 1)[1].rsplit(" (", 1)[0] for ln in notes.memory("projects", cwd=notes.demo).out.splitlines() if "] " in ln]
    assert "Demo" in shown and "home" in shown
    for name in ("Demo", "my-demo", notes.hub.parent.name):
        assert notes.memory("read", name, "leakage.md", cwd=notes.demo).code == 0, name


def test_unchanged_files_are_not_read_again(notes, monkeypatch):
    notes.memory("search", "hook", cwd=notes.demo)
    indexed = []
    real = memory.Memory._index
    monkeypatch.setattr(memory.Memory, "_index", staticmethod(lambda conn, hub, path, text: indexed.append(path.name) or real(conn, hub, path, text)))
    notes.memory("search", "hook", cwd=notes.demo)
    assert indexed == []
    write(notes.hub / "leakage.md", "now about walruses\n")
    assert "walrus" in notes.memory("search", "walrus", cwd=notes.demo).out and indexed == ["leakage.md"]
    (notes.hub / "leakage.md").unlink()
    assert "No matches" in notes.memory("search", "walrus", cwd=notes.demo).out


def test_an_index_in_an_older_format_is_rebuilt(notes):
    idx = notes.arei / "memory/index"
    idx.mkdir(parents=True)
    con = sqlite3.connect(idx / "research.sqlite")
    con.execute("CREATE VIRTUAL TABLE docs USING fts5(path UNINDEXED, hub, project UNINDEXED, filename, body, sha UNINDEXED)")
    con.execute("INSERT INTO docs VALUES ('/gone', 'h', '', 'f.md', 'stale hook', 'x')")
    con.commit()
    con.close()
    r = notes.memory("search", "hooks", cwd=notes.demo)
    assert r.code == 0 and "leakage.md" in r.out and "stale" not in r.out


def test_long_files_are_cut_unless_asked_for_in_full(notes):
    write(notes.hub / "long.md", "start " + "x" * memory.MAX_READ + " end")
    r = notes.memory("read", "Demo", "long.md", cwd=notes.demo)
    assert "start" in r.out and " end" not in r.out and "--all" in r.out
    assert " end" in notes.memory("read", "Demo", "long.md", "--all", cwd=notes.demo).out


# --------------------------------------------------------------------------- handoff log


def _handoff(sb, text, **kw):
    r = sb.memory("handoff", text, "--agent", "test", cwd=sb.demo, **kw)
    assert r.code == 0, r.err


def _log(sb, name="HANDOFF.md"):
    return (sb.demo / ".arei" / name).read_text(encoding="utf-8")


def _numbers(text):
    return [entry.split("number")[1].split()[0] for _, entry in memory.split_entries(text)[1]]


LONG = " x" * (memory.MAX_LOG // 8)  # five entries of this length are more than HANDOFF.md may hold


def test_old_handoff_entries_move_to_the_archive(notes):
    for n in range(4):
        _handoff(notes, f"number{n}")
    assert not (notes.demo / ".arei/archive").exists()  # a short log is left alone
    for n in range(4, 12):
        _handoff(notes, f"number{n} {LONG}")
    log, archive = _log(notes), _log(notes, "archive/handoffs.md")
    assert "trust_zone: research" in log and _numbers(log) == ["7", "8", "9", "10", "11"]
    assert _numbers(archive) == [str(n) for n in range(7)]
    assert _log(notes, "archive/.gitignore") == "*\n"
    if not IS_WINDOWS:
        assert (notes.demo / ".arei/archive/handoffs.md").stat().st_mode & 0o777 == 0o600
    r = notes.memory("search", "number1", cwd=notes.demo)
    assert "handoffs.md@" in r.out
    assert "number1" in notes.memory("read", *r.out.split("] ", 1)[1].split(": ", 1)[0].split("/", 1), cwd=notes.demo).out


def test_moving_entries_loses_nothing(notes):
    old = "---\nschema_version: 3\n---\n\n# Log\n" + "".join(
        f"\n## Handoff - 2026-11-{d:02d}T10:00:00+01:00\n- **Verified state:** day{d}\n\n### detail\nkept {d}{LONG}\n" for d in range(1, 29))
    write(notes.demo / ".arei/HANDOFF.md", old + "\nA line added by hand\n")
    r = notes.memory("handoff", "today", cwd=notes.demo)
    assert "24 older entries moved to .arei/archive/handoffs.md" in r.out
    both = _log(notes, "archive/handoffs.md") + _log(notes)
    for line in old.splitlines() + ["A line added by hand"]:
        assert line in both
    assert both.count("## Handoff - ") == 29 and _log(notes).count("## Handoff - ") == memory.KEEP_ENTRIES
    assert _log(notes).startswith("---\nschema_version: 3\n---\n\n# Log\n\n## Handoff - 2026-11-25")


def test_an_interrupted_move_neither_loses_nor_repeats_entries(notes, monkeypatch):
    for n in range(4):
        _handoff(notes, f"number{n} {LONG}")
    real = memory.atomic_write

    def fail_on_log(path, data, **kw):
        if path.name == "HANDOFF.md":
            raise OSError("disk full")
        return real(path, data, **kw)

    before = _log(notes)
    _handoff(notes, f"number4 {LONG}")
    monkeypatch.setattr(memory, "atomic_write", fail_on_log)
    r = notes.memory("handoff", "number5", cwd=notes.demo)
    assert r.code == 1 and r.err.strip() == "arei-memory: disk full" and _log(notes).startswith(before)
    monkeypatch.setattr(memory, "atomic_write", real)
    _handoff(notes, "number5")
    assert _numbers(_log(notes, "archive/handoffs.md")) == ["0"] and _numbers(_log(notes)) == ["1", "2", "3", "4", "5"]


@requires_git
def test_a_log_that_git_tracks_is_only_added_to(notes):
    from conftest import git

    for n in range(5):
        _handoff(notes, f"number{n} {LONG}")
    git(notes.demo, "init", "-q")
    git(notes.demo, "add", "-f", ".arei/HANDOFF.md")
    before = _log(notes)
    _handoff(notes, "number5")
    assert _log(notes).startswith(before) and not (notes.demo / ".arei/archive").exists()


def test_one_handoff_entry_can_be_read_alone(notes):
    write(notes.demo / ".arei/HANDOFF.md", "# Log\n\n## Handoff - 2026-11-01T10:00:00Z\nfirst\n\n## Handoff - 2026-11-02T10:00:00Z\nsecond\n")
    r = notes.memory("search", "second", cwd=notes.demo)
    name = r.out.split("] ", 1)[1].split(": ", 1)[0]
    assert name == "repo:Demo/HANDOFF.md@2026-11-02T10:00"
    r = notes.memory("read", *name.split("/", 1), cwd=notes.demo)
    assert "second" in r.out and "first" not in r.out
    assert notes.memory("read", "repo:Demo", "HANDOFF.md@2025", cwd=notes.demo).code == 2


def test_handoff_outside_a_repository_stays_in_its_folder(notes):
    """A project registered at the home directory used to receive the notes of every folder below."""
    notes.add_project(notes.home, "research-ml", pid="home")
    folder = notes.home / "loose/folder"
    folder.mkdir(parents=True)
    assert notes.memory("handoff", "here", cwd=folder).code == 0
    assert (folder / ".arei/HANDOFF.md").is_file() and not (notes.arei / "HANDOFF.md").exists()


@requires_git
def test_a_worktree_shares_notes_and_log_with_its_repository(notes):
    from conftest import git

    git(notes.demo, "init", "-q", "-b", "main")
    git(notes.demo, "commit", "-q", "--allow-empty", "-m", "one")
    tree = notes.home / ".codex/worktrees/ab12/Demo"  # outside every zone folder
    git(notes.demo, "worktree", "add", "-q", "-b", "feature", str(tree))
    git(tree, "commit", "-q", "--allow-empty", "-m", "two")
    assert "zone 'research'" in notes.cli("zones", str(tree)).out
    assert "leakage.md" in notes.memory("list", cwd=tree).out
    assert notes.memory("handoff", "from the tree", cwd=tree).code == 0
    entry = _log(notes).replace("\\", "/")
    assert not (tree / ".arei").exists() and "**Trust zone:** research" in entry
    assert f"`feature` / `{git(tree, 'rev-parse', 'HEAD').strip()}`" in entry and "worktrees/ab12/Demo" in entry
    assert "from the tree" in notes.memory("brief", cwd=tree).out
    write(tree / ".arei/HANDOFF.md", "# Log\n")  # as when the branch tracks one
    assert notes.memory("handoff", "own log", cwd=tree).code == 0
    assert "own log" not in _log(notes) and "own log" in notes.memory("brief", cwd=tree).out


# --------------------------------------------------------------------------- index


@pytest.mark.skipif(IS_WINDOWS or not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs folder permissions")
def test_search_works_where_the_index_cannot_be_written(notes):
    """As in a sandbox that confines writes to the project."""
    (notes.arei / "memory").mkdir(exist_ok=True)
    (notes.arei / "memory").chmod(0o500)
    try:
        r = notes.memory("search", "hook", cwd=notes.demo)
        assert r.code == 0 and "leakage.md" in r.out and not r.err
        assert notes.memory("brief", cwd=notes.home / "Research").code == 0
    finally:
        (notes.arei / "memory").chmod(0o700)


def test_a_damaged_index_is_replaced(notes):
    assert notes.memory("search", "hook", cwd=notes.demo).code == 0
    idx = notes.arei / "memory/index/research.sqlite"
    write(idx, "not a database " * 100)
    assert "leakage.md" in notes.memory("search", "hook", cwd=notes.demo).out
    assert "leakage.md" in notes.memory("search", "hook", cwd=notes.demo).out
    con = sqlite3.connect(idx)
    assert con.execute("SELECT COUNT(*) FROM docs").fetchone()[0] > 0
    con.close()


# --------------------------------------------------------------------------- brief


def test_brief_sums_up_the_project_within_bounds(notes):
    for n in range(8):
        _handoff(notes, f"state number{n} " + "word " * 2000)
    for n in range(60):
        write(notes.hub / f"note{n}.md", f"---\ndescription: about {n} " + "long " * 100 + "\n---\n")
    write(notes.demo / ".claude/RESUME.md", "resume here " * 500)
    r = notes.memory("brief", cwd=notes.demo)
    assert r.code == 0 and len(r.out) < 6000
    assert "number7" in r.out and "number6" not in r.out and "HANDOFF.md@" in r.out
    assert "resume here" in r.out and "more (`arei-memory list`)" in r.out


def test_brief_points_to_notes_kept_elsewhere(notes):
    other = notes.home / "Research/walrus"
    other.mkdir()
    write(notes.hub / "leakage.md", "The walrus folder holds the raw scans\n")
    r = notes.memory("brief", cwd=other)
    assert "No notes for this folder" in r.out and "leakage.md" in r.out
    empty = notes.home / "Research/zzyzx"
    empty.mkdir()
    assert "No handoff, resume note or memory" in notes.memory("brief", cwd=empty).out


def test_folders_with_a_common_name_do_not_share_notes(notes):
    """`Research/Other/Code` used to list the notes of any project folder called Code."""
    one, other = notes.home / "Research/One/Code", notes.home / "Research/Other/Code"
    write(notes.home / ".claude/projects" / memory.slug(one) / "memory/private.md", "about One\n")
    for folder in (one, other):
        folder.mkdir(parents=True)
    assert "private.md" in notes.memory("list", cwd=one).out and "private.md" in notes.memory("brief", cwd=one).out
    assert "private.md" not in notes.memory("list", cwd=other).out + notes.memory("brief", cwd=other).out
    moved = notes.home / "Research/new/Demo"
    moved.mkdir(parents=True)
    r = notes.memory("list", cwd=moved)
    assert "No notes for this folder" in r.out and "leakage.md" in r.out  # a distinctive name still helps


def test_brief_respects_zones_and_sensitive_names(notes):
    r = notes.memory("brief", cwd=notes.home / "Work/Client")
    assert "api_token" not in r.out and "leakage" not in r.out and "do not print" not in r.out


@requires_git
def test_brief_says_how_old_the_handoff_is(notes):
    from conftest import git

    git(notes.demo, "init", "-q")
    git(notes.demo, "commit", "-q", "--allow-empty", "-m", "one")
    _handoff(notes, "done")
    assert "commits since" not in notes.memory("brief", cwd=notes.demo).out
    git(notes.demo, "commit", "-q", "--allow-empty", "-m", "two")
    assert "(1 commits since)" in notes.memory("brief", cwd=notes.demo).out


def test_missing_command_in_arei_run_exits_6_without_traceback(ready):
    p = ready.subprocess_cli("run", "--", "arei-nonexistent-command-xyz")
    assert p.returncode == 6 and "command not found" in p.stderr and "Traceback" not in p.stderr


# --------------------------------------------------------------------------- restricted


@pytest.fixture
def restricted(ready):
    ready.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"].update(
        client={"classification": "restricted", "paths": ["${HOME}/Client"]}))
    (ready.home / "Client").mkdir()
    return ready


def test_restricted_launch_fails_closed_without_backend(restricted):
    from arei.restricted import run

    cfg = load_config(restricted.arei)
    with pytest.raises(UnsupportedError) as ei:
        run(cfg, ["echo", "hi"], cwd=restricted.home / "Client")
    assert ei.value.exit_code == 6 and "will not fall back" in (ei.value.hint or "")


def test_restricted_launch_cli_exit_code(restricted):
    p = restricted.subprocess_cli("run", "--", sys.executable, "-c", "print('ran')", cwd=restricted.home / "Client")
    assert p.returncode == 6 and "ran" not in p.stdout


def test_unrestricted_launch_runs_with_zone_env(ready):
    p = ready.subprocess_cli("run", "--", sys.executable, "-c", "import os; print(os.environ['AREI_ZONE'])")
    assert p.returncode == 0 and p.stdout.strip() == "global-infra"


@posix_only
def test_os_user_backend_checks(restricted):
    from arei.restricted import classify, verify_isolation

    personal = restricted.home / "personal-home"
    personal.mkdir()
    restricted.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"]["client"].update(
        isolation={"backend": "os-user", "user": "clientwork", "protected_paths": [str(personal)]}))
    cfg = load_config(restricted.arei)
    v = classify(cfg, restricted.home / "Client")
    assert v.restricted
    # Wrong account and personal files readable: refused, with both reasons.
    problems = verify_isolation(cfg, v, current_user="me")
    assert any("must run as OS account 'clientwork'" in p for p in problems) and any("readable" in p for p in problems)
    # Right account, but the personal home is really readable (checked with access(2), not mocked): refused.
    assert any("readable" in p for p in verify_isolation(cfg, v, current_user="clientwork"))
    # Right account and the personal home unreadable: verified.
    os.chmod(personal, 0o000)
    try:
        if os.access(personal, os.R_OK):  # running as root: permissions do not apply
            pytest.skip("access checks are bypassed for this user")
        assert verify_isolation(cfg, v, current_user="clientwork") == []
    finally:
        os.chmod(personal, 0o700)


def test_os_user_backend_requires_protected_paths(restricted):
    restricted.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"]["client"].update(
        isolation={"backend": "os-user", "user": "clientwork"}))
    assert restricted.cli("validate").code == 2


def test_os_user_backend_is_unsupported_on_windows(restricted, monkeypatch):
    from arei import restricted as r

    restricted.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"]["client"].update(
        isolation={"backend": "os-user", "user": "clientwork", "protected_paths": ["~/nothing"]}))
    cfg = load_config(restricted.arei)
    monkeypatch.setattr(r, "IS_WINDOWS", True)
    problems = r.verify_isolation(cfg, r.classify(cfg, restricted.home / "Client"), current_user="clientwork")
    assert problems and "unsupported on this platform" in problems[0]


def test_isolation_only_allowed_on_restricted_zones(ready):
    ready.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"]["global-infra"].update(isolation={"backend": "os-user", "user": "x", "protected_paths": ["~/x"]}))
    assert ready.cli("validate").code == 2


def test_profile_marks_project_restricted(ready):
    p = ready.home / "Secret"
    p.mkdir()
    ready.add_project(p, "restricted", pid="secret")
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    proc = subprocess.run([sys.executable, "-c", "import sys; from arei.cli import main; sys.exit(main(['run','--','true']))"],
                          cwd=p, env=env, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 6
