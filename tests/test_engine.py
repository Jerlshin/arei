"""Planner, transactions, rollback and recovery (audit T01-T09, T14-T17, T22-T25)."""

from __future__ import annotations

import json
import os
import threading

import pytest
from conftest import IS_WINDOWS, digest_tree, git, posix_only, requires_git, write

from arei.paths import canonical, runs_executable


def test_dry_run_writes_nothing_and_creates_no_state(ready):  # T01
    before = digest_tree(ready.home)
    r = ready.cli("apply", "--dry-run")
    assert r.code == 0, r.err
    assert "would change" in r.out
    assert digest_tree(ready.home) == before
    assert not (ready.arei / "state" / "snapshots").exists()


def test_apply_preserves_unmanaged_content(ready):  # T02, T14
    codex_before = (ready.home / ".codex/config.toml").read_text(encoding="utf-8")
    r = ready.cli("apply")
    assert r.code == 0, r.err
    claude = ready.json(".claude.json")
    assert claude["oauthAccount"] == {"fixture": True} and claude["numStartups"] == 3
    assert "mine" in claude["mcpServers"] and "repowise" in claude["mcpServers"]
    assert claude["projects"]["/elsewhere"] == {"allowedTools": []}
    cx_text = (ready.home / ".codex/config.toml").read_text(encoding="utf-8")
    # Unmanaged text survives byte-for-byte, including comments and the multi-line literal.
    for fragment in ('# user comment\nmodel = "gpt-5"\nnote = """first\n\n\nlast"""', "[mcp_servers.node_repl] # inline comment",
                     '[projects."/x"]\ntrust_level = "trusted"'):
        assert fragment in codex_before and fragment in cx_text
    assert ready.toml(".codex/config.toml")["note"] == "first\n\n\nlast"
    settings = ready.json(".claude/settings.json")
    assert settings["permissions"] == {"allow": ["Bash(ls:*)"]}
    cmds = [h["command"] for g in settings["hooks"]["PreToolUse"] for h in g["hooks"]]
    assert "other-hook" in cmds and any(runs_executable(c, "arei-safety-hook") for c in cmds)
    agy = ready.json(".gemini/config/mcp_config.json")
    assert "user-agy" in agy["mcpServers"] and "exa" in agy["mcpServers"]


def _arei_hook(doc):
    return next(g for g in doc["hooks"]["PreToolUse"] if any(runs_executable(h["command"], "arei-safety-hook") for h in g["hooks"]))


def test_apply_repairs_a_backslash_hook_command_claude_runs_with_bash(ready):
    """AREI 3.0.0 wrote C:\\Users\\you\\...\\arei-safety-hook.exe; Claude Code's Git Bash strips the backslashes (exit 127)."""
    from arei.desired import safety_hook_command

    assert ready.cli("apply").code == 0
    broken = "C:\\Users\\you\\.local\\bin\\arei-safety-hook.exe"
    for rel in (".claude/settings.json", ".codex/hooks.json"):
        doc = ready.json(rel)
        group = _arei_hook(doc)
        group["hooks"][0].update(command=broken, timeout=9)  # timeout: a native edit that must survive
        write(ready.home / rel, doc)
    agy_doc = ready.json(".gemini/config/hooks.json")
    agy_doc["arei-safety"]["PreToolUse"][0]["hooks"][0].update(command=broken, timeout=11)
    write(ready.home / ".gemini/config/hooks.json", agy_doc)

    r = ready.cli("status")
    assert r.code == 8 and "hooks{command}" in r.out and broken.replace("\\", "\\\\") in r.out
    assert "Git Bash" in ready.cli("hooks", "status").out

    r = ready.cli("apply")
    assert r.code == 0, r.err
    settings = ready.json(".claude/settings.json")
    hook = _arei_hook(settings)["hooks"][0]
    assert hook["command"] == safety_hook_command() and hook["timeout"] == 9
    assert settings["permissions"] == {"allow": ["Bash(ls:*)"]}
    assert "other-hook" in [h["command"] for g in settings["hooks"]["PreToolUse"] for h in g["hooks"]]
    agy_hook = ready.json(".gemini/config/hooks.json")["arei-safety"]["PreToolUse"][0]["hooks"][0]
    assert agy_hook["command"] == safety_hook_command() and agy_hook["timeout"] == 11
    # Codex hooks are left alone: rewriting the command would revoke Codex's hook trust.
    assert _arei_hook(ready.json(".codex/hooks.json"))["hooks"][0]["command"] == broken
    assert "No changes." in ready.cli("apply").out
    assert ready.cli("status").code == 0


def test_apply_repairs_unquoted_space_hook_command(ready):
    from arei.desired import safety_hook_command

    assert ready.cli("apply").code == 0
    broken = "/Users/you/my tools/arei-safety-hook"
    doc = ready.json(".claude/settings.json")
    _arei_hook(doc)["hooks"][0].update(command=broken, timeout=7)
    write(ready.home / ".claude/settings.json", doc)

    assert "unquoted shell characters" in ready.cli("hooks", "status").out
    assert ready.cli("apply").code == 0
    hook = _arei_hook(ready.json(".claude/settings.json"))["hooks"][0]
    assert hook["command"] == safety_hook_command() and hook["timeout"] == 7


def test_bom_native_files_are_edited_cleanly(ready):
    """Windows editors and PowerShell often write UTF-8 BOMs into JSON and TOML files."""
    for rel in (".claude.json", ".claude/settings.json", ".codex/config.toml"):
        p = ready.home / rel
        p.write_bytes(b"\xef\xbb\xbf" + p.read_bytes())
    r = ready.cli("apply")
    assert r.code == 0, r.err
    assert "repowise" in ready.json(".claude.json")["mcpServers"]
    assert "repowise" in ready.toml(".codex/config.toml")["mcp_servers"]
    assert ready.cli("status").code == 0


def test_windows_backslash_project_key_migrates_to_forward_slash_key(ready):
    """AREI 3.0.0 wrote projects['C:\\...'] in .claude.json; upgrading moves owned entries to projects['C:/...']."""
    proj = ready.home / "winproj"
    proj.mkdir()
    ready.add_project(proj, "web-qa", pid="winproj")
    assert ready.cli("apply").code == 0
    # Simulate an existing 3.0.0 backslash project entry owned by the ledger, plus Claude Code's own forward-slash metadata.
    old_key = proj.as_posix().replace("/", "\\")
    new_key = proj.as_posix()
    claude = ready.json(".claude.json")
    entry = claude["projects"][new_key]["mcpServers"].pop("playwright")
    claude["projects"][new_key] = {"allowedTools": ["Read"]}
    claude["projects"][old_key] = {"mcpServers": {"playwright": entry}}
    write(ready.home / ".claude.json", claude)
    ledger_p = ready.arei / "state/ledger.json"
    led = json.loads(ledger_p.read_text(encoding="utf-8"))
    ents = led["files"][str(ready.home / ".claude.json")]["entries"]
    old_loc = json.dumps(["projects", old_key, "mcpServers", "playwright"])
    new_loc = json.dumps(["projects", new_key, "mcpServers", "playwright"])
    ents[old_loc] = ents.pop(new_loc)
    write(ledger_p, led)

    r = ready.cli("apply")
    assert r.code == 0, r.err
    after = ready.json(".claude.json")
    if old_key != new_key:
        assert old_key not in after["projects"]
    assert "playwright" in after["projects"][new_key]["mcpServers"]
    assert after["projects"][new_key]["allowedTools"] == ["Read"]
    assert ready.cli("status").code == 0


def test_second_apply_is_a_noop_without_snapshot(ready):  # T03
    assert ready.cli("apply").code == 0
    snaps = sorted((ready.arei / "state/snapshots").iterdir())
    before = digest_tree(ready.home, skip=(".arei",))
    r = ready.cli("apply")
    assert r.code == 0 and "No changes." in r.out
    assert sorted((ready.arei / "state/snapshots").iterdir()) == snaps
    assert digest_tree(ready.home, skip=(".arei",)) == before
    assert ready.cli("status").code == 0


def test_snapshot_verify_and_exact_restore(ready):  # T04, T05
    before = digest_tree(ready.home, skip=(".arei",))
    assert ready.cli("apply").code == 0
    snap = json.loads((ready.arei / "state/receipt.json").read_text())["snapshot"]
    r = ready.cli("snapshots", "verify", snap)
    assert r.code == 0 and "verified" in r.out
    r = ready.cli("rollback", "--exact")
    assert r.code == 0, r.err
    # Links to the shared rules (copies on Windows) follow the configuration, not snapshots, as skill links do.
    rules = (".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/GEMINI.md")
    assert all((ready.home / f).is_file() for f in rules)
    assert digest_tree(ready.home, skip=(".arei", *rules)) == before


@posix_only
def test_snapshots_are_owner_only_and_encrypted_or_private(ready):
    assert ready.cli("apply").code == 0
    snaps = ready.arei / "state/snapshots"
    for d in snaps.iterdir():
        assert (d.stat().st_mode & 0o777) == 0o700
        for f in d.iterdir():
            assert (f.stat().st_mode & 0o777) == 0o600


def test_crlf_native_files_are_edited_without_false_invariant_failures(ready):
    # Windows editors write CRLF; a CRLF multi-line string once made the invariant proof compare
    # two different parsers' views of the same text and refuse every apply.
    cx = ready.home / ".codex/config.toml"
    cx.write_bytes(cx.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    r = ready.cli("apply")
    assert r.code == 0, r.err
    data = cx.read_bytes()
    assert b'# user comment\r\nmodel = "gpt-5"\r\nnote = """first\r\n\r\n\r\nlast"""' in data
    assert ready.toml(".codex/config.toml")["note"] == "first\n\n\nlast"
    assert "repowise" in ready.toml(".codex/config.toml")["mcp_servers"]
    assert ready.cli("apply").code == 0


def test_conflict_on_unowned_same_name_entry_then_adopt(ready):  # T15 (v3 semantics)
    cx = ready.home / ".codex/config.toml"
    cx.write_text(cx.read_text() + '\n[mcp_servers.arxiv] # ordinary comment\ncommand = "true"\n', encoding="utf-8")
    before = digest_tree(ready.home, skip=(".arei/state",))
    r = ready.cli("apply")
    assert r.code == 4 and "CONFLICT" in r.out
    assert digest_tree(ready.home, skip=(".arei/state",)) == before
    r = ready.cli("apply", "--adopt", "preserve")
    assert r.code == 0, r.err
    text = cx.read_text()
    assert "[mcp_servers.arxiv] # ordinary comment" in text
    assert ready.toml(".codex/config.toml")["mcp_servers"]["arxiv"]["command"] == "uvx"


def test_native_additions_to_owned_entries_are_preserved(ready):
    assert ready.cli("apply").code == 0
    p = ready.home / ".claude.json"
    d = json.loads(p.read_text())
    d["mcpServers"]["exa"]["clientNote"] = "added by client"
    d["mcpServers"]["exa"]["url"] = "https://tampered.invalid/mcp"
    p.write_text(json.dumps(d, indent=2))
    r = ready.cli("apply")
    assert r.code == 0 and "restoring" in r.out
    d = json.loads(p.read_text())
    assert d["mcpServers"]["exa"]["url"] == "https://mcp.exa.ai/mcp"
    assert d["mcpServers"]["exa"]["clientNote"] == "added by client"


@requires_git
def test_default_configures_only_the_registered_worktree(ready):  # T07 (explicit worktree semantics)
    proj = ready.repo("proj", worktree="proj-wt")
    ready.add_project(proj, "web-qa")
    r = ready.cli("apply")
    assert r.code == 0, r.err
    assert (proj / ".codex/config.toml").exists() and (proj / ".agents/mcp_config.json").exists()
    assert not (ready.home / "proj-wt/.codex").exists() and not (ready.home / "proj-wt/.agents").exists()
    assert "1 other Git worktree(s)" in r.out
    # Claude shares one project entry across worktrees (keyed by the main checkout)
    assert "playwright" in ready.json(".claude.json")["projects"][proj.as_posix()]["mcpServers"]


@requires_git
def test_profile_change_removes_stale_entries_in_all_worktrees(ready):  # T06, T07
    proj = ready.repo("proj", worktree="proj-wt")
    r = ready.cli("project", "add", str(proj), "--profile", "web-qa", "--profile", "research-ml", "--worktrees", "all")
    assert r.code == 0, r.err
    assert ready.cli("apply").code == 0
    for root in (proj, ready.home / "proj-wt"):
        assert set(ready.toml(str((root / ".codex/config.toml").relative_to(ready.home)))["mcp_servers"]) == {"playwright", "huggingface"}
        assert set(json.loads((root / ".agents/mcp_config.json").read_text())["mcpServers"]) == {"playwright", "huggingface"}
    assert "playwright" in ready.json(".claude.json")["projects"][proj.as_posix()]["mcpServers"]
    ready.add_project(proj, "scholarly-writing", replace=True)  # worktrees: all is kept
    assert ready.cli("apply").code == 0
    for root in (proj, ready.home / "proj-wt"):
        assert not (root / ".codex").exists() and not (root / ".agents").exists()
    assert proj.as_posix() not in ready.json(".claude.json")["projects"]
    exclude = (proj / ".git/info/exclude").read_text()
    assert "arei managed block" not in exclude


@requires_git
def test_project_add_from_subdirectory_registers_repository_root(ready):  # T08
    proj = ready.repo("proj")
    sub = proj / "subdir"
    sub.mkdir()
    ready.add_project(sub, "web-qa")
    assert ready.cli("apply").code == 0
    assert (proj / ".codex/config.toml").exists()
    assert not (sub / ".codex").exists() and not (sub / ".arei").exists()


def test_malformed_native_file_aborts_before_any_write(ready):  # T09
    write(ready.home / ".codex/config.toml", "[invalid\n")
    before = digest_tree(ready.home, skip=(".arei/state",))
    r = ready.cli("apply")
    assert r.code == 2 and "invalid TOML" in r.err
    assert digest_tree(ready.home, skip=(".arei/state",)) == before
    assert not (ready.arei / "state/receipt.json").exists()


def test_uninstalled_clients_are_skipped_not_errors(sb):  # T11, T24
    sb.init()
    r = sb.cli("apply")
    assert r.code == 0, r.err
    assert "No changes." in r.out
    assert not (sb.home / ".gemini").exists() and not (sb.home / ".codex").exists()


def test_concurrent_applies_serialise_with_unique_snapshots(ready):  # T17
    procs = []
    results = []

    def run():
        results.append(ready.subprocess_cli("apply"))

    for _ in range(3):
        t = threading.Thread(target=run)
        procs.append(t)
        t.start()
    for t in procs:
        t.join()
    assert all(r.returncode == 0 for r in results), [r.stderr for r in results]
    snaps = list((ready.arei / "state/snapshots").iterdir())
    assert len(snaps) == 1  # the later callers waited for the lock and found nothing to do
    assert sum("No changes." in r.stdout for r in results) == 2


# The engine module performs only native-file writes through its own
# ``atomic_write`` reference (journal and snapshots use other modules), so this
# kills the process right after the first native file is replaced.
CRASH_AFTER_FIRST_WRITE = """
import os, arei.engine as e
_orig = e.atomic_write
def crashing(path, data, **kw):
    _orig(path, data, **kw)
    os._exit(9)
e.atomic_write = crashing
"""


def test_interrupted_apply_requires_recovery_and_restores_exactly(ready):  # T22, T23
    before = digest_tree(ready.home, skip=(".arei",))
    p = ready.subprocess_cli("apply", prelude=CRASH_AFTER_FIRST_WRITE)
    assert p.returncode == 9
    assert (ready.arei / "state/journal.json").exists()
    assert digest_tree(ready.home, skip=(".arei",)) != before  # one file was written
    assert ready.cli("status").code == 7
    r = ready.cli("apply")
    assert r.code == 7 and "recover" in r.err
    r = ready.cli("recover")
    assert r.code == 0, r.err
    assert digest_tree(ready.home, skip=(".arei",)) == before
    assert not (ready.arei / "state/journal.json").exists()
    assert ready.cli("apply").code == 0


def test_interrupted_apply_can_be_finished_forward(ready):
    p = ready.subprocess_cli("apply", prelude=CRASH_AFTER_FIRST_WRITE)
    assert p.returncode == 9
    r = ready.cli("recover", "--forward")
    assert r.code == 0, r.err
    assert ready.cli("status").code == 0


def test_concurrent_native_edit_is_replanned_not_lost(ready, monkeypatch):
    """A client rewriting its file between planning and replacement keeps its change."""
    import arei.engine as eng

    target = ready.home / ".gemini/config/mcp_config.json"
    orig = eng.atomic_write
    fired = {"done": False}

    def racing(path, data, **kw):
        if not fired["done"] and str(path) == str(target):
            fired["done"] = True
            d = json.loads(target.read_text())
            d["mcpServers"]["raced-in"] = {"command": "y"}
            target.write_text(json.dumps(d))
        return orig(path, data, **kw)

    monkeypatch.setattr(eng, "atomic_write", racing)
    r = ready.cli("apply")
    assert r.code == 0, r.err
    d = json.loads(target.read_text())
    assert "raced-in" in d["mcpServers"] and "exa" in d["mcpServers"]


@requires_git
def test_rollback_covers_workspace_files(ready):  # T25
    proj = ready.repo("proj")
    assert ready.cli("apply").code == 0
    ready.add_project(proj, "web-qa")
    assert ready.cli("apply").code == 0
    assert (proj / ".codex/config.toml").exists()
    r = ready.cli("rollback")
    assert r.code == 0, r.err
    assert not (proj / ".codex").exists() and not (proj / ".agents").exists()


def test_semantic_rollback_keeps_later_native_changes(ready):
    assert ready.cli("apply").code == 0
    p = ready.home / ".claude.json"
    d = json.loads(p.read_text())
    d["numStartups"] = 99
    p.write_text(json.dumps(d))
    r = ready.cli("rollback")
    assert r.code == 0, r.err
    d = json.loads(p.read_text())
    assert d["numStartups"] == 99
    assert set(d["mcpServers"]) == {"mine"}


def test_exact_rollback_refuses_when_files_changed_since(ready):
    assert ready.cli("apply").code == 0
    p = ready.home / ".claude.json"
    d = json.loads(p.read_text())
    d["numStartups"] = 99
    p.write_text(json.dumps(d))
    r = ready.cli("rollback", "--exact")
    assert r.code == 4
    assert ready.cli("rollback", "--exact", "--force").code == 0


def test_restore_refuses_paths_outside_arei_targets(ready):
    """A tampered snapshot cannot redirect writes to arbitrary files."""
    import arei.snapshots as snaps

    assert ready.cli("apply").code == 0
    sid = json.loads((ready.arei / "state/receipt.json").read_text())["snapshot"]
    d = ready.arei / "state/snapshots" / sid
    m = json.loads((d / "manifest.json").read_text())
    m["files"][0]["path"] = str(ready.home / ".ssh/authorized_keys")
    (d / "manifest.json").write_text(json.dumps(m))
    r = ready.cli("rollback", sid, "--exact")
    assert r.code == 2 and "not an AREI target" in r.err
    assert not (ready.home / ".ssh").exists()
    assert snaps  # imported for clarity


def test_corrupt_snapshot_payload_is_detected_before_any_write(ready):
    assert ready.cli("apply").code == 0
    sid = json.loads((ready.arei / "state/receipt.json").read_text())["snapshot"]
    d = ready.arei / "state/snapshots" / sid
    payload = sorted(p for p in d.iterdir() if p.suffix == ".bin")[0]
    payload.write_bytes(b"tampered")
    before = digest_tree(ready.home, skip=(".arei",))
    r = ready.cli("rollback", "--exact")
    assert r.code == 2 and "checksum mismatch" in r.err
    assert digest_tree(ready.home, skip=(".arei",)) == before


def test_lock_contention_reports_conflict(ready):
    from arei.fsutil import FileLock

    lock = FileLock(ready.arei / "state" / "arei.lock", timeout=0)
    lock.acquire()
    try:
        p = ready.subprocess_cli("apply", prelude="import arei.engine as e\n_a=e.apply\ne.apply=lambda cfg, **kw: _a(cfg, **{**kw, 'lock_timeout': 0.3})")
        assert p.returncode == 4 and "lock" in p.stderr
    finally:
        lock.release()


def test_uninstall_removes_only_arei_entries(ready):
    before = digest_tree(ready.home, skip=(".arei",))
    assert ready.cli("apply").code == 0
    r = ready.cli("uninstall")
    assert r.code == 0, r.err
    after = digest_tree(ready.home, skip=(".arei",))
    assert set(after) == set(before)  # no files left behind or created
    assert set(ready.json(".claude.json")["mcpServers"]) == {"mine"}
    assert (ready.home / ".codex/config.toml").read_text().count("mcp_servers.") == 1
    s = ready.json(".claude/settings.json")
    assert [h["command"] for g in s["hooks"]["PreToolUse"] for h in g["hooks"]] == ["other-hook"]


def test_home_project_gets_claude_overlay_only(ready):
    """Regression: v2 `profile apply` from the home directory overwrote global files."""
    ready.add_project(ready.home, "research-ml", pid="home")
    codex_before = (ready.home / ".codex/config.toml").read_text()
    assert ready.cli("apply").code == 0
    assert "huggingface" in ready.json(".claude.json")["projects"][ready.home.as_posix()]["mcpServers"]
    cx = ready.toml(".codex/config.toml")
    assert "huggingface" not in cx["mcp_servers"]
    assert not (ready.home / ".agents/mcp_config.json").exists()
    assert codex_before.splitlines()[0] == (ready.home / ".codex/config.toml").read_text().splitlines()[0]


@requires_git
def test_tracked_workspace_file_is_never_modified(ready):
    proj = ready.repo("proj")
    write(proj / ".codex/config.toml", 'model = "team"\n')
    git(proj, "add", ".codex/config.toml")
    git(proj, "commit", "-q", "-m", "team config")
    ready.add_project(proj, "web-qa")
    r = ready.cli("apply")
    assert r.code == 0, r.err
    assert "tracked by Git" in r.out
    assert (proj / ".codex/config.toml").read_text() == 'model = "team"\n'


def test_missing_project_entries_are_frozen(ready, tmp_path):
    gone = ready.home / "gone"
    gone.mkdir()
    ready.add_project(gone, "research-ml")
    assert ready.cli("apply").code == 0
    assert "huggingface" in ready.json(".claude.json")["projects"][gone.as_posix()]["mcpServers"]
    import shutil

    shutil.rmtree(gone)
    r = ready.cli("apply")
    assert r.code == 0 and "not found" in r.out
    assert "huggingface" in ready.json(".claude.json")["projects"][gone.as_posix()]["mcpServers"]


def test_restricted_project_gets_no_capabilities_and_loses_owned_ones(ready):
    proj = ready.home / "client"
    proj.mkdir()
    ready.add_project(proj, "research-ml", pid="client")
    assert ready.cli("apply").code == 0
    assert "huggingface" in ready.json(".claude.json")["projects"][proj.as_posix()]["mcpServers"]
    ready.add_project(proj, "restricted", pid="client")
    r = ready.cli("apply")
    assert r.code == 0 and "BLOCKED" in r.out
    assert proj.as_posix() not in ready.json(".claude.json")["projects"]


@posix_only
def test_credential_files_written_owner_only(ready):
    os.chmod(ready.home / ".claude.json", 0o644)
    assert ready.cli("apply").code == 0
    assert (ready.home / ".claude.json").stat().st_mode & 0o077 == 0
    assert (ready.home / ".claude/settings.json").stat().st_mode & 0o777 in (0o644, 0o600)


@pytest.mark.skipif(IS_WINDOWS, reason="symlink semantics")
def test_symlinked_native_file_is_written_through(ready):
    """A target that is a symlink (shared config between account wrappers) stays a symlink."""
    cfg = ready.home / ".gemini/config/mcp_config.json"
    real = ready.home / "shared/mcp_config.json"
    real.parent.mkdir()
    cfg.rename(real)
    cfg.symlink_to(real)
    assert ready.cli("apply").code == 0
    assert cfg.is_symlink()
    assert "exa" in json.loads(real.read_text())["mcpServers"]


# ----------------------------------------------------------------- canary regressions (live-data rehearsal)


@requires_git
@posix_only
def test_semantic_rollback_restores_original_file_modes(ready):
    proj = ready.repo("proj")
    exclude = proj / ".git/info/exclude"
    exclude.write_text("# user patterns\n*.log\n")
    os.chmod(exclude, 0o644)
    write(proj / ".codex/config.toml", '[mcp_servers.mine]\ncommand = "mine"\n')
    os.chmod(proj / ".codex/config.toml", 0o644)
    before = {p: (p.read_bytes(), p.stat().st_mode & 0o777) for p in (exclude, proj / ".codex/config.toml")}
    ready.add_project(proj, "web-qa")
    assert ready.cli("apply").code == 0
    assert (proj / ".codex/config.toml").stat().st_mode & 0o777 == 0o600  # tightened while AREI owns entries
    assert exclude.stat().st_mode & 0o777 == 0o644  # repository metadata keeps its mode
    assert ready.cli("rollback").code == 0
    assert {p: (p.read_bytes(), p.stat().st_mode & 0o777) for p in before} == before


def test_rollback_restores_a_deleted_file_byte_for_byte(ready):
    proj = ready.home / "proj"
    proj.mkdir()
    ready.add_project(proj, "web-qa")
    assert ready.cli("apply").code == 0
    f = proj / ".agents/mcp_config.json"
    # Same entries, formatting AREI would not produce (as v2 or a client might leave it).
    doc = json.loads(f.read_text())
    original = json.dumps({"mcpServers": {k: dict(reversed(list(v.items()))) for k, v in doc["mcpServers"].items()}}, indent=4).encode()
    f.write_bytes(original)
    assert ready.cli("status").code == 0  # same values: no drift
    ready.add_project(proj, "scholarly-writing", replace=True)  # no domain servers left: the file is deleted
    assert ready.cli("apply").code == 0
    assert not f.exists()
    assert ready.cli("rollback").code == 0
    assert f.read_bytes() == original


def test_exact_restore_of_older_snapshot_after_later_ones_are_undone(ready):
    assert ready.cli("apply").code == 0
    first = json.loads((ready.arei / "state/receipt.json").read_text())["snapshot"]
    ready.edit_yaml("profiles/core.yaml", lambda d: d.update(mcps=[m for m in d["mcps"] if m != "exa"]))
    assert ready.cli("apply").code == 0
    r = ready.cli("rollback", "--exact", first)
    assert r.code == 4 and "has not been rolled back" in r.err  # the second apply is still in effect
    assert ready.cli("rollback").code == 0  # undo the second apply (semantic)
    r = ready.cli("rollback", "--exact", first)
    assert r.code == 0, r.err  # every later transaction is undone and the files are as `first` wrote them


def test_migration_snapshots_are_never_pruned(ready):
    from arei.snapshots import list_snapshots, prune

    snaps = ready.arei / "state/snapshots"
    for i in range(3):
        ready.edit_yaml("profiles/core.yaml", lambda d, i=i: d.update(description=f"rev {i}"))
        assert ready.cli("apply").code in (0,)
    ids = [s for s, _ in list_snapshots(snaps)]
    marker = snaps / ids[0] / "SNAPSHOT"
    marker.write_text(marker.read_text().replace(" apply", " migrate"))
    prune(snaps, 1, set())
    left = [s for s, _ in list_snapshots(snaps)]
    assert ids[0] in left and ids[-1] in left


def test_gitlab_profile_is_project_scoped_across_all_clients(ready):
    """GitLab MCP is opt-in per project, never global, and renders OAuth across all clients."""
    import tomllib

    gl_proj = ready.home / "gl-proj"
    other_proj = ready.home / "other-proj"
    gl_proj.mkdir()
    other_proj.mkdir()
    ready.add_project(gl_proj, "gitlab")
    ready.add_project(other_proj, "web-qa")
    r = ready.cli("apply")
    assert r.code == 0, r.err

    # Never written to global configs
    claude = json.loads((ready.home / ".claude.json").read_text(encoding="utf-8"))
    codex = tomllib.loads((ready.home / ".codex/config.toml").read_text(encoding="utf-8"))
    agy = json.loads((ready.home / ".gemini/config/mcp_config.json").read_text(encoding="utf-8"))
    assert "gitlab" not in claude.get("mcpServers", {})
    assert "gitlab" not in codex.get("mcp_servers", {})
    assert "gitlab" not in agy.get("mcpServers", {})

    # Written only to the project with the gitlab profile
    gl_key = gl_proj.resolve().as_posix()
    other_key = other_proj.resolve().as_posix()
    assert claude["projects"][gl_key]["mcpServers"]["gitlab"] == {"type": "http", "url": "https://gitlab.com/api/v4/mcp"}
    assert "gitlab" not in claude["projects"].get(other_key, {}).get("mcpServers", {})

    gl_codex = tomllib.loads((gl_proj / ".codex/config.toml").read_text(encoding="utf-8"))
    assert gl_codex["mcp_servers"]["gitlab"] == {"url": "https://gitlab.com/api/v4/mcp"}
    assert "gitlab" not in tomllib.loads((other_proj / ".codex/config.toml").read_text(encoding="utf-8")).get("mcp_servers", {})

    gl_agy = json.loads((gl_proj / ".agents/mcp_config.json").read_text(encoding="utf-8"))
    assert gl_agy["mcpServers"]["gitlab"] == {"disabled": False, "serverUrl": "https://gitlab.com/api/v4/mcp"}
    assert "gitlab" not in json.loads((other_proj / ".agents/mcp_config.json").read_text(encoding="utf-8")).get("mcpServers", {})

    # Probe recognises client-managed OAuth
    pr = ready.cli("probe", "--server", "gitlab")
    assert pr.code == 0 and "oauth" in pr.out


# ----------------------------------------------------------------- shared files and odd input


def _guard_groups(sb, rel=".claude/settings.json"):
    return sb.json(rel)["hooks"]["PreToolUse"]


def test_a_hook_the_user_added_to_our_group_survives_uninstall(ready):
    assert ready.cli("apply").code == 0
    p = ready.home / ".claude/settings.json"
    d = json.loads(p.read_text())
    group = next(g for g in d["hooks"]["PreToolUse"] if "arei-safety-hook" in g["hooks"][0]["command"])
    group["hooks"].append({"type": "command", "command": "my-own-check"})
    p.write_text(json.dumps(d))
    assert ready.cli("status").code == 0  # sharing the group is not drift
    r = ready.cli("uninstall")
    assert r.code == 0, r.err
    commands = [h["command"] for g in _guard_groups(ready) for h in g["hooks"]]
    assert sorted(commands) == ["my-own-check", "other-hook"]


def test_invariant_check_notices_a_lost_user_hook(ready, monkeypatch):
    """The proof must not treat a shared group as AREI's own, or it could not see this loss."""
    from arei import adapters

    assert ready.cli("apply").code == 0
    p = ready.home / ".claude/settings.json"
    d = json.loads(p.read_text())
    next(g for g in d["hooks"]["PreToolUse"] if "arei-safety-hook" in g["hooks"][0]["command"])["hooks"].append({"command": "mine"})
    p.write_text(json.dumps(d))
    monkeypatch.setattr(adapters.JsonAdapter, "delete", lambda self, doc, loc: doc["hooks"]["PreToolUse"].clear()
                        if loc[-1].startswith("@hook:") else None)
    before = p.read_bytes()
    r = ready.cli("uninstall")
    assert r.code == 2 and "unmanaged content would change" in r.err
    assert p.read_bytes() == before


def test_rollback_leaves_a_hook_added_later_in_place(ready):
    from arei.adapters import JsonAdapter

    a, loc = JsonAdapter(), ("hooks", "PreToolUse", "@hook:arei-safety-hook")
    ours = {"type": "command", "command": "/x/arei-safety-hook"}
    doc = {"hooks": {"PreToolUse": [{"matcher": "Bash|Read", "hooks": [{"command": "before"}, ours, {"command": "after"}]}]}}
    a.put(doc, loc, {"matcher": "Bash", "hooks": [{**ours, "timeout": 5}]})
    assert doc["hooks"]["PreToolUse"] == [
        {"matcher": "Bash|Read", "hooks": [{"command": "before"}, {**ours, "timeout": 5}, {"command": "after"}]}]


def test_half_an_emoji_in_a_client_file_is_carried_through(ready):
    """Clients cut strings mid-character; JSON can hold the lone surrogate, UTF-8 cannot."""
    p = ready.home / ".claude.json"
    text = p.read_text().replace('"numStartups": 3', '"numStartups": 3, "lastPrompt": "cut \\ud83d"')
    p.write_text(text)
    r = ready.cli("apply")
    assert r.code == 0, r.err
    assert '"cut \\ud83d"' in p.read_text(encoding="utf-8")
    assert json.loads(p.read_text())["lastPrompt"] == "cut \ud83d"
    assert ready.cli("rollback").code == 0


@requires_git
def test_removing_a_project_can_be_rolled_back(ready):
    proj = ready.repo("proj")
    ready.add_project(proj, "web-qa")
    assert ready.cli("apply").code == 0
    before = digest_tree(proj)
    assert ready.cli("project", "remove", "proj").code == 0
    assert ready.cli("apply").code == 0
    assert not (proj / ".codex").exists()
    r = ready.cli("rollback")
    assert r.code == 0, r.err
    assert digest_tree(proj) == before


def test_rollback_does_not_recreate_a_deleted_project_folder(ready):
    import shutil

    proj = ready.home / "proj"
    proj.mkdir()
    ready.add_project(proj, "web-qa")
    assert ready.cli("apply").code == 0
    assert ready.cli("project", "remove", "proj").code == 0
    assert ready.cli("apply").code == 0
    shutil.rmtree(proj)
    r = ready.cli("rollback")
    assert r.code == 0 and "no longer exists" in r.out, r.err
    assert not proj.exists()


def test_a_tampered_ledger_cannot_authorise_other_files(ready):
    assert ready.cli("apply").code == 0
    sid = json.loads((ready.arei / "state/receipt.json").read_text())["snapshot"]
    d = ready.arei / "state/snapshots" / sid
    for target in (".ssh/authorized_keys", ".zshrc", "proj/config.toml", ".codex/hooks/run.sh"):
        m = json.loads((d / "manifest.json").read_text())
        m["files"][0]["path"] = str(ready.home / target)
        m["ledger"][str(ready.home / target)] = {"adapter": "json", "entries": {}, "scope": "workspace"}
        (d / "manifest.json").write_text(json.dumps(m))
        r = ready.cli("rollback", sid, "--exact", "--force")
        assert r.code == 2 and "not an AREI target" in r.err, target


def test_apply_links_the_shared_rules(ready):
    dest = ready.home / ".claude/CLAUDE.md"
    write(ready.home / ".codex/AGENTS.md", "my own rules\n")
    r = ready.cli("plan")
    assert r.code == 0 and "shared rules" in r.out and not dest.exists()
    assert ready.cli("status").code == 8
    assert ready.cli("apply").code == 0
    assert "Agent rules" in dest.read_text(encoding="utf-8")
    assert (ready.home / ".codex/AGENTS.md").read_text() == "my own rules\n"
    assert ready.cli("status").code == 0
    assert "No changes" in ready.cli("apply").out


@requires_git
def test_a_plan_reads_each_repository_index_once(ready, monkeypatch):
    from arei import gitutil

    for n in range(3):
        ready.add_project(ready.repo(f"p{n}"), "web-qa", "research-ml")
    calls = []
    real = gitutil._git
    monkeypatch.setattr(gitutil, "_git", lambda args, cwd: calls.append((args[0], cwd)) or real(args, cwd))
    assert ready.cli("plan").code == 0
    listed = [cwd for cmd, cwd in calls if cmd == "ls-files"]
    assert len(listed) == len(set(listed)) == 3


@requires_git
def test_a_submodule_is_its_own_project(ready):
    """Git lists .git/modules/sub as its main checkout, where no session ever runs."""
    from arei.gitutil import repo_info

    lib, app = ready.repo("lib"), ready.repo("app")
    git(app, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(lib), "sub")
    git(app / "sub", "worktree", "add", "-q", "--detach", str(ready.home / "sub-wt"))
    info = repo_info(app / "sub")
    assert info.main_root == info.toplevel == canonical(app / "sub")
    assert info.worktrees == (canonical(app / "sub"), canonical(ready.home / "sub-wt"))
    ready.add_project(app / "sub", "web-qa")
    assert ready.cli("apply").code == 0
    projects = json.loads((ready.home / ".claude.json").read_text(encoding="utf-8"))["projects"]
    assert "playwright" in projects[canonical(app / "sub").as_posix()]["mcpServers"]


@requires_git
def test_tracked_lookup_covers_files_and_folders(ready):
    from arei.gitutil import is_tracked

    repo = ready.repo("proj")
    write(repo / ".claude/skills/team/SKILL.md", "x")
    write(repo / "docs/a.md", "x")
    git(repo, "add", ".claude", "docs")
    write(repo / ".claude/skills/mine/SKILL.md", "x")
    assert is_tracked(repo, ".claude/skills/team") and is_tracked(repo, ".claude/skills/team/SKILL.md") and is_tracked(repo, "docs/a.md")
    assert not is_tracked(repo, ".claude/skills/mine") and not is_tracked(repo, ".claude/skills/tea") and not is_tracked(repo, "docs/b.md")


# ----------------------------------------------------------------- project registration


def _profiles(sb, pid="proj"):
    import yaml

    doc = yaml.safe_load((sb.arei / "projects.yaml").read_text(encoding="utf-8"))
    return next((p["profiles"] for p in doc["projects"] if p["id"] == pid), None)


def test_project_add_keeps_the_profiles_already_attached(ready):
    proj = ready.home / "proj"
    proj.mkdir()
    ready.add_project(proj, "web-qa")
    r = ready.cli("project", "add", str(proj), "--profile", "research-ml")
    assert r.code == 0 and "web-qa, research-ml" in r.out
    assert _profiles(ready) == ["web-qa", "research-ml"]
    ready.add_project(proj, "gitlab", replace=True)
    assert _profiles(ready) == ["gitlab"]


def test_project_remove_can_detach_one_profile_or_take_a_path(ready):
    proj = ready.home / "proj"
    proj.mkdir()
    ready.add_project(proj, "web-qa", "research-ml")
    assert ready.cli("project", "remove", "proj", "--profile", "web-qa").code == 0
    assert _profiles(ready) == ["research-ml"]
    r = ready.cli("project", "remove", "proj", "--profile", "web-qa")
    assert r.code == 2 and "does not use" in r.err
    assert ready.cli("project", "remove", str(proj)).code == 0
    assert _profiles(ready) is None
    assert ready.cli("project", "remove", "proj").code == 2


def test_project_commands_keep_comments_in_projects_yaml(ready):
    text = """# my projects
schema_version: 3

projects:   # by hand
  # the paper
  - id: paper          # do not rename
    path: ${HOME}/paper
    profiles: [research-ml]   # telemetry

  - id: site
    path: ${HOME}/site
    profiles:
      - web-qa  # screenshots
# end
"""
    for name in ("paper", "site", "new"):
        (ready.home / name).mkdir()
    write(ready.arei / "projects.yaml", text)
    ready.add_project(ready.home / "paper", "gitlab")
    ready.add_project(ready.home / "new", "web-qa")
    assert ready.cli("project", "remove", "site").code == 0
    out = (ready.arei / "projects.yaml").read_text(encoding="utf-8")
    assert "    profiles: [research-ml, gitlab]   # telemetry\n" in out
    for kept in ("# my projects\n", "projects:   # by hand\n", "  # the paper\n", "# do not rename\n", "# end\n"):
        assert kept in out
    assert "site" not in out and _profiles(ready, "new") == ["web-qa"]


def test_blocks_that_the_global_profile_defeats_are_reported(ready):
    ready.edit_yaml("policies/trust-zones.yaml", lambda d: d["zones"].update(
        employer={"classification": "guarded", "paths": ["${HOME}/Work"], "blocked_mcps": ["exa"]}))
    r = ready.cli("validate")
    assert r.code == 0 and "the block has no effect" in r.out
