"""What sessions start with: the `arei context` estimate."""

from __future__ import annotations

import json

import pytest
from conftest import requires_git, write

from arei.context import ServerSize, estimate, load_sizes, save_sizes


@pytest.fixture
def world(ready):
    from arei.config import load_config

    assert ready.cli("apply").code == 0
    ready.proj = ready.repo("proj")
    ready.add_project(ready.proj, "web-qa")
    write(ready.home / ".claude/skills/one/SKILL.md", "---\nname: one\ndescription: " + "d" * 95 + "\n---\nbody " * 50)
    write(ready.home / ".agents/skills/one/SKILL.md", "---\nname: one\ndescription: x\n---\n")
    save_sizes(load_config(ready.arei), {"exa": ServerSize(2, 600, 10, 100), "context7": ServerSize(2, 1400, 10, 9000),
                                         "playwright": ServerSize(30, 5500, 200, 0), "gone": ServerSize(1, 1, 1, 1)})
    return ready


def context(sb, *args):
    r = sb.cli("context", *args, "--json")
    assert r.code == 0, r.err
    doc = json.loads(r.out)
    return {what.replace("\\", "/"): tokens for what, tokens in doc["rows"]}, doc


def test_report_adds_up_what_each_client_loads(world):
    rows, doc = context(world, str(world.home))
    rules = estimate((world.arei / "rules/AGENTS.md").read_text(encoding="utf-8"))
    assert rows["shared rules"] == {"claude": rules, "codex": rules, "antigravity": rules}
    assert rows["1 skills"]["claude"] == 25  # "one: " and 95 characters; the body is not listed
    servers = next(v for k, v in rows.items() if k.endswith("MCP servers"))
    assert servers["claude"] == 20 + 100 + 1024  # names, and instructions up to the client's cap
    assert servers["codex"] == 9100 and servers["antigravity"] == 20
    assert doc["total"]["claude"] == rules + 25 + 1144
    assert "playwright" not in doc["servers"]


def test_project_servers_and_instruction_files_count_only_there(world):
    write(world.proj / "AGENTS.md", "a" * 400)
    rows, doc = context(world, str(world.proj))
    assert doc["project"] == "proj" and doc["servers"]["playwright"]["tools"] == 30
    assert rows["~/proj/AGENTS.md"] == {"claude": 100, "codex": 100, "antigravity": 100}
    write(world.proj / "CLAUDE.md", "c" * 40)  # Claude Code then reads this one instead
    rows, _ = context(world, str(world.proj))
    assert rows["~/proj/AGENTS.md"] == {"codex": 100, "antigravity": 100} and rows["~/proj/CLAUDE.md"] == {"claude": 10}


def test_instruction_files_between_the_root_and_the_folder(world):
    sub = world.proj / "service"
    write(world.proj / "AGENTS.md", "a" * 400)
    write(sub / "AGENTS.md", "a" * 40)
    write(sub / "AGENTS.override.md", "a" * 80)
    write(world.proj / ".agents/rules/style.md", "---\ntrigger: always_on\n---\n" + "s" * 27)
    write(world.proj / ".agents/rules/rare.md", "---\ntrigger: manual\n---\ntext")
    rows, _ = context(world, str(sub))
    assert rows["~/proj/AGENTS.md"] == {"claude": 100, "codex": 100, "antigravity": 100}
    assert rows["~/proj/service/AGENTS.md"] == {"claude": 10, "antigravity": 10}  # Codex reads the override instead
    assert rows["~/proj/service/AGENTS.override.md"] == {"codex": 20}
    assert rows["~/proj/.agents/rules/style.md"] == {"antigravity": 14} and not any("rare" in what for what in rows)


def test_text_report_names_what_was_not_measured(world):
    out = world.cli("context", str(world.proj)).out
    assert "Loaded when first used" in out and "playwright 5,500" in out
    assert "Not measured" in out and "tavily" in out.split("Not measured")[1]


def test_a_project_registered_at_home_does_not_claim_the_folders_below(world):
    world.add_project(world.home, "research-ml", pid="home")
    (world.home / "elsewhere").mkdir()
    assert context(world, str(world.home))[1]["project"] == "home"
    assert context(world, str(world.home / "elsewhere"))[1]["project"] is None
    assert "project" not in world.cli("zones", str(world.home / "elsewhere")).out


@requires_git
def test_a_worktree_uses_the_project_of_its_repository(world):
    from conftest import git

    git(world.proj, "worktree", "add", "-q", "--detach", str(world.home / "tree"))
    assert context(world, str(world.home / "tree"))[1]["project"] == "proj"


def test_probe_stores_sizes_and_a_damaged_file_is_ignored(world):
    from arei.config import load_config

    cfg = load_config(world.arei)
    assert "gone" not in load_sizes(cfg) and load_sizes(cfg)["exa"].definitions == 600
    write(world.arei / "state/mcp-sizes.json", "{")
    assert load_sizes(cfg) == {}
    assert world.cli("context", str(world.home)).code == 0
