"""Profile-scoped skills: linked only where asked, and only AREI's links are touched."""

from __future__ import annotations

import shutil

import pytest
from conftest import git, posix_only, write

pytestmark = posix_only  # project skill links are symlinks

LINKS = (".claude/skills/cloud", ".agents/skills/cloud")


def skill(root, name: str):
    write(root / name / "SKILL.md", f"---\nname: {name}\ndescription: test\n---\n")
    return root / name


@pytest.fixture
def world(ready):
    skill(ready.home / ".agents" / "skill-library", "cloud")
    write(ready.arei / "profiles" / "cloudy.yaml", "schema_version: 3\nname: cloudy\nmcps: []\nskills: [cloud]\n")
    ready.proj = ready.repo("svc")
    ready.add_project(ready.proj, "cloudy", pid="svc")
    return ready


def apply(world):
    r = world.cli("apply")
    assert r.code == 0, r.out + r.err
    return r.out


def linked(world, root=None):
    return [(root or world.proj) / rel for rel in LINKS if ((root or world.proj) / rel).is_symlink()]


def test_linked_in_the_project_only_and_idempotent(world):
    other = world.repo("other")
    world.add_project(other, "scholarly-writing", pid="other")
    assert "skill cloud @ svc" in apply(world)
    assert len(linked(world)) == 2 and (world.proj / LINKS[0] / "SKILL.md").is_file()
    assert not linked(world, other)
    assert not (world.home / ".claude" / "skills" / "cloud").exists()
    assert "No changes." in apply(world)
    assert git(world.proj, "status", "--porcelain").strip() == ""  # excluded from Git, locally


def test_dry_run_writes_nothing(world):
    r = world.cli("plan")
    assert r.code == 0 and "skill cloud @ svc" in r.out
    assert not linked(world) and not (world.arei / "state" / "skill-links.json").exists()


def test_status_reports_drift_and_apply_repairs_it(world):
    apply(world)
    (world.proj / LINKS[0]).unlink()
    assert world.cli("status").code == 8
    apply(world)
    assert len(linked(world)) == 2 and world.cli("status").code == 0


def test_detaching_the_profile_removes_only_arei_links(world):
    keep = skill(world.proj / ".claude" / "skills", "mine")
    apply(world)
    world.edit_yaml("projects.yaml", lambda d: d["projects"][0].update(profiles=[]))
    apply(world)
    assert not linked(world) and (keep / "SKILL.md").is_file()
    assert not (world.proj / ".agents").exists()  # folders AREI emptied are removed


def test_removing_the_project_and_uninstall_clean_up(world):
    apply(world)
    assert world.cli("project", "remove", "svc").code == 0
    apply(world)
    assert not linked(world)
    world.add_project(world.proj, "cloudy", pid="svc")
    apply(world)
    r = world.cli("uninstall")
    assert r.code == 0, r.err
    assert not linked(world)


def test_real_directory_is_never_replaced(world):
    mine = skill(world.proj / ".claude" / "skills", "cloud")
    out = apply(world)
    assert "something AREI does not own" in out
    assert not mine.is_symlink() and (world.proj / LINKS[1]).is_symlink()


def test_link_the_user_repointed_is_left_alone(world):
    apply(world)
    elsewhere = skill(world.home / "elsewhere", "cloud")
    link = world.proj / LINKS[0]
    link.unlink()
    link.symlink_to(elsewhere)
    world.edit_yaml("projects.yaml", lambda d: d["projects"][0].update(profiles=[]))
    apply(world)
    assert link.is_symlink() and link.resolve() == elsewhere.resolve()


def test_existing_correct_link_is_adopted_then_owned(world):
    link = world.proj / LINKS[0]
    link.parent.mkdir(parents=True)
    link.symlink_to(world.home / ".agents" / "skill-library" / "cloud")
    apply(world)
    world.edit_yaml("projects.yaml", lambda d: d["projects"][0].update(profiles=[]))
    apply(world)
    assert not link.is_symlink()


def test_skill_still_installed_globally_is_reported_not_linked(world):
    skill(world.home / ".agents" / "skills", "cloud")
    assert "still installed globally" in apply(world)
    assert not linked(world)
    assert "still installed globally" in world.cli("doctor").out


def test_missing_source_warns_and_keeps_working(world):
    shutil.rmtree(world.home / ".agents" / "skill-library" / "cloud")
    assert "lists skill 'cloud' but it is not in" in apply(world)


def test_globally_mirrored_skills_are_never_scoped(world):
    world.edit_yaml("registry/skills.yaml", lambda d: d.update(custom_skills=[{"name": "cloud"}]))
    apply(world)
    assert not linked(world)


def test_missing_project_keeps_its_links_recorded(world):
    apply(world)
    moved = world.home / "moved"
    world.proj.rename(moved)
    apply(world)
    moved.rename(world.proj)
    world.edit_yaml("projects.yaml", lambda d: d["projects"][0].update(profiles=[]))
    apply(world)
    assert not linked(world)


def test_home_project_does_not_make_the_skill_global(world):
    world.add_project(world.home, "cloudy", pid="home")
    out = apply(world)
    assert "home directory is global" in out
    assert not (world.home / ".claude" / "skills" / "cloud").exists()
    assert not (world.home / ".agents" / "skills" / "cloud").exists()


def test_skills_folder_that_is_itself_global_is_refused(world):
    shared = world.home / ".claude" / "skills"
    shared.mkdir(parents=True, exist_ok=True)
    (world.proj / ".claude").mkdir()
    (world.proj / ".claude" / "skills").symlink_to(shared)
    assert "is a global one" in apply(world)
    assert not (shared / "cloud").exists()
