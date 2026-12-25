"""Compute the single desired state for every native file AREI manages.

One resolver feeds all clients: global profile servers, registered project
intent from ``projects.yaml``, zone and profile blocks, credential gating and
restricted-work refusal. The planner then reconciles native files against it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import scoped_skills
from .adapters import Locator
from .config import Config, ProjectIntent
from .gitutil import RepoInfo, is_tracked, repo_info
from .paths import IS_WINDOWS, canonical, contract_str, find_executable, hook_command, is_within, real_home
from .render import render

HOOK_SUFFIX = "arei-safety-hook"
CLAUDE_HOOK_MATCHER = "Bash|PowerShell|Read|Grep"
# Matchers earlier releases wrote; an entry still carrying one is widened in place.
OLD_CLAUDE_HOOK_MATCHERS = ("Bash|PowerShell",)
CODEX_HOOK_MATCHER = "Bash|shell_command"
AGY_HOOK_MATCHER = "run_command|read_file"
OLD_AGY_HOOK_MATCHERS = ("run_command",)
AGY_HOOK_KEY = "arei-safety"
CODEX_WS_FILE = (".codex", "config.toml")
AGY_WS_FILE = (".agents", "mcp_config.json")


@dataclass
class DesiredEntry:
    value: Any
    policy: str = "merge"  # merge | ensure-present
    label: str = ""
    project: str | None = None


@dataclass
class FileTarget:
    path: Path
    adapter: str  # json | toml | text-block
    client: str  # claude | codex | antigravity | git
    scope: str  # home | workspace | repo-meta
    label: str
    private: bool
    entries: dict[Locator, DesiredEntry] = field(default_factory=dict)
    managed_prefixes: tuple[Locator, ...] = ()  # locators AREI may own in this file
    project: str | None = None
    delete_if_empty: bool = False


@dataclass
class Diagnostic:
    level: str  # info | warn | error | blocked
    message: str


@dataclass
class ProjectPlan:
    intent: ProjectIntent
    zone: str
    status: str  # ok | missing | restricted-unsupported
    servers: list[str] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)
    repo: RepoInfo | None = None
    skills: list[str] = field(default_factory=list)


@dataclass
class DesiredState:
    files: dict[Path, FileTarget]
    global_servers: list[str]
    global_skipped: dict[str, str]
    projects: list[ProjectPlan]
    diagnostics: list[Diagnostic]
    # files whose existing AREI-owned entries must be left untouched (e.g. missing project)
    frozen_projects: set[str] = field(default_factory=set)
    skill_links: dict[Path, scoped_skills.Link] = field(default_factory=dict)


def safety_hook_command() -> str:
    # Prefer the stable user-bin path so native hook definitions (and Codex
    # trust hashes) do not change when the package is reinstalled.
    stable = real_home() / ".local" / "bin" / ("arei-safety-hook.exe" if IS_WINDOWS else "arei-safety-hook")
    found = find_executable("arei-safety-hook")
    if found and not stable.exists():
        p = Path(found)
        if IS_WINDOWS and p.exists() and not p.is_symlink():
            p = canonical(p)
        return hook_command(p)
    return hook_command(stable)


def hook_groups(cmd: str) -> dict[str, Any]:
    """Native hook definitions, byte-compatible with AREI v2 so trust is kept."""
    return {
        "claude": {
            "matcher": CLAUDE_HOOK_MATCHER,
            "hooks": [{"type": "command", "command": cmd, "timeout": 5, "statusMessage": "AREI safety guard..."}],
        },
        "codex": {
            "matcher": CODEX_HOOK_MATCHER,
            "hooks": [{"type": "command", "command": cmd, "timeout": 5, "statusMessage": "AREI safety guard..."}],
        },
        "antigravity": {
            "enabled": True,
            "PreToolUse": [{"matcher": AGY_HOOK_MATCHER, "hooks": [{"type": "command", "command": cmd, "timeout": 5}]}],
        },
    }


def compose(cfg: Config, profile_names: list[str], zone: str | None) -> tuple[list[str], dict[str, str], bool]:
    """Union of profile servers (first-seen order) minus profile and zone blocks.

    Returns (servers, blocked{name: reason}, restricted)."""
    selected: list[str] = []
    blocked: dict[str, str] = {}
    restricted = False
    block_set: dict[str, str] = {}
    if zone and zone in cfg.zones:
        for m in cfg.zones[zone].blocked_mcps:
            block_set[m] = f"blocked by zone '{zone}'"
        restricted = cfg.zones[zone].restricted
    for name in profile_names:
        prof = cfg.profiles[cfg.resolve_profile_name(name)]
        restricted = restricted or prof.restricted
        for m in prof.blocked_mcps:
            block_set.setdefault(m, f"blocked by profile '{prof.name}'")
        for m in prof.mcps:
            if m not in selected:
                selected.append(m)
    out = []
    for m in selected:
        if m in block_set:
            blocked[m] = block_set[m]
        else:
            out.append(m)
    return out, blocked, restricted


def _project_skills(cfg: Config, p: ProjectIntent, is_home: bool, diags: list[Diagnostic]) -> list[tuple[str, Path]]:
    """Scoped skills (name, source) this project's profiles ask for."""
    out: dict[str, Path] = {}
    for profile in p.profiles:
        for name in scoped_skills.scoped_names(cfg, profile):
            source, still_global = scoped_skills.source_of(cfg, name)
            if source is None:
                diags.append(Diagnostic("warn", f"project '{p.id}': profile '{profile}' lists skill '{name}' but it is not in "
                                                 f"{contract_str(str(scoped_skills.library_dir(cfg)))}"))
            elif still_global:
                diags.append(Diagnostic("warn", f"skill '{name}' is still installed globally, so profile '{profile}' does not scope it; "
                                                 f"move it to {contract_str(str(scoped_skills.library_dir(cfg)))}"))
            elif is_home:
                diags.append(Diagnostic("warn", f"project '{p.id}': a project's skills folder in the home directory is global; "
                                                 f"skill '{name}' not linked"))
            else:
                out.setdefault(name, source)
    return list(out.items())


def _project_key_root(p: ProjectIntent, repo: RepoInfo | None) -> Path:
    # Claude keys project config by the main checkout root (shared by worktrees).
    if repo and canonical(p.path) == repo.toplevel:
        return repo.main_root
    return p.path


def build(cfg: Config, secrets: dict[str, str], *, include_hooks: bool = True) -> DesiredState:
    diags: list[Diagnostic] = []
    files: dict[Path, FileTarget] = {}
    home = real_home()

    def target(path: Path, **kw) -> FileTarget:
        if path not in files:
            files[path] = FileTarget(path=path, **kw)
        return files[path]

    global_servers, gblocked, _ = compose(cfg, [cfg.global_profile], None)
    gskipped: dict[str, str] = dict(gblocked)

    hook_cmd = safety_hook_command()
    hooks = hook_groups(hook_cmd)

    # ---------------------------------------------------------------- Claude
    for ct in cfg.targets.claude:
        installed = ct.config.exists() or ct.settings.parent.is_dir()
        if not installed:
            diags.append(Diagnostic("info", f"Claude target '{ct.name}' not installed ({contract_str(str(ct.config))}); skipped"))
            continue
        ft = target(ct.config, adapter="json", client="claude", scope="home", label=f"claude:{ct.name} config",
                    private=True, managed_prefixes=(("mcpServers",), ("projects",)))
        for s in global_servers:
            r = render(s, cfg.servers[s], "claude", "home", secrets, claude_profile=ct.name)
            if r.ok:
                ft.entries[("mcpServers", s)] = DesiredEntry(r.entry, label=f"mcp {s}")
            else:
                gskipped[s] = r.reason or "unavailable"
        if include_hooks and ct.settings.exists():
            st = target(ct.settings, adapter="json", client="claude", scope="home", label=f"claude:{ct.name} settings",
                        private=False, managed_prefixes=(("hooks",),))
            st.entries[("hooks", "PreToolUse", f"@hook:{HOOK_SUFFIX}")] = DesiredEntry(hooks["claude"], "ensure-present", "hook arei-safety")

    # ---------------------------------------------------------------- Codex
    cx = cfg.targets.codex
    codex_installed = bool(cx and (cx.config.exists() or cx.config.parent.is_dir()))
    codex_trust: dict[Path, str] = {}
    if cx and codex_installed:
        ft = target(cx.config, adapter="toml", client="codex", scope="home", label="codex config", private=True,
                    managed_prefixes=(("mcp_servers",),))
        for s in global_servers:
            r = render(s, cfg.servers[s], "codex", "home", secrets)
            if r.ok:
                ft.entries[("mcp_servers", s)] = DesiredEntry(r.entry, label=f"mcp {s}")
            else:
                gskipped[s] = r.reason or "unavailable"
        if include_hooks and cx.hooks and cx.hooks.exists():
            ht = target(cx.hooks, adapter="json", client="codex", scope="home", label="codex hooks", private=False,
                        managed_prefixes=(("hooks",),))
            ht.entries[("hooks", "PreToolUse", f"@hook:{HOOK_SUFFIX}")] = DesiredEntry(hooks["codex"], "ensure-present", "hook arei-safety")
        try:
            import tomllib

            doc = tomllib.loads(cx.config.read_text(encoding="utf-8-sig")) if cx.config.exists() else {}
            codex_trust = {canonical(k): str((v or {}).get("trust_level", "")) for k, v in (doc.get("projects") or {}).items()}
        except Exception:  # noqa: BLE001 - malformed file is reported by the planner
            codex_trust = {}
    elif cx:
        diags.append(Diagnostic("info", "Codex not installed; skipped"))

    # ---------------------------------------------------------------- Antigravity
    ag = cfg.targets.antigravity
    agy_installed = bool(ag and ag.config.parent.is_dir())
    if ag and agy_installed:
        ft = target(ag.config, adapter="json", client="antigravity", scope="home", label="antigravity config", private=True,
                    managed_prefixes=(("mcpServers",),))
        for s in global_servers:
            r = render(s, cfg.servers[s], "antigravity", "home", secrets)
            if r.ok:
                ft.entries[("mcpServers", s)] = DesiredEntry(r.entry, label=f"mcp {s}")
            else:
                gskipped[s] = r.reason or "unavailable"
        if include_hooks and ag.hooks and ag.hooks.exists():
            ht = target(ag.hooks, adapter="json", client="antigravity", scope="home", label="antigravity hooks", private=False,
                        managed_prefixes=((AGY_HOOK_KEY,),))
            ht.entries[(AGY_HOOK_KEY,)] = DesiredEntry(hooks["antigravity"], "ensure-present", "hook arei-safety")
    elif ag:
        diags.append(Diagnostic("info", "Antigravity not installed; skipped"))

    active_global = [s for s in global_servers if s not in gskipped]

    # ---------------------------------------------------------------- projects
    plans: list[ProjectPlan] = []
    frozen: set[str] = set()
    skill_links: dict[Path, scoped_skills.Link] = {}
    global_codex = canonical(cx.config) if cx else None
    global_agy = canonical(ag.config) if ag else None
    for p in cfg.projects:
        zone = cfg.zone_for(p.path)
        if not p.path.is_dir():
            plans.append(ProjectPlan(p, zone, "missing"))
            frozen.add(p.id)
            diags.append(Diagnostic("warn", f"project '{p.id}': path not found; its existing entries are left unchanged"))
            continue
        servers, blocked, restricted = compose(cfg, list(p.profiles), zone)
        pp = ProjectPlan(p, zone, "ok", skipped=dict(blocked))
        if restricted:
            pp.status = "restricted-unsupported"
            plans.append(pp)
            diags.append(Diagnostic(
                "blocked",
                f"project '{p.id}': zone/profile requires restricted execution, which AREI cannot enforce on this platform; "
                "no capabilities are configured for it and previously AREI-owned entries are removed",
            ))
            continue
        domain = [s for s in servers if s not in global_servers]
        pp.servers = domain
        repo = repo_info(p.path)
        pp.repo = repo
        key_root = _project_key_root(p, repo)
        if repo and canonical(p.path) != repo.toplevel:
            diags.append(Diagnostic("warn", f"project '{p.id}': path is inside a Git repository but is not its root; "
                                             "Claude and Codex resolve project config at the repository root"))

        # Claude overlays (home scope, all Claude targets)
        for ct in cfg.targets.claude:
            if ct.config not in files:
                continue
            ft = files[ct.config]
            for s in domain:
                r = render(s, cfg.servers[s], "claude", "home", secrets, claude_profile=ct.name)
                if r.ok:
                    ft.entries[("projects", key_root.as_posix(), "mcpServers", s)] = DesiredEntry(r.entry, label=f"mcp {s} @ {p.id}", project=p.id)
                else:
                    pp.skipped.setdefault(s, f"claude: {r.reason}")

        if repo and canonical(p.path) == repo.toplevel and p.worktrees == "all":
            roots = list(repo.worktrees)
        else:
            roots = [p.path]
            others = [w for w in (repo.worktrees if repo else []) if canonical(w) != canonical(p.path)]
            if others and (codex_installed or agy_installed):
                diags.append(Diagnostic("info", f"project '{p.id}': {len(others)} other Git worktree(s) get no Codex/Antigravity "
                                                 "workspace files (set `worktrees: all` in projects.yaml to include them)"))
        local_file = p.workspace_credentials == "local-file"
        excluded: list[str] = []
        is_home = canonical(p.path) == canonical(home)
        for root in roots:
            # Codex workspace file
            if cx and codex_installed:
                path = root.joinpath(*CODEX_WS_FILE)
                if is_home or canonical(path) == global_codex:
                    pass  # the home directory's .codex/config.toml IS the user config
                elif repo and is_tracked(root, "/".join(CODEX_WS_FILE)):
                    diags.append(Diagnostic("warn", f"project '{p.id}': {'/'.join(CODEX_WS_FILE)} is tracked by Git; AREI will not modify it"))
                else:
                    ft = target(path, adapter="toml", client="codex", scope="workspace", label=f"codex workspace @ {p.id}",
                                private=True, managed_prefixes=(("mcp_servers",),), project=p.id, delete_if_empty=True)
                    for s in domain:
                        r = render(s, cfg.servers[s], "codex", "workspace", secrets, materialise=local_file)
                        if r.ok:
                            ft.entries[("mcp_servers", s)] = DesiredEntry(r.entry, label=f"mcp {s}", project=p.id)
                            if r.needs_env:
                                diags.append(Diagnostic("info", f"project '{p.id}': Codex server '{s}' reads {', '.join(r.needs_env)} from Codex's environment"))
                        else:
                            pp.skipped.setdefault(s, f"codex: {r.reason}")
                        for d in r.degraded:
                            diags.append(Diagnostic("info", f"project '{p.id}': codex '{s}': {d}"))
                    if ft.entries:
                        excluded.append("/" + "/".join(CODEX_WS_FILE))
                    trust = codex_trust.get(canonical(root), "")
                    if ft.entries and trust != "trusted":
                        diags.append(Diagnostic("warn", f"project '{p.id}': Codex ignores {contract_str(str(path))} until the project is trusted in Codex"))
            # Antigravity workspace file
            if ag and agy_installed and cfg.targets.antigravity_workspace_mcp:
                path = root.joinpath(*AGY_WS_FILE)
                if is_home or canonical(path) == global_agy:
                    pass  # ambiguous scope: Antigravity may read ~/.agents from any non-repo folder
                elif repo and is_tracked(root, "/".join(AGY_WS_FILE)):
                    diags.append(Diagnostic("warn", f"project '{p.id}': {'/'.join(AGY_WS_FILE)} is tracked by Git; AREI will not modify it"))
                else:
                    ft = target(path, adapter="json", client="antigravity", scope="workspace", label=f"antigravity workspace @ {p.id}",
                                private=True, managed_prefixes=(("mcpServers",),), project=p.id, delete_if_empty=True)
                    for s in domain:
                        r = render(s, cfg.servers[s], "antigravity", "workspace", secrets, materialise=local_file)
                        if r.ok:
                            ft.entries[("mcpServers", s)] = DesiredEntry(r.entry, label=f"mcp {s}", project=p.id)
                        else:
                            pp.skipped.setdefault(s, f"antigravity: {r.reason}")
                        for d in r.degraded:
                            diags.append(Diagnostic("info", f"project '{p.id}': antigravity '{s}': {d}"))
                    if ft.entries:
                        excluded.append("/" + "/".join(AGY_WS_FILE))
        skill_dirs = []
        if any(ct.config in files for ct in cfg.targets.claude):
            skill_dirs.append(scoped_skills.CLAUDE_SKILLS)
        if codex_installed or agy_installed:
            skill_dirs.append(scoped_skills.AGENTS_SKILLS)
        for name, source in _project_skills(cfg, p, is_home, diags):
            pp.skills.append(name)
            for root in roots:
                for parts in skill_dirs:
                    link = root.joinpath(*parts, name)
                    skill_links[link] = scoped_skills.Link(str(source), name, p.id)
                    info = repo_info(root) if repo else None
                    if info and is_within(root, info.toplevel):
                        top = info.toplevel
                        rel = "/".join((*root.relative_to(top).parts, *parts, name))
                        if not is_tracked(top, rel):
                            excluded.append("/" + rel)
        if repo and excluded:
            ex = repo.common_dir / "info" / "exclude"
            ft = target(ex, adapter="text-block", client="git", scope="repo-meta", label=f"git exclude @ {p.id}",
                        private=False, managed_prefixes=(("block",),), project=p.id)
            prev = ft.entries.get(("block",))
            merged = sorted(set(excluded) | set(prev.value if prev else []))
            ft.entries[("block",)] = DesiredEntry(merged, label="exclude AREI workspace files", project=p.id)
        plans.append(pp)

    return DesiredState(files, active_global, gskipped, plans, diags, frozen, skill_links)
