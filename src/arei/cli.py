"""The ``arei`` command line.

Exit codes: 0 ok, 1 unexpected error (or failed doctor checks), 2 invalid
input/configuration, 3 denied by policy, 4 conflict, 5 missing dependency,
6 unsupported, 7 recovery required, 8 drift detected (``arei status``).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from importlib import resources
from pathlib import Path

from . import CONFIG_SCHEMA_VERSION, __version__
from .config import Config, dump_yaml, load_config, load_yaml, portable
from .errors import AreiError, ConflictError, DriftDetected, UnsupportedError, ValidationError, run_command
from .fsutil import FileLock, atomic_write, secure_mkdir
from .paths import canonical, config_dir, configure_stdio, contract_str, expand_path, real_home


def _out(*a) -> None:
    print(*a, flush=True)


def _cfg(args) -> Config:
    return load_config(expand_path(args.config) if getattr(args, "config", None) else None)


# --------------------------------------------------------------------------- init / migrate / validate


def cmd_init(args) -> int:
    root = expand_path(args.config) if args.config else config_dir()
    if (root / "manifest.yaml").exists():
        raise ConflictError(f"{contract_str(str(root))} already has a configuration", hint="use `arei migrate` or `arei apply`")
    tpl = resources.files("arei.templates")
    secure_mkdir(root)
    written = []

    def copy(rel: str, dest_rel: str | None = None) -> None:
        dest = root / (dest_rel or rel)
        if dest.exists():
            return
        dest.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(dest, tpl.joinpath(rel).read_bytes(), mode=0o644)
        written.append(dest_rel or rel)

    for rel in ("manifest.yaml", "projects.yaml", "registry/mcps.yaml", "registry/skills.yaml", "policies/trust-zones.yaml",
                "policies/safety.yaml", "rules/AGENTS.md"):
        copy(rel)
    for p in tpl.joinpath("profiles").iterdir():
        if p.name.endswith(".yaml"):
            copy(f"profiles/{p.name}")
    copy("gitignore", ".gitignore")
    if not args.with_vault:
        m = load_yaml(root / "manifest.yaml")
        m["secrets"] = {"backend": "none"}
        m["snapshots"]["encryption"] = "none"
        atomic_write(root / "manifest.yaml", dump_yaml(m).encode("utf-8"), mode=0o644)
    secure_mkdir(root / "state")
    _out(f"Initialised {contract_str(str(root))}: " + ", ".join(written))
    _out("Next: review manifest.yaml (targets), then `arei apply --dry-run`.")
    return 0


def cmd_migrate(args) -> int:
    from .migrate import migrate

    root = expand_path(args.config) if args.config else config_dir()
    return migrate(root, dry_run=args.dry_run, config_only=args.config_only, out=_out)


def cmd_validate(args) -> int:
    cfg = _cfg(args)
    for w in cfg.warnings:
        _out(f"warning: {w}")
    _out(f"Configuration valid: {len(cfg.servers)} servers, {len(cfg.profiles)} profiles, {len(cfg.zones)} zones, {len(cfg.projects)} projects.")
    rules = cfg.root / "rules" / "AGENTS.md"
    if rules.exists():
        n = len(rules.read_text(encoding="utf-8").splitlines())
        if n > 120:
            raise ValidationError(f"rules/AGENTS.md has {n} lines (budget 120)")
    if args.vault:
        from .secrets import Vault

        vs = Vault(cfg.secrets).status()
        if vs.state == "error":
            raise ValidationError(f"vault: {vs.detail}")
        _out(f"Vault: {vs.state} ({len(vs.populated)} populated)")
    return 0


# --------------------------------------------------------------------------- apply / plan / status / rollback


def cmd_apply(args) -> int:
    from .engine import apply

    cfg = _cfg(args)
    return apply(cfg, dry_run=args.dry_run, adopt=args.adopt, verbose=args.verbose, out=_out)


def cmd_plan(args) -> int:
    from .engine import apply

    cfg = _cfg(args)
    return apply(cfg, dry_run=True, adopt=getattr(args, "adopt", "none"), verbose=args.verbose, out=_out)


def cmd_status(args) -> int:
    from . import scoped_skills
    from .desired import build
    from .engine import describe, describe_rules, load_secrets, make_plan
    from .linkage import rules_pending
    from .state import StateDir

    cfg = _cfg(args)
    st = StateDir(cfg.root)
    j = st.load_journal()
    if j:
        _out(f"Interrupted transaction '{j.get('operation')}' ({j.get('txid')}): run `arei recover`.")
        return 7
    r = st.load_receipt() or {}
    _out(f"Last operation: {r.get('operation', 'none')} at {r.get('completed', '-')} (snapshot {r.get('snapshot', '-')})")
    secrets = load_secrets(cfg)
    desired = build(cfg, secrets)
    plan = make_plan(cfg, desired, st.load_ledger(), secrets)
    links = scoped_skills.plan_links(cfg, desired.skill_links, desired.frozen_projects)
    rules = rules_pending(cfg)
    lines = describe(plan) + (scoped_skills.describe(links) if links.writes else []) + describe_rules(rules)
    if not lines:
        _out("In sync: native files match the desired state.")
        return 0
    for line in lines:
        _out(line)
    raise DriftDetected(f"{len(plan.writes)} file(s) and {len(links.writes) + len(rules)} link(s) differ from the desired state",
                        hint="`arei apply` reconciles them")


def cmd_rollback(args) -> int:
    from .engine import rollback

    cfg = _cfg(args)
    return rollback(cfg, args.snapshot, exact=args.exact, dry_run=args.dry_run, force=args.force, out=_out)


def cmd_recover(args) -> int:
    from .engine import recover

    return recover(_cfg(args), forward=args.forward, out=_out)


def cmd_snapshots(args) -> int:
    from .engine import verify_snapshot
    from .snapshots import list_snapshots
    from .state import StateDir

    cfg = _cfg(args)
    st = StateDir(cfg.root)
    if args.action == "list":
        receipt = st.load_receipt() or {}
        for sid, legacy in list_snapshots(st.snapshots_path):
            mark = "  <- latest transaction" if sid == receipt.get("snapshot") else ""
            _out(f"  {sid}{'  (legacy v2)' if legacy else ''}{mark}")
        return 0
    if not args.id:
        raise ValidationError("snapshot id required")
    return verify_snapshot(cfg, args.id, out=_out)


# --------------------------------------------------------------------------- profiles / projects / zones


def _projects_doc(cfg: Config) -> dict:
    p = cfg.root / "projects.yaml"
    return load_yaml(p) if p.exists() else {"schema_version": CONFIG_SCHEMA_VERSION, "projects": []}


def _write_projects(cfg: Config, doc: dict) -> None:
    """Write projects.yaml, keeping its comments, and the old file if the result does not validate."""
    from .fsutil import read_bytes_or_none
    from .yamledit import update_list

    path = cfg.root / "projects.yaml"
    old = read_bytes_or_none(path)
    text = update_list(old.decode("utf-8-sig"), "projects", doc["projects"]) if old else None
    atomic_write(path, (text if text is not None else dump_yaml(doc)).encode("utf-8"), mode=0o644)
    try:
        load_config(cfg.root)
    except AreiError:
        if old is None:
            path.unlink()
        else:
            atomic_write(path, old, mode=0o644)
        raise


def _set_project(cfg: Config, path: Path, profiles: list[str], pid: str | None, *, replace: bool = False,
                 options: dict[str, str] | None = None) -> tuple[str, list[str]]:
    """Register ``path``, or add profiles to its registration. Returns (id, resulting profiles)."""
    import re

    for p in profiles:
        cfg.resolve_profile_name(p)
    from .gitutil import repo_info

    info = repo_info(path)
    target = canonical(path)
    if info and target != info.toplevel:
        _out(f"note: {contract_str(str(target))} is inside the Git repository {contract_str(str(info.toplevel))}; registering the repository root")
        target = info.toplevel
    doc = _projects_doc(cfg)
    projects = doc.setdefault("projects", [])
    for q in projects:
        if canonical(expand_path(q["path"])) == target:
            q["profiles"] = list(dict.fromkeys(([] if replace else list(q.get("profiles") or [])) + profiles))
            q.update(options or {})
            _write_projects(cfg, doc)
            return q["id"], q["profiles"]
    ids = {q["id"] for q in projects}
    base = pid or ("home" if target == canonical(real_home()) else re.sub(r"[^a-z0-9-]+", "-", target.name.lower()).strip("-") or "project")
    new_id, n = base, 2
    while new_id in ids:
        if pid:
            raise ConflictError(f"project id '{pid}' already exists")
        new_id, n = f"{base}-{n}", n + 1
    projects.append({"id": new_id, "path": portable(str(target)), "profiles": list(dict.fromkeys(profiles)), **(options or {})})
    _write_projects(cfg, doc)
    return new_id, projects[-1]["profiles"]


def _find_project(projects: list[dict], ref: str) -> dict:
    """The registered project with this id, or at this path."""
    for q in projects:
        if q["id"] == ref:
            return q
    target = canonical(expand_path(ref))
    for q in projects:
        if canonical(expand_path(q["path"])) == target:
            return q
    raise ValidationError(f"no project with id or path '{ref}'", hint="see `arei project list`")


def cmd_profile(args) -> int:
    cfg = _cfg(args)
    if args.action == "list":
        for p in sorted(cfg.profiles.values(), key=lambda p: p.name):
            flags = " [restricted]" if p.restricted else ""
            alias = f" (aliases: {', '.join(p.aliases)})" if p.aliases else ""
            _out(f"  {p.name:20s} mcps={list(p.mcps)}{flags}{alias}  {p.description}")
        return 0
    if args.action == "show":
        if not args.profiles:
            raise ValidationError("profile name required")
        p = cfg.profiles[cfg.resolve_profile_name(args.profiles[0])]
        _out(json.dumps({"name": p.name, "mcps": list(p.mcps), "blocked_mcps": sorted(p.blocked_mcps), "skills": list(p.skills),
                         "restricted": p.restricted, "aliases": list(p.aliases), "description": p.description}, indent=2))
        return 0
    # apply: v2 compatibility; records intent in projects.yaml, then reconciles everything
    if not args.profiles:
        raise ValidationError("at least one profile is required")
    path = expand_path(args.path) if args.path else Path.cwd()
    if not path.is_dir():
        raise ValidationError(f"{contract_str(str(path))} is not a directory")
    from .engine import apply

    with FileLock(cfg.root / "state" / "arei.lock", timeout=10.0):
        pid, profiles = _set_project(cfg, path, args.profiles, args.id)
    _out(f"Project '{pid}' uses: {', '.join(profiles)}. Reconciling all clients.")
    if canonical(path) == canonical(real_home()):
        _out("note: in the home directory only Claude Code project config applies; Codex and Antigravity use their global files there.")
    return apply(load_config(cfg.root), dry_run=args.dry_run, out=_out)


def cmd_project(args) -> int:
    cfg = _cfg(args)
    if args.action == "list":
        for p in cfg.projects:
            zone = cfg.zone_for(p.path)
            exists = "" if p.path.is_dir() else "  (missing)"
            _out(f"  {p.id:28s} [{zone}] {contract_str(str(p.path))}  profiles={list(p.profiles)}{exists}")
        return 0
    if args.action == "add":
        if not args.path or not args.profile:
            raise ValidationError("usage: arei project add PATH --profile NAME [--profile NAME ...] [--replace] [--id ID]")
        path = expand_path(args.path)
        if not path.is_dir():
            raise ValidationError(f"{contract_str(str(path))} is not a directory")
        with FileLock(cfg.root / "state" / "arei.lock", timeout=10.0):
            opts = {k: v for k, v in (("worktrees", args.worktrees), ("workspace_credentials", args.workspace_credentials)) if v}
            pid, profiles = _set_project(cfg, path, args.profile, args.id, replace=args.replace, options=opts)
        _out(f"Project '{pid}' uses: {', '.join(profiles)}. Run `arei apply` to configure clients.")
        return 0
    if args.action == "remove":
        if not args.path:
            raise ValidationError("usage: arei project remove ID|PATH [--profile NAME ...]")
        with FileLock(cfg.root / "state" / "arei.lock", timeout=10.0):
            doc = _projects_doc(cfg)
            doc["projects"] = projects = list(doc.get("projects") or [])
            q = _find_project(projects, args.path)
            if args.profile:  # detach these; the project stays registered
                drop = {cfg.resolve_profile_name(p) for p in args.profile}
                left = [p for p in q["profiles"] if cfg.resolve_profile_name(p) not in drop]
                if len(left) == len(q["profiles"]):
                    raise ValidationError(f"project '{q['id']}' does not use {', '.join(sorted(drop))}")
                q["profiles"] = left
            else:
                projects.remove(q)
            _write_projects(cfg, doc)
        _out((f"Project '{q['id']}' uses: {', '.join(q['profiles']) or 'no profiles'}." if args.profile else f"Removed project '{q['id']}'.")
             + " Run `arei apply` to update the clients.")
        return 0
    raise ValidationError(f"unknown action {args.action}")


def cmd_zones(args) -> int:
    cfg = _cfg(args)
    if args.path:
        p = canonical(expand_path(args.path))
        z, proj = cfg.session_zone(p), cfg.session_project(p)
        _out(f"{contract_str(str(p))}: zone '{z}' ({cfg.zones[z].classification if z in cfg.zones else '?'})"
             + (f", project '{proj.id}'" if proj else ""))
        return 0
    for z in cfg.zones.values():
        _out(f"  {z.name:14s} {z.classification:10s} paths={[contract_str(str(p)) for p in z.paths]}")
        if z.blocked_mcps or z.blocked_commands:
            _out(f"  {'':14s} blocked mcps={sorted(z.blocked_mcps)} commands={list(z.blocked_commands)}")
        if z.classification == "guarded":
            _out(f"  {'':14s} guarded = accident guards only; agents keep full access (not isolation)")
        if z.restricted:
            _out(f"  {'':14s} restricted: isolation backend = {(z.isolation or {}).get('backend', 'NONE (launches refused)')}")
    return 0


# --------------------------------------------------------------------------- secrets


def cmd_secrets(args) -> int:
    from .secrets import Vault, read_secret_input

    cfg = _cfg(args)
    v = Vault(cfg.secrets)
    if args.action == "list":
        st = v.status()
        if st.state == "error":
            raise ValidationError(f"vault: {st.detail}")
        _out(f"Vault: {st.state}")
        for k in st.populated:
            _out(f"  {k}: set")
        for k in st.empty:
            _out(f"  {k}: empty")
        from .render import credential_vars

        needed = sorted({var for s in cfg.servers.values() for var in credential_vars(s)} - set(st.populated))
        if needed:
            _out(f"Referenced by the registry but not set: {', '.join(needed)}")
        return 0
    if not args.key:
        raise ValidationError(f"usage: arei secrets {args.action} KEY")
    if args.value is not None:
        raise ValidationError("--value is not accepted: values on the command line leak into shell history and process listings",
                              hint=f"run `arei secrets set {args.key}` (hidden prompt) or pipe the value with --stdin")
    with FileLock(cfg.root / "state" / "arei.lock", timeout=10.0):
        if args.action == "set":
            value = read_secret_input(f"{args.key}: ", from_stdin=args.stdin)
            v.update({args.key: value})
            _out(f"Stored {args.key} in the vault. Run `arei apply` to propagate it.")
        else:
            v.update({args.key: None})
            _out(f"Removed {args.key} from the vault. Run `arei apply` to propagate.")
    return 0


# --------------------------------------------------------------------------- hooks / rules / skills / doctor


def cmd_hooks(args) -> int:
    from .hooks import status, test

    cfg = _cfg(args)
    if args.action == "status":
        for h in status(cfg):
            _out(f"  {h.client:24s} {h.state:12s} {contract_str(str(h.file))}" + (f"  ({h.note})" if h.note else ""))
        return 0
    failed = 0
    for name, ok, detail in test(args.command):
        failed += not ok
        _out(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")
    return 1 if failed else 0


def cmd_rules(args) -> int:
    from .linkage import rules_link, rules_status

    cfg = _cfg(args)
    res = rules_status(cfg) if args.action == "status" else rules_link(cfg, dry_run=args.dry_run)
    for r in res:
        _out(f"  {r.state:11s} {contract_str(str(r.dest))}" + (f"  ({r.detail})" if r.detail else ""))
    return 0


def cmd_skills(args) -> int:
    from . import scoped_skills
    from .desired import build
    from .engine import load_secrets
    from .linkage import skills_status, skills_sync

    cfg = _cfg(args)
    res = skills_status(cfg) if args.action == "status" else skills_sync(cfg, dry_run=args.dry_run)
    for r in res:
        _out(f"  {r.state:11s} {contract_str(str(r.dest))}" + (f"  ({r.detail})" if r.detail else ""))
    if not res:
        _out("No custom skills configured.")
    secrets = {}
    try:
        secrets = load_secrets(cfg)
    except AreiError:
        pass  # skills do not depend on credentials
    desired = build(cfg, secrets)
    links = scoped_skills.plan_links(cfg, desired.skill_links, desired.frozen_projects)
    for pp in desired.projects:
        if pp.skills:
            _out(f"  project {pp.intent.id}: {', '.join(pp.skills)}")
    for line in scoped_skills.describe(links):
        _out(line)
    for d in desired.diagnostics:
        if d.level == "warn" and "skill" in d.message:
            _out(f"  WARN: {d.message}")
    return 0


def cmd_doctor(args) -> int:
    from .doctor import render, run_checks

    text, code = render(run_checks(_cfg(args)), as_json=args.json, verbose=args.verbose)
    _out(text)
    return code


def cmd_probe(args) -> int:
    """Speak MCP to each server directly: initialize, tools/list (paginated), optional tools/call."""
    from dataclasses import asdict

    from .context import save_sizes
    from .engine import load_secrets
    from .probe import probe_all

    cfg = _cfg(args)
    secrets: dict[str, str] = {}
    try:
        secrets = load_secrets(cfg)
    except AreiError as exc:
        _out(f"note: vault unavailable ({exc}); servers that need credentials are reported as skipped")
    names = args.server or sorted(cfg.servers)
    unknown = [n for n in names if n not in cfg.servers]
    if unknown:
        raise ValidationError(f"unknown server(s): {', '.join(unknown)}")
    call = None
    if args.call:
        if len(names) != 1:
            raise ValidationError("--call needs exactly one --server")
        try:
            call = (args.call, json.loads(args.arguments or "{}"))
        except ValueError as exc:
            raise ValidationError("--arguments must be a JSON object") from exc
    results = probe_all({n: cfg.servers[n] for n in names}, secrets, timeout=args.timeout, call=call)
    save_sizes(cfg, {r.server: r.size for r in results if r.size})
    if args.json:
        _out(json.dumps([asdict(r) for r in results], indent=2))
    else:
        for r in results:
            extra = f"  {r.tools} tools, ~{r.size.definitions:,} tokens" if r.tools and r.size else ""
            extra += f"  [{r.call}]" if r.call else ""
            extra += f"  ({r.detail})" if r.detail else ""
            extra += f"  missing: {', '.join(r.missing_tools)}" if r.missing_tools else ""
            _out(f"  {r.server:28s} {r.state:12s}{extra}  {r.seconds:.1f}s")
    bad = [r for r in results if r.state in ("unreachable", "unauthorised", "unhealthy")]
    if args.call and results[0].call and not results[0].call.endswith(": ok"):
        return 1
    return 1 if bad else 0


def cmd_context(args) -> int:
    """Estimated tokens a session in a folder starts with, per client."""
    from dataclasses import asdict

    from .context import CLIENTS, render, report

    path = expand_path(args.path) if args.path else Path.cwd()
    if not path.is_dir():
        raise ValidationError(f"{contract_str(str(path))} is not a directory")
    r = report(_cfg(args), path)
    _out(json.dumps({**asdict(r), "total": {c: r.total(c) for c in CLIENTS}}, indent=2) if args.json else render(r))
    return 0


def cmd_run(args) -> int:
    from .restricted import run

    argv = list(args.argv)
    if argv and argv[0] == "--":
        argv = argv[1:]
    return run(_cfg(args), argv)


def cmd_eval(args) -> int:
    cfg = _cfg(args)
    scripts = sorted((cfg.root / "evals").glob("check_*.py"))
    if not scripts:
        raise UnsupportedError(f"no evaluation scripts in {contract_str(str(cfg.root / 'evals'))}")
    failed = 0
    for sc in scripts:
        _out(f"\n>>> {sc.name}")
        r = subprocess.run([sys.executable, "-I", str(sc)], check=False)
        failed += r.returncode != 0
    _out(f"\n=== {len(scripts) - failed}/{len(scripts)} passed ===")
    return 0 if failed == 0 else 1


def cmd_uninstall(args) -> int:
    """Remove AREI-owned entries, rules links and project skill links; config, vault, snapshots and skill mirrors stay."""
    from . import scoped_skills
    from .desired import DesiredState
    from .engine import describe, execute, load_secrets, make_plan
    from .linkage import COPY_MARKER, rules_status
    from .state import StateDir

    cfg = _cfg(args)
    st = StateDir(cfg.root)
    with FileLock(st.lock_path, timeout=10.0):
        st.require_no_journal()
        empty = DesiredState({}, [], {}, [], [], set())
        secrets = {}
        try:
            secrets = load_secrets(cfg)
        except AreiError:
            pass
        plan = make_plan(cfg, empty, st.load_ledger(), secrets)
        for line in describe(plan):
            _out(line)
        links = [r for r in rules_status(cfg) if r.state == "ok"]
        skill_links = scoped_skills.plan_links(cfg, {}, set())
        for line in scoped_skills.describe(skill_links):
            _out(line)
        for r in links:
            _out(f"unlink rules {contract_str(str(r.dest))}")
        if args.dry_run:
            _out(f"Dry run: {len(plan.writes)} file(s), {len(links)} rules link(s) and {len(skill_links.writes)} skill link(s) "
                 "would change; nothing written.")
            return 0
        if plan.writes:
            res = execute(cfg, st, plan, "uninstall", secrets=secrets)
            _out(f"Removed AREI-owned entries from {res['written']} file(s). Snapshot: {res['snapshot']}")
        scoped_skills.apply_links(cfg, skill_links, _out)
        for r in links:
            if r.dest.is_symlink():
                r.dest.unlink()
            elif r.dest.is_file():
                try:
                    if r.dest.read_text(encoding="utf-8").startswith(COPY_MARKER):
                        r.dest.unlink()
                except OSError:
                    pass
    _out(f"Uninstalled from native clients. Configuration, vault and snapshots remain in {contract_str(str(cfg.root))}.")
    _out("Remove the package with `uv tool uninstall arei`; delete the config directory yourself once you no longer need it.")
    return 0


def cmd_version(_args) -> int:
    _out(f"arei {__version__} (config schema v{CONFIG_SCHEMA_VERSION})")
    return 0


# --------------------------------------------------------------------------- parser


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="arei", description="Agent configuration control plane for Claude Code, Codex and Antigravity")
    p.add_argument("--config", help="AREI config directory (default: $AREI_HOME or ~/.arei)")
    p.add_argument("--version", action="version", version=f"arei {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="Create a new configuration from templates")
    s.add_argument("--with-vault", action="store_true", help="Configure the SOPS+age secrets backend")
    s.set_defaults(fn=cmd_init)
    s = sub.add_parser("migrate", help="Convert a v2 configuration to v3")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--config-only", action="store_true",
                   help="Change only files inside the configuration directory (for rehearsals on a copy)")
    s.set_defaults(fn=cmd_migrate)
    s = sub.add_parser("validate", help="Validate configuration (and optionally the vault)")
    s.add_argument("--vault", action="store_true")
    s.set_defaults(fn=cmd_validate)
    for name, fn, hlp in (("plan", cmd_plan, "Show what apply would change"), ("diff", cmd_plan, "Alias of plan")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("--verbose", action="store_true")
        s.add_argument("--adopt", choices=["none", "preserve", "wholesale"], default="none")
        s.set_defaults(fn=fn)
    s = sub.add_parser("apply", help="Reconcile native client files with the configuration")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--verbose", action="store_true")
    s.add_argument("--adopt", choices=["none", "preserve", "wholesale"], default="none",
                   help="take over same-name entries AREI does not own: preserve (merge, keep extra fields) or wholesale")
    s.set_defaults(fn=cmd_apply)
    s = sub.add_parser("status", help="Report drift (exit 8) or interrupted transactions (exit 7)")
    s.set_defaults(fn=cmd_status)
    s = sub.add_parser("rollback", help="Undo the last (or a given) transaction")
    s.add_argument("snapshot", nargs="?")
    s.add_argument("--exact", action="store_true", help="restore whole files byte-for-byte")
    s.add_argument("--force", action="store_true")
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(fn=cmd_rollback)
    s = sub.add_parser("recover", help="Resolve an interrupted transaction")
    s.add_argument("--forward", action="store_true", help="finish the interrupted apply instead of restoring")
    s.set_defaults(fn=cmd_recover)
    s = sub.add_parser("snapshots", help="List or verify snapshots")
    s.add_argument("action", choices=["list", "verify"])
    s.add_argument("id", nargs="?")
    s.set_defaults(fn=cmd_snapshots)
    s = sub.add_parser("profile", help="List, show or apply capability profiles")
    s.add_argument("action", choices=["list", "show", "apply"])
    s.add_argument("profiles", nargs="*")
    s.add_argument("--path")
    s.add_argument("--id")
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(fn=cmd_profile)
    s = sub.add_parser("project", help="List, add or remove registered projects")
    s.add_argument("action", choices=["list", "add", "remove"])
    s.add_argument("path", nargs="?", help="directory (add), or project id or directory (remove)")
    s.add_argument("--profile", action="append", default=[],
                   help="add: profile to attach, on top of the project's current ones; remove: detach only this profile (repeatable)")
    s.add_argument("--replace", action="store_true", help="add: use exactly the given profiles instead of adding them")
    s.add_argument("--id")
    s.add_argument("--worktrees", choices=["registered", "all"],
                   help="Codex/Antigravity workspace files in the registered checkout only (default) or in every worktree")
    s.add_argument("--workspace-credentials", choices=["reference", "local-file"],
                   help="reference (default): no credential values in workspace files; local-file: owner-only, Git-excluded values")
    s.set_defaults(fn=cmd_project)
    s = sub.add_parser("zones", help="Show trust zones, or the zone of a path")
    s.add_argument("path", nargs="?")
    s.set_defaults(fn=cmd_zones)
    s = sub.add_parser("secrets", help="List, set or unset vault entries (values never printed)")
    s.add_argument("action", choices=["list", "set", "unset"])
    s.add_argument("key", nargs="?")
    s.add_argument("--stdin", action="store_true", help="read the value from standard input")
    s.add_argument("--value", help=argparse.SUPPRESS)
    s.set_defaults(fn=cmd_secrets)
    s = sub.add_parser("hooks", help="Show or test the accident-guard hook")
    s.add_argument("action", choices=["status", "test"])
    s.add_argument("--command", help="hook command to test, as written in a client's hook settings; run through the client shell (default: the one AREI installs)")
    s.set_defaults(fn=cmd_hooks)
    s = sub.add_parser("rules", help="Shared rules file links")
    s.add_argument("action", choices=["status", "link"])
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(fn=cmd_rules)
    s = sub.add_parser("skills", help="Custom skill mirrors")
    s.add_argument("action", choices=["status", "sync"])
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(fn=cmd_skills)
    s = sub.add_parser("doctor", help="Health and security checks")
    s.add_argument("--verbose", action="store_true", help="also list the checks that passed")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_doctor)
    s = sub.add_parser("probe", help="Check MCP servers directly: reachable, authorised and healthy (no model involved)")
    s.add_argument("--server", action="append", help="Server name (repeatable; default: all)")
    s.add_argument("--timeout", type=float, help="Per-server timeout in seconds (default: healthcheck.timeout_sec or 20)")
    s.add_argument("--call", help="Also call this tool once (requires one --server)")
    s.add_argument("--arguments", help="JSON object of tool arguments for --call")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_probe)
    s = sub.add_parser("context", help="Estimate the tokens every session in a folder starts with, per client")
    s.add_argument("path", nargs="?", help="folder (default: the current one)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_context)
    s = sub.add_parser("run", help="Launch a command under the zone policy (restricted work fails closed)")
    s.add_argument("argv", nargs=argparse.REMAINDER)
    s.set_defaults(fn=cmd_run)
    s = sub.add_parser("eval", help="Run evaluation scripts from <config>/evals")
    s.set_defaults(fn=cmd_eval)
    s = sub.add_parser("uninstall", help="Remove AREI-owned entries from native clients")
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(fn=cmd_uninstall)
    s = sub.add_parser("version", help="Print version")
    s.set_defaults(fn=cmd_version)
    return p


def main(argv: list[str] | None = None) -> int:
    configure_stdio()
    args = build_parser().parse_args(argv)
    return run_command("arei", lambda: int(args.fn(args) or 0))


def legacy_sync_main() -> int:
    """v2 `arei-sync --check|--apply` compatibility."""
    argv = sys.argv[1:]
    if "--apply" in argv:
        return main(["apply"])
    return main(["doctor"])


if __name__ == "__main__":
    sys.exit(main())


__all__ = ["main", "legacy_sync_main", "build_parser"]
