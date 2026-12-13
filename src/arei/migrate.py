"""Convert an AREI v2 configuration directory to schema v3.

The conversion is semantic and conservative:

* every v2 setting with a v3 equivalent is carried over; paths under the
  home directory become ``${HOME}``-relative;
* per-repository intent recorded by v2 ``profile apply`` (``<repo>/.arei/profile.yaml``)
  is merged into ``projects.yaml`` so no project loses a capability;
* native entries that v2 wrote are recorded in the v3 ownership ledger, so
  the first ``arei apply`` updates them in place instead of reporting
  conflicts, and removes the ones v3 no longer wants;
* the v2 cross-zone memory index is removed (it is rebuilt per zone).

Config files are replaced through the normal journaled transaction, with a
pre-change snapshot, so ``arei rollback`` restores the v2 files. Native agent
files are *not* touched here; run ``arei apply --dry-run`` next.
"""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import CONFIG_SCHEMA_VERSION
from .adapters import adapter_for, loc_key
from .config import dump_yaml, load_config, load_yaml, portable
from .desired import AGY_HOOK_KEY, AGY_WS_FILE, CODEX_WS_FILE, HOOK_SUFFIX
from .engine import EntryChange, FilePlan, Plan, execute
from .errors import ValidationError
from .fsutil import FileLock, read_bytes_or_none
from .paths import canonical, contract_str, expand_path, is_within, real_home, runs_executable
from .state import Ledger, StateDir, entry_digest

PROFILE_RENAMES = {"industry-isolated": "industry-guard"}
GUARDED_ZONES_DEFAULT = {"industry"}
HEADER = "# Migrated from AREI schema v2 by `arei migrate`. The v2 file is in the migration snapshot.\n"


@dataclass
class MigrationResult:
    files: dict[str, bytes] = field(default_factory=dict)  # rel path -> new content
    removals: list[Path] = field(default_factory=list)  # absolute paths to delete
    ledger: Ledger = field(default_factory=Ledger)
    notes: list[str] = field(default_factory=list)


def _port(v: Any) -> Any:
    if isinstance(v, str):
        return portable(v)
    if isinstance(v, list):
        return [_port(x) for x in v]
    if isinstance(v, dict):
        return {k: _port(x) for k, x in v.items()}
    return v


def _yaml(doc: dict) -> bytes:
    return (HEADER + dump_yaml(doc)).encode("utf-8")


def detect_version(root: Path) -> int | None:
    m = root / "manifest.yaml"
    if not m.exists():
        return None
    doc = load_yaml(m, label="manifest.yaml")
    try:
        return int((doc or {}).get("schema_version"))
    except (TypeError, ValueError):
        return None


def _load(root: Path, rel: str) -> dict | None:
    p = root / rel
    if not p.exists():
        return None
    doc = load_yaml(p, label=rel)
    if not isinstance(doc, dict):
        raise ValidationError(f"{rel}: top level must be a mapping")
    return doc


def convert(root: Path, *, guarded_zones: set[str] | None = None) -> MigrationResult:
    """Compute the v3 files and seeded ledger. Pure: reads only."""
    guarded = GUARDED_ZONES_DEFAULT if guarded_zones is None else guarded_zones
    res = MigrationResult()
    home = real_home()

    manifest = _load(root, "manifest.yaml") or {}
    if manifest.get("schema_version") != 2:
        raise ValidationError(f"manifest.yaml: expected schema_version 2, found {manifest.get('schema_version')!r}")

    # ---------------------------------------------------------------- manifest
    m3: dict[str, Any] = {"schema_version": CONFIG_SCHEMA_VERSION}
    for k in ("name", "global_profile", "execution_mode"):
        if k in manifest:
            m3[k] = manifest[k]
    sec = dict(manifest.get("secrets") or {"backend": "none"})
    if sec.get("backend") == "sops-age":
        sec.setdefault("sops_config", "secrets/.sops.yaml")
    m3["secrets"] = _port(sec)
    m3["snapshots"] = {"encryption": "age" if sec.get("age_key_file") else "none", "retain": 20}
    targets = copy.deepcopy(manifest.get("targets") or {})
    agy = targets.get("antigravity")
    if isinstance(agy, dict):
        agy.setdefault("workspace_mcp", True)
        # Secondary homes (e.g. a wrapper that runs Antigravity under another HOME for a second
        # account) whose .gemini/config links to the main configuration directory.
        main_cfg = canonical(expand_path(agy.get("config", "~/.gemini/config/x")).parent)
        shared = sorted(f"~/{d.name}" for d in _hidden_dirs(home)
                        if (d / ".gemini" / "config").is_symlink() and canonical(d / ".gemini" / "config") == main_cfg)
        if shared:
            agy.setdefault("shared_homes", shared)
    m3["targets"] = _port(targets)
    if manifest.get("memory"):
        m3["memory"] = _port(manifest["memory"])
    res.files["manifest.yaml"] = _yaml(m3)

    # ---------------------------------------------------------------- registry
    reg = _load(root, "registry/mcps.yaml") or {}
    servers3: dict[str, dict] = {}
    for name, spec in (reg.get("servers") or {}).items():
        s = copy.deepcopy(spec)
        mode = s.pop("auth_mode", None)
        if mode:
            s["auth"] = "oauth" if "oauth" in str(mode) else "header"
            res.notes.append(f"registry: {name}: auth_mode '{mode}' -> auth '{s['auth']}'")
        ad = s.get("adapters") or {}
        if "codex_env_http_headers" in ad:
            ad.pop("codex_env_http_headers")
            res.notes.append(f"registry: {name}: adapters.codex_env_http_headers dropped (v3 derives Codex env references itself)")
        if ad == {}:
            s.pop("adapters", None)
        servers3[name] = _port(s)
    res.files["registry/mcps.yaml"] = _yaml({"schema_version": CONFIG_SCHEMA_VERSION, "servers": servers3})

    # ---------------------------------------------------------------- skills
    skills = _load(root, "registry/skills.yaml")
    if skills is not None:
        skills = _port(skills)
        skills["schema_version"] = CONFIG_SCHEMA_VERSION
        res.files["registry/skills.yaml"] = _yaml(skills)

    # ---------------------------------------------------------------- profiles
    pdir = root / "profiles"
    for pf in sorted(pdir.glob("*.yaml")) if pdir.is_dir() else []:
        doc = _load(root, f"profiles/{pf.name}") or {}
        doc["schema_version"] = CONFIG_SCHEMA_VERSION
        old = doc.get("name", pf.stem)
        if old in PROFILE_RENAMES:
            new = PROFILE_RENAMES[old]
            doc["name"] = new
            doc["aliases"] = sorted(set(doc.get("aliases") or []) | {old})
            doc["description"] = ("Accident guard for employer work: blocks personal compute and model-hub MCPs. "
                                  "Not isolation; see docs/restricted-work.md.")
            res.files[f"profiles/{new}.yaml"] = _yaml(_port(doc))
            res.removals.append(pf)
            res.notes.append(f"profile '{old}' renamed to '{new}' (old name kept as an alias); description no longer claims air-gapping")
        else:
            res.files[f"profiles/{pf.name}"] = _yaml(_port(doc))

    # ---------------------------------------------------------------- zones and safety
    zones = _load(root, "policies/trust-zones.yaml") or {}
    # v2 hard-coded this: memory searches started in the home directory itself also saw
    # the research and personal zones (never industry). Kept, now explicit and editable.
    v2_home_vis = [z for z in ("research", "personal") if z in (zones.get("zones") or {})]
    z3: dict[str, Any] = {"schema_version": CONFIG_SCHEMA_VERSION, "default_zone": zones.get("default_zone", "global-infra"),
                          "home_memory_visibility": v2_home_vis, "zones": {}}
    if v2_home_vis:
        res.notes.append(f"trust zones: home_memory_visibility {v2_home_vis} keeps v2's behaviour for memory searches run from ~ "
                         "(set [] to restrict)")
    for zname, z in (zones.get("zones") or {}).items():
        nz = {"classification": "guarded" if zname in guarded else "standard"}
        nz.update(_port({k: v for k, v in z.items() if k != "classification"}))
        if zname in guarded:
            nz.setdefault("description", "Guarded: full access plus accident guards. Not isolation.")
        z3["zones"][zname] = nz
    res.files["policies/trust-zones.yaml"] = _yaml(z3)

    safety = _load(root, "policies/safety.yaml") or {}
    s3: dict[str, Any] = {"schema_version": CONFIG_SCHEMA_VERSION, "zone_command_blocks": True}
    if "execution_defaults" in safety:
        s3["execution_defaults"] = safety["execution_defaults"]
    rules = []
    for r in safety.get("catastrophic_denies") or []:
        r = dict(r)
        rx = r["regex"]
        for needle in (re.escape(str(home)), re.escape(home.as_posix()), str(home), home.as_posix()):
            rx = rx.replace(needle, "${HOME}")
        r["regex"] = rx
        rules.append(r)
    s3["catastrophic_denies"] = rules
    res.files["policies/safety.yaml"] = _yaml(s3)

    # ---------------------------------------------------------------- projects
    projects = (_load(root, "projects.yaml") or {}).get("projects") or []
    known_paths: dict[Path, dict] = {}
    out_projects: list[dict] = []
    for p in projects:
        q = {"id": p["id"], "path": portable(str(p["path"])),
             "profiles": [PROFILE_RENAMES.get(x, x) for x in p.get("profiles") or []]}
        if p.get("trust_zone"):
            q["trust_zone"] = p["trust_zone"]
        out_projects.append(q)
        known_paths[canonical(expand_path(p["path"]))] = q

    # Claude overlays written by v2 `profile apply` for unregistered paths
    claude_cfgs = [expand_path(c["config"]) for c in ((manifest.get("targets") or {}).get("claude_code") or {}).get("profiles") or []]
    reg_names = set(servers3)
    overlay_paths: set[str] = set()
    for c in claude_cfgs:
        try:
            d = json.loads(c.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        for ppath, pe in (d.get("projects") or {}).items():
            if any(n in reg_names for n in ((pe or {}).get("mcpServers") or {})):
                overlay_paths.add(ppath)

    candidates = {canonical(Path(x)) for x in overlay_paths} | set(known_paths)
    v2_profile_files: dict[Path, dict] = {}
    for cp in sorted(candidates):
        pf = cp / ".arei" / "profile.yaml"
        if pf.is_file():
            try:
                doc = load_yaml(pf, label=contract_str(str(pf)))
            except ValidationError:
                continue
            if isinstance(doc, dict) and doc.get("schema_version") == 2:
                v2_profile_files[cp] = doc
    used_ids = {q["id"] for q in out_projects}
    for cp, doc in sorted(v2_profile_files.items()):
        profs = [PROFILE_RENAMES.get(x, x) for x in doc.get("profiles") or []]
        if cp in known_paths:
            q = known_paths[cp]
            added = [x for x in profs if x not in q["profiles"]]
            if added:
                q["profiles"] += added
                res.notes.append(f"project '{q['id']}': added profiles {added} recorded by v2 `profile apply`")
        else:
            pid = "home" if cp == canonical(home) else re.sub(r"[^a-z0-9-]+", "-", cp.name.lower()).strip("-") or "project"
            base, n = pid, 2
            while pid in used_ids:
                pid, n = f"{base}-{n}", n + 1
            used_ids.add(pid)
            q = {"id": pid, "path": portable(str(cp)), "profiles": profs}
            out_projects.append(q)
            known_paths[cp] = q
            res.notes.append(f"project '{pid}' registered from v2 `profile apply` metadata at {contract_str(str(cp))}")
        res.removals.append(cp / ".arei" / "profile.yaml")
    # v2 `profile apply` wrote credential values into workspace files. Keep that
    # capability where the zone allows it, now owner-only and Git-excluded.
    zone_paths = sorted(((canonical(expand_path(zp)), zn) for zn, z in (zones.get("zones") or {}).items()
                         for zp in z.get("paths") or []), key=lambda x: -len(str(x[0])))
    for cp, q in sorted(known_paths.items()):
        if cp == canonical(home) or not _had_workspace_credentials(cp, servers3):
            continue
        zone = q.get("trust_zone") or next((zn for zp, zn in zone_paths if is_within(cp, zp)), None)
        if zone in guarded:
            res.notes.append(f"project '{q['id']}': v2 wrote credentials into its workspace files; guarded zone, so v3 writes "
                             "references only (credential-bearing servers may be skipped in Codex/Antigravity there)")
            continue
        q["workspace_credentials"] = "local-file"
        res.notes.append(f"project '{q['id']}': workspace_credentials set to 'local-file' to keep the credentials v2 wrote into its "
                         "Codex/Antigravity workspace files (now owner-only and Git-excluded); set 'reference' to remove them")
    for ppath in sorted(overlay_paths):
        if canonical(Path(ppath)) not in known_paths:
            res.notes.append(f"Claude overlay for unregistered path {contract_str(ppath)} left as-is (not owned); "
                             "register it with `arei project add` to manage it")
    res.files["projects.yaml"] = _yaml({"schema_version": CONFIG_SCHEMA_VERSION, "projects": out_projects})

    # ---------------------------------------------------------------- ownership ledger
    res.ledger = _seed_ledger(manifest, reg_names, known_paths, v2_profile_files)

    # Keep v3 runtime data (per-zone memory indexes) out of a Git-tracked config directory.
    gi = root / ".gitignore"
    if gi.is_file():
        from importlib import resources

        have = gi.read_text(encoding="utf-8")
        want = resources.files("arei.templates").joinpath("gitignore").read_text(encoding="utf-8")
        missing = [ln for ln in want.splitlines() if ln and not ln.startswith("#") and ln not in have.splitlines()]
        if missing:
            res.files[".gitignore"] = (have.rstrip("\r\n") + "\n# added by arei migrate (v3)\n" + "\n".join(missing) + "\n").encode("utf-8")
            res.notes.append(f".gitignore: added {missing}")

    legacy_index = root / "memory" / "index.sqlite"
    for suffix in ("", "-shm", "-wal"):
        p = Path(str(legacy_index) + suffix)
        if p.exists():
            res.removals.append(p)
    if legacy_index.exists():
        res.notes.append("v2 memory index (all zones in one file) removed; per-zone indexes are rebuilt on first search")
    return res


def _hidden_dirs(home: Path) -> list[Path]:
    try:
        return [d for d in home.iterdir() if d.name.startswith(".") and d.is_dir() and not d.is_symlink()]
    except OSError:
        return []


def _had_workspace_credentials(root: Path, servers: dict[str, dict]) -> bool:
    """True if v2 left a credential value (not a reference) in this project's workspace files."""
    import tomllib

    from .config import template_vars

    keys: dict[str, set[str]] = {}
    for name, spec in servers.items():
        ks = {k for fld in ("headers", "optional_headers", "env", "optional_env")
              for k, v in (spec.get(fld) or {}).items() if template_vars(str(v))}
        if ks:
            keys[name] = ks

    def has_value(entry: dict, name: str, fields: tuple[str, ...]) -> bool:
        vals = {k: v for f in fields for k, v in (entry.get(f) or {}).items()}
        return any(k in keys.get(name, ()) and isinstance(v, str) and v and "${" not in v for k, v in vals.items())

    try:
        d = json.loads(root.joinpath(*AGY_WS_FILE).read_text(encoding="utf-8-sig"))
        if any(has_value(e or {}, n, ("headers", "env")) for n, e in (d.get("mcpServers") or {}).items()):
            return True
    except (OSError, ValueError, AttributeError):
        pass
    try:
        d = tomllib.loads(root.joinpath(*CODEX_WS_FILE).read_text(encoding="utf-8-sig"))
        if any(has_value(e or {}, n, ("http_headers", "env")) for n, e in (d.get("mcp_servers") or {}).items()):
            return True
    except (OSError, ValueError, AttributeError):
        pass
    return False


def _entry_rec(value: Any, project: str | None, label: str, policy: str = "merge") -> dict:
    keys = sorted(value.keys()) if isinstance(value, dict) and policy == "merge" else None
    return {"policy": policy, "keys": keys, "digest": entry_digest(value, keys), "project": project, "label": label}


def _seed_ledger(manifest: dict, reg_names: set[str], known_paths: dict[Path, dict], v2_profile_files: dict[Path, dict]) -> Ledger:
    led = Ledger({})
    t = manifest.get("targets") or {}

    def add(path: Path, adapter: str, client: str, scope: str, label: str, entries: dict, project: str | None = None,
            created: bool = False) -> None:
        if not entries:
            return
        led.files[str(path)] = {"adapter": adapter, "client": client, "scope": scope, "label": label, "project": project,
                                "created": created, "entries": entries}

    for c in (t.get("claude_code") or {}).get("profiles") or []:
        cfg = expand_path(c["config"])
        try:
            d = json.loads(cfg.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            d = None
        if isinstance(d, dict):
            ents: dict[str, dict] = {}
            for n, v in (d.get("mcpServers") or {}).items():
                if n in reg_names:
                    ents[loc_key(("mcpServers", n))] = _entry_rec(v, None, f"mcp {n}")
            for ppath, pe in (d.get("projects") or {}).items():
                q = known_paths.get(canonical(Path(ppath)))
                if not q:
                    continue
                for n, v in ((pe or {}).get("mcpServers") or {}).items():
                    if n in reg_names:
                        ents[loc_key(("projects", ppath, "mcpServers", n))] = _entry_rec(v, q["id"], f"mcp {n} @ {q['id']}")
            add(cfg, "json", "claude", "home", f"claude:{c['name']} config", ents)
        st = expand_path(c["settings"])
        _seed_hook(led, st, "claude", f"claude:{c['name']} settings")

    cx = t.get("codex") or {}
    if cx.get("config"):
        path = expand_path(cx["config"])
        doc = _parse(path, "toml")
        ents = {loc_key(("mcp_servers", n)): _entry_rec(v, None, f"mcp {n}") for n, v in ((doc or {}).get("mcp_servers") or {}).items() if n in reg_names}
        add(path, "toml", "codex", "home", "codex config", ents)
    if cx.get("hooks"):
        _seed_hook(led, expand_path(cx["hooks"]), "codex", "codex hooks")

    ag = t.get("antigravity") or {}
    if ag.get("config"):
        path = expand_path(ag["config"])
        doc = _parse(path, "json")
        ents = {loc_key(("mcpServers", n)): _entry_rec(v, None, f"mcp {n}") for n, v in ((doc or {}).get("mcpServers") or {}).items() if n in reg_names}
        add(path, "json", "antigravity", "home", "antigravity config", ents)
    if ag.get("hooks"):
        hp = expand_path(ag["hooks"])
        doc = _parse(hp, "json")
        if isinstance(doc, dict) and isinstance(doc.get(AGY_HOOK_KEY), dict):
            add(hp, "json", "antigravity", "home", "antigravity hooks",
                {loc_key((AGY_HOOK_KEY,)): _entry_rec(doc[AGY_HOOK_KEY], None, "hook arei-safety", "ensure-present")})

    # Workspace files written by v2 `profile apply` (evidence: <repo>/.arei/profile.yaml)
    for root, meta in v2_profile_files.items():
        q = known_paths.get(root)
        pid = q["id"] if q else None
        active = set(meta.get("active_domain_mcps") or [])
        for rel, adapter, client, prefix in ((AGY_WS_FILE, "json", "antigravity", "mcpServers"), (CODEX_WS_FILE, "toml", "codex", "mcp_servers")):
            path = root.joinpath(*rel)
            doc = _parse(path, adapter)
            if not isinstance(doc, dict):
                continue
            servers = doc.get(prefix) or {}
            ents = {loc_key((prefix, n)): _entry_rec(v, pid, f"mcp {n}") for n, v in servers.items() if n in active and n in reg_names}
            others = {k for k in doc if k != prefix} | {n for n in servers if loc_key((prefix, n)) not in ents}
            add(path, adapter, client, "workspace", f"{client} workspace @ {pid or contract_str(str(root))}", ents, pid,
                created=not others)
    return led


def _seed_hook(led: Ledger, path: Path, client: str, label: str) -> None:
    doc = _parse(path, "json")
    groups = (((doc or {}).get("hooks") or {}).get("PreToolUse")) if isinstance(doc, dict) else None
    if not isinstance(groups, list):
        return
    for g in groups:
        if isinstance(g, dict) and any(isinstance(h, dict) and runs_executable(str(h.get("command", "")), HOOK_SUFFIX) for h in g.get("hooks") or []):
            led.files[str(path)] = {"adapter": "json", "client": client, "scope": "home", "label": label, "project": None,
                                    "created": False,
                                    "entries": {loc_key(("hooks", "PreToolUse", f"@hook:{HOOK_SUFFIX}")): _entry_rec(g, None, "hook arei-safety", "ensure-present")}}
            return


def _parse(path: Path, adapter: str) -> Any:
    data = read_bytes_or_none(path)
    if data is None:
        return None
    try:
        return adapter_for(adapter).plain(adapter_for(adapter).parse(data, path))
    except ValidationError:
        return None


def migrate(root: Path, *, dry_run: bool = False, guarded_zones: set[str] | None = None, config_only: bool = False, out=print) -> int:
    version = detect_version(root)
    if version == CONFIG_SCHEMA_VERSION:
        out("Configuration is already schema v3; nothing to migrate.")
        return 0
    if version != 2:
        raise ValidationError(f"cannot migrate: unsupported or missing manifest schema_version ({version!r})")
    st = StateDir(root)
    if dry_run:  # read-only: no lock and no state directory
        st.require_no_journal()
        return _migrate(root, st, dry_run=True, guarded_zones=guarded_zones, config_only=config_only, out=out)
    with FileLock(st.lock_path, timeout=10.0):
        st.require_no_journal()
        return _migrate(root, st, dry_run=False, guarded_zones=guarded_zones, config_only=config_only, out=out)


def _migrate(root: Path, st: StateDir, *, dry_run: bool, guarded_zones: set[str] | None, config_only: bool, out) -> int:
    from .desired import FileTarget

    res = convert(root, guarded_zones=guarded_zones)
    files: list[FilePlan] = []
    for rel, data in sorted(res.files.items()):
        path = root / rel
        before = read_bytes_or_none(path)
        ft = FileTarget(path=path, adapter="text-block", client="arei", scope="config", label=rel, private=False)
        files.append(FilePlan(ft, before, data, [EntryChange("update" if before else "create", ("(file)",), rel)], [], None, replannable=False))
    kept: list[Path] = []
    for path in res.removals:
        before = read_bytes_or_none(path)
        if before is None:
            continue
        if config_only and not is_within(canonical(path), canonical(root)):
            kept.append(path)  # a rehearsal on a copy must not touch the live installation's files
            continue
        ft = FileTarget(path=path, adapter="text-block", client="arei", scope="config", label=contract_str(str(path)), private=False)
        files.append(FilePlan(ft, before, None, [EntryChange("remove", ("(file)",), contract_str(str(path)))], [], None, replannable=False))
    for n in res.notes:
        out(f"  note: {n}")
    for path in kept:
        out(f"  keep      {contract_str(str(path))}  (outside the configuration directory; --config-only)")
    owned = sum(len(f.get("entries") or {}) for f in res.ledger.files.values())
    out(f"  ownership: {owned} native entr{'y' if owned == 1 else 'ies'} written by v2 recorded in {len(res.ledger.files)} file(s)")
    for fp in files:
        action = "create" if fp.before is None else ("delete" if fp.after is None else ("modify" if fp.writes else "unchanged"))
        out(f"  {action:9s} {fp.target.label}")
    _validate_result(root, res)  # the converted configuration must load before anything is written
    if dry_run:
        out("Dry run: nothing written. Next: `arei migrate` then `arei apply --dry-run`.")
        return 0
    cfg = load_config_from(root, res)
    r = execute(cfg, st, Plan(files, res.ledger, None), "migrate", secrets={}, receipt_extra={"migrated_from": 2})
    out(f"Migrated to schema v3. Snapshot of the v2 files: {r['snapshot']} (restore with `arei rollback --exact {r['snapshot']}`)")
    out("Next: `arei apply --dry-run` to review native changes, then `arei apply`.")
    return 0


def _validate_result(root: Path, res: MigrationResult) -> None:
    """Load the converted configuration from a scratch copy and validate it fully."""
    import tempfile

    with tempfile.TemporaryDirectory(prefix="arei-migrate-") as tmp:
        t = Path(tmp)
        for rel in ("manifest.yaml", "registry/mcps.yaml", "policies/trust-zones.yaml", "policies/safety.yaml", "projects.yaml",
                    "registry/skills.yaml"):
            src = res.files.get(rel)
            if src is not None:
                (t / rel).parent.mkdir(parents=True, exist_ok=True)
                (t / rel).write_bytes(src)
        (t / "profiles").mkdir(exist_ok=True)
        for rel, data in res.files.items():
            if rel.startswith("profiles/"):
                (t / rel).write_bytes(data)
        load_config(t)


def load_config_from(root: Path, res: MigrationResult):
    """A Config for snapshot settings, built from the converted manifest."""
    import tempfile

    with tempfile.TemporaryDirectory(prefix="arei-migrate-") as tmp:
        t = Path(tmp)
        for rel, data in res.files.items():
            (t / rel).parent.mkdir(parents=True, exist_ok=True)
            (t / rel).write_bytes(data)
        cfg = load_config(t)
    cfg.root = root
    sec = cfg.manifest.get("secrets") or {}
    if sec.get("vault_file"):
        cfg.secrets.vault_file = root / sec["vault_file"]
    if sec.get("sops_config"):
        cfg.secrets.sops_config = root / sec["sops_config"]
    mem = cfg.manifest.get("memory") or {}
    cfg.memory_global_dir = root / (mem.get("global_dir") or "memory/global")
    return cfg
