"""Load and validate the AREI configuration directory.

Validation is explicit code (never ``assert``) so it behaves the same under
``python -O``. Error messages name the file and the JSON path of the problem
but never echo configuration values.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from . import CONFIG_SCHEMA_VERSION
from .errors import ValidationError
from .gitutil import repo_info
from .paths import IS_WINDOWS, canonical, config_dir, expand_path, expand_str, is_within, real_home

VAR_RE = re.compile(r"\$\{([A-Z][A-Z0-9_]*)\}")
UNCLASSIFIED = "unclassified"


# --------------------------------------------------------------------------- YAML


class _UniqueKeyLoader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):  # type: ignore[misc]
    """SafeLoader that rejects duplicate mapping keys (silently last-wins otherwise)."""


def _construct_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
    loader.flatten_mapping(node)
    out: dict = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in out:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {key!r}", key_node.start_mark
            )
        out[key] = loader.construct_object(value_node, deep=deep)
    return out


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def load_yaml(path: Path, *, label: str | None = None) -> Any:
    label = label or path.name
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raise ValidationError(f"{label}: file not found") from None
    except UnicodeDecodeError:
        raise ValidationError(f"{label}: not valid UTF-8") from None
    try:
        return yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
        where = f" line {mark.line + 1}" if mark else ""
        problem = getattr(exc, "problem", None) or "syntax error"
        raise ValidationError(f"{label}:{where}: {problem}") from None


def front_matter(path: Path) -> dict:
    """The YAML block a Markdown note or skill starts with; ``{}`` if there is none."""
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            block = re.match(r"---[ \t]*\n(.*?)^---[ \t]*$", fh.read(8192), re.DOTALL | re.MULTILINE)
    except OSError:
        return {}
    if not block:
        return {}
    try:
        meta = yaml.safe_load(block[1])
    except yaml.YAMLError:  # agents write values such as `description: Fix: ...` without quotes
        meta = dict(re.findall(r"^([A-Za-z_-]+):[ \t]*(\S.*)$", block[1], re.MULTILINE))
    return meta if isinstance(meta, dict) else {}


def dump_yaml(data: Any) -> str:
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=100)


# --------------------------------------------------------------------------- schemas


def schema(name: str) -> dict:
    return json.loads(resources.files("arei.schemas").joinpath(f"{name}.schema.json").read_text(encoding="utf-8"))


def _fmt_path(parts: Any) -> str:
    out = ""
    for p in parts:
        out += f"[{p}]" if isinstance(p, int) else (f".{p}" if out else str(p))
    return out or "(root)"


def schema_errors(data: Any, schema_name: str, label: str) -> list[str]:
    validator = jsonschema.Draft202012Validator(schema(schema_name))
    problems = []
    for err in sorted(validator.iter_errors(data), key=lambda e: list(e.absolute_path)):
        where = _fmt_path(err.absolute_path)
        if err.validator in ("required", "additionalProperties", "propertyNames"):
            # These messages name keys, not values.
            problems.append(f"{label}: {where}: {err.message}")
        elif err.validator == "const" and list(err.absolute_path) == ["schema_version"]:
            problems.append(f"{label}: schema_version must be {err.validator_value} (run `arei migrate`)")
        elif err.validator in ("enum",):
            problems.append(f"{label}: {where}: must be one of {err.validator_value}")
        elif err.validator == "not":
            problems.append(f"{label}: {where}: contains fields that do not apply to this transport")
        else:
            problems.append(f"{label}: {where}: fails '{err.validator}' constraint")
    return problems


# --------------------------------------------------------------------------- model


@dataclass(frozen=True)
class ClaudeTarget:
    name: str
    config: Path
    settings: Path
    rules: Path | None

    @property
    def home_dir(self) -> Path:
        return self.config.parent if self.config.name == ".claude.json" and self.config.parent != real_home() else self.settings.parent


@dataclass(frozen=True)
class SimpleTarget:
    config: Path
    hooks: Path | None
    rules: Path | None


@dataclass
class Targets:
    claude: list[ClaudeTarget]
    codex: SimpleTarget | None
    antigravity: SimpleTarget | None
    antigravity_workspace_mcp: bool = False
    antigravity_shared_homes: list[Path] = field(default_factory=list)

    def global_files(self) -> list[Path]:
        files: list[Path] = []
        for c in self.claude:
            files += [c.config, c.settings]
        for t in (self.codex, self.antigravity):
            if t:
                files.append(t.config)
                if t.hooks:
                    files.append(t.hooks)
        return files


@dataclass(frozen=True)
class Zone:
    name: str
    classification: str
    paths: tuple[Path, ...]
    memory_visibility: frozenset[str]
    blocked_commands: tuple[str, ...]
    blocked_mcps: frozenset[str]
    description: str = ""
    isolation: dict | None = None

    @property
    def restricted(self) -> bool:
        return self.classification == "restricted"


@dataclass(frozen=True)
class Profile:
    name: str
    mcps: tuple[str, ...]
    blocked_mcps: frozenset[str]
    skills: tuple[str, ...]
    restricted: bool
    aliases: tuple[str, ...]
    description: str = ""


@dataclass(frozen=True)
class ProjectIntent:
    id: str
    path: Path  # canonical
    declared_path: str
    trust_zone: str | None
    profiles: tuple[str, ...]
    worktrees: str = "registered"
    workspace_credentials: str = "reference"


@dataclass
class SecretsConfig:
    backend: str
    vault_file: Path | None
    sops_config: Path | None
    age_key_file: Path | None


@dataclass
class Config:
    root: Path
    manifest: dict
    servers: dict[str, dict]
    profiles: dict[str, Profile]
    profile_aliases: dict[str, str]
    zones: dict[str, Zone]
    default_zone: str
    safety: dict
    projects: list[ProjectIntent]
    home_memory_visibility: frozenset[str]
    skills: dict | None
    targets: Targets
    secrets: SecretsConfig
    snapshot_encryption: str
    snapshot_retain: int
    memory_claude_dirs: list[Path]
    memory_global_dir: Path
    warnings: list[str] = field(default_factory=list)

    @property
    def global_profile(self) -> str:
        return self.manifest["global_profile"]

    @property
    def state_dir(self) -> Path:
        return self.root / "state"

    def resolve_profile_name(self, name: str) -> str:
        if name in self.profiles:
            return name
        if name in self.profile_aliases:
            return self.profile_aliases[name]
        raise ValidationError(f"unknown profile '{name}'", hint="see `arei profile list`")

    def zone_for(self, path: Path) -> str:
        """Longest-prefix zone for a path; ``default_zone`` otherwise."""
        return _zone_for(canonical(path), self.zones, self.default_zone)

    def session_zone(self, cwd: Path) -> str:
        """Zone of a session in ``cwd``: that of the repository, if it is in one. A linked
        worktree can be anywhere (Codex keeps them under ~/.codex) and is still its work."""
        repo = repo_info(cwd)
        return (_zone_for(repo.common_dir, self.zones, "") if repo else "") or self.zone_for(cwd)

    def session_project(self, cwd: Path) -> ProjectIntent | None:
        """Project of a session in ``cwd``, also in a linked worktree elsewhere."""
        found, repo = self.project_for(cwd), repo_info(cwd)
        return found or (self.project_for(repo.main_root) if repo and repo.main_root != repo.toplevel else None)

    def project_for(self, path: Path) -> ProjectIntent | None:
        """The innermost registered project containing ``path``. One registered at the
        home directory is about sessions in that directory, not about every folder below."""
        target, home = canonical(path), canonical(real_home())
        containing = [p for p in self.projects if target == p.path or (p.path != home and is_within(target, p.path))]
        return max(containing, key=lambda p: len(str(p.path)), default=None)


# --------------------------------------------------------------------------- loading


def _templates_root():
    return resources.files("arei.templates")


def load_config(root: Path | None = None) -> Config:
    root = root or config_dir()
    if not (root / "manifest.yaml").exists():
        raise ValidationError(
            f"no AREI configuration at {root}",
            hint="run `arei init` for a fresh install or `arei migrate` to adopt an existing one",
        )
    problems: list[str] = []
    warnings: list[str] = []

    def load(rel: str, schema_name: str | None, required: bool = True) -> Any:
        path = root / rel
        if not path.exists():
            if required:
                problems.append(f"{rel}: file not found")
            return None
        try:
            data = load_yaml(path, label=rel)
        except ValidationError as exc:
            problems.append(str(exc))
            return None
        if not isinstance(data, dict):
            problems.append(f"{rel}: top level must be a mapping")
            return None
        if schema_name:
            problems.extend(schema_errors(data, schema_name, rel))
        return data

    manifest = load("manifest.yaml", "manifest") or {}
    registry = load("registry/mcps.yaml", "registry") or {}
    zones_doc = load("policies/trust-zones.yaml", "trust-zones") or {}
    safety = load("policies/safety.yaml", "safety") or {}
    projects_doc = load("projects.yaml", "projects", required=False) or {"schema_version": CONFIG_SCHEMA_VERSION, "projects": []}
    skills = load("registry/skills.yaml", "skills", required=False)

    profiles: dict[str, Profile] = {}
    aliases: dict[str, str] = {}
    pdir = root / "profiles"
    for pf in sorted(pdir.glob("*.yaml")) if pdir.is_dir() else []:
        rel = f"profiles/{pf.name}"
        doc = load(rel, "profile")
        if not doc or not isinstance(doc.get("name"), str):
            continue
        if doc["name"] != pf.stem:
            problems.append(f"{rel}: name must match file name '{pf.stem}'")
        prof = Profile(
            name=doc["name"],
            mcps=tuple(doc.get("mcps") or []),
            blocked_mcps=frozenset(doc.get("blocked_mcps") or []),
            skills=tuple(doc.get("skills") or []),
            restricted=bool(doc.get("restricted", False)),
            aliases=tuple(doc.get("aliases") or []),
            description=str(doc.get("description") or ""),
        )
        profiles[prof.name] = prof
        for a in prof.aliases:
            if a in aliases or a in profiles:
                problems.append(f"{rel}: alias '{a}' collides with another profile or alias")
            aliases[a] = prof.name
    if not profiles:
        problems.append("profiles/: no profiles found")

    if problems:
        raise ValidationError("configuration is invalid:\n  - " + "\n  - ".join(problems))

    servers: dict[str, dict] = registry.get("servers") or {}

    # Zones
    zones: dict[str, Zone] = {}
    for zname, z in (zones_doc.get("zones") or {}).items():
        zpaths = tuple(canonical(p) for p in z.get("paths") or [])
        for raw in z.get("paths") or []:
            if not expand_path(raw).is_absolute():
                problems.append(f"policies/trust-zones.yaml: zones.{zname}.paths: '{raw}' is not absolute after expansion")
        zones[zname] = Zone(
            name=zname,
            classification=z["classification"],
            paths=zpaths,
            memory_visibility=frozenset(z.get("memory_visibility") or [zname]),
            blocked_commands=tuple(z.get("blocked_commands") or []),
            blocked_mcps=frozenset(z.get("blocked_mcps") or []),
            description=str(z.get("description") or ""),
            isolation=dict(z["isolation"]) if z.get("isolation") else None,
        )
        if z.get("isolation") and z["classification"] != "restricted":
            problems.append(f"policies/trust-zones.yaml: zones.{zname}.isolation only applies to restricted zones")
    default_zone = zones_doc.get("default_zone") or "global-infra"
    if default_zone not in zones:
        problems.append(f"policies/trust-zones.yaml: default_zone '{default_zone}' is not a defined zone")
    for z in zones.values():
        for v in z.memory_visibility:
            if v not in zones and v != UNCLASSIFIED:
                problems.append(f"policies/trust-zones.yaml: zones.{z.name}.memory_visibility references unknown zone '{v}'")
        for m in z.blocked_mcps:
            if m not in servers:
                warnings.append(f"zone '{z.name}' blocks unknown MCP '{m}'")

    # Profiles -> servers
    if manifest.get("global_profile") not in profiles:
        problems.append(f"manifest.yaml: global_profile '{manifest.get('global_profile')}' is not a defined profile")
    for prof in profiles.values():
        for m in list(prof.mcps) + list(prof.blocked_mcps):
            if m not in servers:
                problems.append(f"profiles/{prof.name}.yaml: references unknown MCP '{m}'")

    # Per-folder blocks only govern what projects add; the global profile reaches every folder.
    baseline = profiles.get(manifest.get("global_profile"))
    for z in zones.values():
        for m in sorted(z.blocked_mcps & set(baseline.mcps if baseline else ())):
            warnings.append(f"zone '{z.name}' blocks MCP '{m}', but the global profile '{baseline.name}' configures it for every "
                            f"folder, so the block has no effect; move '{m}' to a project profile")

    # Servers: template variables and adapter references
    claude_names = {p["name"] for p in ((manifest.get("targets") or {}).get("claude_code") or {}).get("profiles") or []}
    for sname, spec in servers.items():
        for fld in ("headers", "optional_headers", "env", "optional_env"):
            for k, v in (spec.get(fld) or {}).items():
                for bad in re.findall(r"\$\{([^}]*)\}", v):
                    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", bad):
                        problems.append(f"registry/mcps.yaml: servers.{sname}.{fld}.{k}: invalid variable reference")
        for cp in ((spec.get("adapters") or {}).get("claude_profiles") or {}):
            if cp not in claude_names:
                problems.append(f"registry/mcps.yaml: servers.{sname}.adapters.claude_profiles: unknown Claude target '{cp}'")

    # Safety regexes
    from .safety_hook import compile_rules  # local import: hook module is dependency-light

    try:
        compile_rules(safety)
    except ValidationError as exc:
        problems.append(str(exc))

    # Projects
    projects: list[ProjectIntent] = []
    seen_ids: set[str] = set()
    seen_paths: dict[Path, str] = {}
    tmp_cfg_zones = (zones, default_zone)
    for i, p in enumerate(projects_doc.get("projects") or []):
        where = f"projects.yaml: projects[{i}]"
        raw = p["path"]
        if not expand_path(raw).is_absolute():
            problems.append(f"{where}: path is not absolute after expansion")
            continue
        cpath = canonical(raw)
        if p["id"] in seen_ids:
            problems.append(f"{where}: duplicate id '{p['id']}'")
        seen_ids.add(p["id"])
        if cpath in seen_paths:
            problems.append(f"{where}: same path as project '{seen_paths[cpath]}'")
        seen_paths[cpath] = p["id"]
        resolved_profiles = []
        for pn in p.get("profiles") or []:
            if pn in profiles:
                resolved_profiles.append(pn)
            elif pn in aliases:
                resolved_profiles.append(aliases[pn])
                warnings.append(f"project '{p['id']}' uses deprecated profile name '{pn}' (now '{aliases[pn]}')")
            else:
                problems.append(f"{where}: unknown profile '{pn}'")
        derived = _zone_for(cpath, *tmp_cfg_zones)
        declared = p.get("trust_zone")
        if declared is not None and declared != derived:
            problems.append(
                f"{where}: trust_zone '{declared}' disagrees with the zone derived from its path ('{derived}'); "
                "zones are decided by path so hooks, memory and capabilities agree"
            )
        creds = p.get("workspace_credentials", "reference")
        if creds == "local-file" and derived in zones and zones[derived].classification != "standard":
            problems.append(f"{where}: workspace_credentials 'local-file' is only allowed in standard zones "
                            f"(zone '{derived}' is {zones[derived].classification})")
        projects.append(ProjectIntent(p["id"], cpath, raw, declared, tuple(dict.fromkeys(resolved_profiles)),
                                      p.get("worktrees", "registered"), creds))

    # Targets
    t = manifest.get("targets") or {}
    claude = [
        ClaudeTarget(
            name=c["name"],
            config=expand_path(c["config"]),
            settings=expand_path(c["settings"]),
            rules=expand_path(c["rules"]) if c.get("rules") else None,
        )
        for c in (t.get("claude_code") or {}).get("profiles") or []
    ]

    def simple(key: str) -> SimpleTarget | None:
        v = t.get(key)
        if not v:
            return None
        return SimpleTarget(
            config=expand_path(v["config"]),
            hooks=expand_path(v["hooks"]) if v.get("hooks") else None,
            rules=expand_path(v["rules"]) if v.get("rules") else None,
        )

    agy = t.get("antigravity") or {}
    targets = Targets(
        claude=claude,
        codex=simple("codex"),
        antigravity=simple("antigravity"),
        antigravity_workspace_mcp=bool(agy.get("workspace_mcp", False)),
        antigravity_shared_homes=[expand_path(h) for h in agy.get("shared_homes") or []],
    )
    names = [c.name for c in claude]
    if len(names) != len(set(names)):
        problems.append("manifest.yaml: duplicate Claude target names")

    sec = manifest.get("secrets") or {"backend": "none"}
    secrets_cfg = SecretsConfig(
        backend=sec["backend"],
        vault_file=(root / sec["vault_file"]) if sec.get("vault_file") else None,
        sops_config=(root / sec["sops_config"]) if sec.get("sops_config") else None,
        age_key_file=expand_path(sec["age_key_file"]) if sec.get("age_key_file") else None,
    )
    snaps = manifest.get("snapshots") or {}
    encryption = snaps.get("encryption") or ("age" if secrets_cfg.age_key_file else "none")
    mem = manifest.get("memory") or {}
    if mem.get("claude_project_dirs"):
        claude_dirs = [expand_path(d) for d in mem["claude_project_dirs"]]
    else:
        claude_dirs = []
        for c in claude:
            d = (c.settings.parent / "projects")
            if canonical(d) not in [canonical(x) for x in claude_dirs]:
                claude_dirs.append(d)
    global_dir = root / (mem.get("global_dir") or "memory/global")

    if problems:
        raise ValidationError("configuration is invalid:\n  - " + "\n  - ".join(problems))

    return Config(
        root=root,
        manifest=manifest,
        servers=servers,
        profiles=profiles,
        profile_aliases=aliases,
        zones=zones,
        default_zone=default_zone,
        safety=safety,
        projects=projects,
        home_memory_visibility=frozenset(zones_doc.get("home_memory_visibility") or []),
        skills=skills,
        targets=targets,
        secrets=secrets_cfg,
        snapshot_encryption=encryption,
        snapshot_retain=int(snaps.get("retain") or 20),
        memory_claude_dirs=claude_dirs,
        memory_global_dir=global_dir,
        warnings=warnings,
    )


def _zone_for(path: Path, zones: dict[str, Zone], default: str) -> str:
    best, best_len = None, -1
    for zone in zones.values():
        for prefix in zone.paths:
            if is_within(path, prefix) and len(str(prefix)) > best_len:
                best, best_len = zone.name, len(str(prefix))
    return best or default


RESERVED_VARS = frozenset({"HOME", "AREI_HOME"})


def template_vars(value: str) -> list[str]:
    """Credential variable names referenced in ``value`` (path placeholders excluded)."""
    return [v for v in VAR_RE.findall(value) if v not in RESERVED_VARS]


def portable(value: str) -> str:
    """Express an absolute path under the real home with ``${HOME}``."""
    home = str(real_home())
    if value == home:
        return "${HOME}"
    if value.startswith(home + "/"):
        return "${HOME}" + value[len(home):]
    if IS_WINDOWS:
        home_norm = home.replace("\\", "/").rstrip("/")
        val_norm = value.replace("\\", "/")
        if val_norm.lower() == home_norm.lower():
            return "${HOME}"
        if val_norm.lower().startswith(home_norm.lower() + "/"):
            return "${HOME}" + val_norm[len(home_norm):]
    return value


__all__ = [
    "Config",
    "ClaudeTarget",
    "ProjectIntent",
    "Profile",
    "SimpleTarget",
    "Targets",
    "Zone",
    "UNCLASSIFIED",
    "dump_yaml",
    "expand_str",
    "load_config",
    "load_yaml",
    "portable",
    "schema_errors",
    "template_vars",
]
