"""What a new session starts with, in tokens, before anyone has typed anything.

Whatever AREI hands to every session is paid for in every session: the shared
rules, the skill listing, the MCP servers. ``arei context`` adds it up per client
for one folder, so that a skill, server or paragraph that is not worth its price
can be moved to a project profile or dropped.

Token counts are estimates (four characters each). What each client loads at the
start follows its documentation, summed up in docs/compatibility.md. MCP sizes come
from the last ``arei probe``, which stores them in ``state/mcp-sizes.json``.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .config import Config, front_matter
from .desired import compose
from .fsutil import atomic_write, json_bytes, secure_mkdir
from .linkage import rules_source, rules_targets
from .paths import canonical, contract_str, expand_path

CLIENTS = ("claude", "codex", "antigravity")
_DESCRIPTION_CAP = 1536  # characters of a skill description Claude Code lists
_INSTRUCTION_CAP = 1024  # tokens (4,096 characters) of a server's instructions it keeps


def estimate(text: str) -> int:
    return (len(text) + 3) // 4


# ------------------------------------------------------------------------- MCP sizes


@dataclass
class ServerSize:
    tools: int
    definitions: int  # every tool's name, description and schema
    names: int
    instructions: int


def measure_server(name: str, tools: list[dict], instructions: str) -> ServerSize:
    definitions = [json.dumps({k: t[k] for k in ("name", "description", "inputSchema") if k in t}) for t in tools]
    return ServerSize(len(tools), sum(map(estimate, definitions)),
                      sum(estimate(f"mcp__{name}__{t.get('name', '')}\n") for t in tools), estimate(instructions))


def _sizes_path(cfg: Config) -> Path:
    return cfg.state_dir / "mcp-sizes.json"


def load_sizes(cfg: Config) -> dict[str, ServerSize]:
    try:
        doc = json.loads(_sizes_path(cfg).read_text(encoding="utf-8"))
        return {name: ServerSize(**size) for name, size in doc.items()}
    except (OSError, ValueError, TypeError, AttributeError):
        return {}  # measured again by the next probe


def save_sizes(cfg: Config, sizes: dict[str, ServerSize]) -> None:
    if not sizes:
        return
    known = {name: size for name, size in {**load_sizes(cfg), **sizes}.items() if name in cfg.servers}
    secure_mkdir(cfg.state_dir)
    atomic_write(_sizes_path(cfg), json_bytes({n: asdict(s) for n, s in sorted(known.items())}, indent=1) + b"\n", mode=0o600)


# ---------------------------------------------------------------------------- report


@dataclass
class Report:
    folder: str
    project: str | None
    rows: list[tuple[str, dict[str, int]]] = field(default_factory=list)  # (what, tokens by client)
    servers: dict[str, ServerSize | None] = field(default_factory=dict)  # None: never measured

    def total(self, client: str) -> int:
        return sum(tokens.get(client, 0) for _, tokens in self.rows)


def _file_tokens(path: Path) -> int:
    try:
        return estimate(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return 0


def _description(skill: Path) -> str:
    meta = front_matter(skill / "SKILL.md")
    return " ".join(str(meta.get(k) or "") for k in ("description", "when_to_use")).strip()


def _skills(folders: list[Path]) -> dict[str, Path]:
    return {d.name: d for folder in folders if folder.is_dir() for d in sorted(folder.iterdir()) if (d / "SKILL.md").is_file()}


def _instruction_files(folder: Path, root: Path, own: set[Path]) -> dict[Path, set[str]]:
    """Instruction files of the folder itself, with the clients that read them at the start."""
    out: dict[Path, set[str]] = {}

    def add(client: str, *names: str, folders: list[Path]) -> bool:
        found = [f for d in folders for n in names if (f := d / n).is_file() and f not in own]
        for f in found:
            out.setdefault(f, set()).add(client)
        return bool(found)

    upwards = [folder, *folder.parents]
    if not add("claude", "CLAUDE.md", ".claude/CLAUDE.md", "CLAUDE.local.md", folders=upwards):
        add("claude", "AGENTS.md", ".claude/AGENTS.md", folders=upwards)  # only without any of the above
    inside = [d for d in upwards if d == root or root in d.parents]
    for d in inside:
        add("codex", "AGENTS.override.md", folders=[d]) or add("codex", "AGENTS.md", folders=[d])
        for rule in sorted((d / ".agents" / "rules").glob("*.md")):
            if front_matter(rule).get("trigger") == "always_on":
                out.setdefault(rule, set()).add("antigravity")
    add("antigravity", "AGENTS.md", "GEMINI.md", ".agents/AGENTS.md", ".agents/GEMINI.md", folders=inside)
    return out


def report(cfg: Config, folder: Path) -> Report:
    from .gitutil import repo_info

    folder = canonical(folder)
    repo = repo_info(folder)
    project = cfg.session_project(folder)
    root = repo.toplevel if repo else project.path if project else folder
    t = cfg.targets
    installed = {"claude": bool(t.claude), "codex": t.codex is not None, "antigravity": t.antigravity is not None}
    clients = [c for c in CLIENTS if installed[c]]
    out = Report(contract_str(str(folder)), project.id if project else None)

    rules = _file_tokens(rules_source(cfg))
    out.rows.append(("shared rules", dict.fromkeys(clients, rules)))
    own = {expand_path(p) for p in rules_targets(cfg)}
    for path, readers in sorted(_instruction_files(folder, root, own).items()):
        out.rows.append((contract_str(str(path)), {c: _file_tokens(path) for c in clients if c in readers}))

    shared = expand_path((cfg.skills or {}).get("canonical_dir") or "~/.agents/skills")
    places = {
        "claude": [t.claude[0].settings.parent / "skills", root / ".claude" / "skills"] if t.claude else [],
        "codex": [t.codex.config.parent / "skills", shared, root / ".agents" / "skills"] if t.codex else [],
        "antigravity": [t.antigravity.config.parent / "skills", root / ".agents" / "skills"] if t.antigravity else [],
    }
    skills = {c: _skills(places[c]) for c in clients}

    def entry(client: str, name: str, folder: Path) -> str:
        if client == "claude":
            return f"{name}: {_description(folder)[:_DESCRIPTION_CAP]}"
        return f"{name}: {folder / 'SKILL.md'}" + (f" {_description(folder)}" if client == "antigravity" else "")

    listed = {c: sum(estimate(entry(c, *skill)) for skill in found.items()) for c, found in skills.items()}
    if any(listed.values()):
        out.rows.append((f"{max(map(len, skills.values()))} skills", listed))

    names = compose(cfg, [cfg.global_profile], None)[0]
    if project:
        names += [s for s in compose(cfg, list(project.profiles), cfg.zone_for(project.path))[0] if s not in names]
    sizes = load_sizes(cfg)
    out.servers = {name: sizes.get(name) for name in names}
    known = [s for s in out.servers.values() if s]
    if names:
        # Claude Code: names and instructions; Codex: instructions; Antigravity: names.
        mcp = {"claude": sum(s.names + min(s.instructions, _INSTRUCTION_CAP) for s in known),
               "codex": sum(s.instructions for s in known), "antigravity": sum(s.names for s in known)}
        out.rows.append((f"{len(names)} MCP servers", {c: mcp[c] for c in clients}))
    return out


_TITLES = {"claude": "Claude Code", "codex": "Codex", "antigravity": "Antigravity"}


def render(r: Report) -> str:
    clients = [c for c in CLIENTS if any(c in tokens for _, tokens in r.rows)]
    width = max(len(what) for what, _ in r.rows) + 2
    line = lambda what, cells: f"  {what:{width}s}" + "".join(f"{c:>13s}" for c in cells)  # noqa: E731
    out = [f"A session in {r.folder}{f' (project {r.project})' if r.project else ''} starts with about this many tokens:", "",
           line("", [_TITLES[c] for c in clients])]
    out += [line(what, [f"{tokens[c]:,}" if c in tokens else "-" for c in clients]) for what, tokens in r.rows]
    out.append(line("total", [f"{r.total(c):,}" for c in clients]))
    known = sorted(((n, s) for n, s in r.servers.items() if s), key=lambda e: -e[1].definitions)
    if known:
        out += ["", f"Loaded when first used: {sum(s.tools for _, s in known)} MCP tool definitions, "
                f"{sum(s.definitions for _, s in known):,} tokens ({', '.join(f'{n} {s.definitions:,}' for n, s in known)})."]
    if missing := [n for n, s in r.servers.items() if not s]:
        out.append(f"Not measured, so not counted: {', '.join(missing)} (`arei probe` measures servers that do not sign in through the client).")
    return "\n".join(out)


__all__ = ["Report", "ServerSize", "estimate", "load_sizes", "measure_server", "render", "report", "save_sizes"]
