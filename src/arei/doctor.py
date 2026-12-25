"""Health and security posture checks. Read-only; never prints credential values."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from . import __version__
from .config import Config
from .desired import DesiredState
from .errors import AreiError
from .fsutil import read_bytes_or_none
from .paths import IS_WINDOWS, canonical, contract_str, expand_path, find_executable, is_within, platform_id, real_home
from .state import StateDir

UNPINNED_RE = re.compile(r"^(@?[A-Za-z0-9._/-]+)@latest$")

# Where clients and common tools keep a token and nothing an agent has a reason to read.
# The policy template protects all of them.
CREDENTIAL_FILES = (
    "~/.claude/.credentials.json", "~/.claude/oauth_token", "~/.claude-*/.credentials.json", "~/.claude-*/oauth_token",
    "~/.codex/auth.json", "~/.codex/.credentials.json",
    "~/.gemini/oauth_creds.json", "~/.gemini/mcp-oauth-tokens.json", "~/.gemini/jetski-standalone-oauth-token",
    "~/.gemini/antigravity/mcp_oauth_tokens.json", "~/.gemini/antigravity-cli/antigravity-oauth-token",
    "~/.config/sops/age/keys.txt", "~/.ssh/id_*", "~/.aws/credentials", "~/.netrc", "~/.git-credentials",
    "~/.config/gcloud/application_default_credentials.json", "~/.config/gcloud/credentials.db",
    "~/.cache/huggingface/token", "~/.cache/huggingface/stored_tokens", "~/.kaggle/kaggle.json",
)


@dataclass
class Check:
    id: str
    level: str  # ok | warn | fail | info
    message: str


def _mode(p: Path) -> int | None:
    try:
        return stat.S_IMODE(os.stat(p).st_mode)
    except OSError:
        return None


def _check_credential_files(cfg: Config, add) -> None:
    """Credential files on this machine that the accident guard would let an agent read."""
    import glob

    from .safety_hook import decide_file, load_policy

    rules, _ = load_policy(cfg.root)
    if not any(r.check == "secret_read" for r in rules):
        return  # the user removed the rule on purpose
    homes = [real_home(), *cfg.targets.antigravity_shared_homes]
    found = {f for home in homes for pattern in CREDENTIAL_FILES for f in glob.glob(str(home) + pattern[1:]) if not f.endswith(".pub")}
    exposed = sorted(f for f in found if os.path.isfile(f) and not decide_file("Read", {"file_path": f}, "", rules))
    add("credential-files", "warn" if exposed else "ok",
        f"not protected by the no-secret-read rule in policies/safety.yaml: {', '.join(map(contract_str, exposed))}" if exposed
        else f"{len(found)} credential file(s) covered by the accident guard")


def _check_duplicate_rules(cfg: Config, add) -> None:
    """Folders whose own instructions are the shared rules again: sessions there pay for them twice."""
    from .linkage import rules_source, rules_targets

    shared = read_bytes_or_none(rules_source(cfg))
    if not shared:
        return
    global_files = {expand_path(p) for p in rules_targets(cfg)}
    folders = dict.fromkeys([cfg.root, *(p.path for p in cfg.projects)])
    twice = [f for folder in folders for name in ("AGENTS.md", "CLAUDE.md", "GEMINI.md", ".claude/CLAUDE.md")
             if (f := folder / name) not in global_files and f.is_file() and f.read_bytes() == shared]
    if twice:
        add("rules", "warn", "same text as the shared rules, so sessions in that folder load it twice: "
            + ", ".join(contract_str(str(f)) for f in twice))


def _check_project_skills(cfg: Config, desired: DesiredState | None, add) -> None:
    from . import scoped_skills

    if desired is None or not any(scoped_skills.scoped_names(cfg, p) for p in cfg.profiles):
        return
    links = scoped_skills.plan_links(cfg, desired.skill_links, desired.frozen_projects)
    problems = [d.message for d in desired.diagnostics if d.level == "warn" and "skill" in d.message]
    problems += [f"{contract_str(str(c.path))}: {c.detail}" for c in links.changes if c.kind == "conflict"]
    if links.writes:
        problems.append(f"{len(links.writes)} link(s) out of date (run `arei apply`)")
    add("project-skills", "warn" if problems else "ok",
        "; ".join(problems[:6]) if problems else f"{len(desired.skill_links)} link(s) in place")


def run_checks(cfg: Config) -> list[Check]:
    from .desired import build
    from .engine import make_plan
    from .hooks import status as hook_status
    from .linkage import rules_status, skills_status
    from .render import contains_secret
    from .secrets import Vault

    out: list[Check] = []
    add = lambda i, lvl, msg: out.append(Check(i, lvl, msg))  # noqa: E731

    add("runtime", "ok", f"arei {__version__} on Python {sys.version.split()[0]} ({platform_id()}), interpreter {contract_str(sys.executable)}")
    for w in cfg.warnings:
        add("config", "warn", w)
    add("config", "ok", f"configuration valid ({len(cfg.servers)} servers, {len(cfg.profiles)} profiles, {len(cfg.projects)} projects)")

    # Vault
    vault = Vault(cfg.secrets)
    vs = vault.status()
    secrets = vault.load() if vs.state == "ok" else {}
    if vs.state == "ok":
        add("vault", "ok", f"SOPS+age vault decrypts ({len(vs.populated)} populated, {len(vs.empty)} empty)")
    elif vs.state == "disabled":
        add("vault", "info", "secrets backend disabled")
    elif vs.state == "absent":
        add("vault", "warn", "vault file not found; servers needing credentials are skipped")
    else:
        add("vault", "fail", f"vault: {vs.detail or 'error'}")
    if cfg.secrets.age_key_file and cfg.secrets.age_key_file.exists() and not IS_WINDOWS:
        m = _mode(cfg.secrets.age_key_file)
        add("age-key", "ok" if m is not None and not (m & 0o077) else "fail", f"age identity mode {oct(m or 0)}")
    if (cfg.root / "secrets.env").exists():
        add("plaintext-env", "fail", "plaintext secrets.env exists in the AREI config directory")

    # Journal / drift
    st = StateDir(cfg.root)
    try:
        j = st.load_journal()
    except AreiError as exc:
        j = None
        add("journal", "fail", str(exc))
    if j:
        add("journal", "fail", f"interrupted '{j.get('operation')}' transaction; run `arei recover`")
    desired = None
    try:
        desired = build(cfg, secrets)
        plan = make_plan(cfg, desired, st.load_ledger(), secrets)
        n = len(plan.writes)
        if plan.conflicts:
            add("drift", "warn", f"{len(plan.conflicts)} conflicting entr(y/ies); see `arei plan`")
        add("drift", "ok" if n == 0 else "warn", "native files match the desired state" if n == 0 else f"{n} file(s) differ from the desired state; see `arei plan`")
        for d in desired.diagnostics:
            if d.level in ("warn", "blocked"):
                add("projects", "warn", d.message)
        restricted = [p.intent.id for p in desired.projects if p.status == "restricted-unsupported"]
        add("restricted", "info", f"restricted projects (no capabilities configured): {', '.join(restricted) or 'none'}")
    except AreiError as exc:
        add("drift", "fail", f"cannot plan: {exc}")

    # Permissions and plaintext credentials in files AREI manages
    if not IS_WINDOWS:
        cred_files = [c.config for c in cfg.targets.claude]
        for t in (cfg.targets.codex, cfg.targets.antigravity):
            if t:
                cred_files.append(t.config)
        loose = []
        for p in cred_files:
            m = _mode(p)
            if m is not None and m & 0o077:
                loose.append(f"{contract_str(str(p))} ({oct(m)})")
        add("permissions", "fail" if loose else "ok", ("credential-bearing files readable by others: " + ", ".join(loose)) if loose
            else "credential-bearing native files are owner-only")
    if secrets:
        leaks: list[str] = []
        allowed: list[str] = []
        local = {p.id for p in cfg.projects if p.workspace_credentials == "local-file"}

        def note_leak(path: Path, project: str | None) -> None:
            label = contract_str(str(path))
            if label in leaks or label in allowed:
                return
            (allowed if project in local and _local_only(path) else leaks).append(label)

        for path_str, rec in st.load_ledger().files.items():
            if rec.get("scope") == "workspace":
                data = read_bytes_or_none(Path(path_str))
                if data and contains_secret(data.decode("utf-8", "replace"), secrets):
                    note_leak(Path(path_str), rec.get("project"))
        globals_ = {canonical(x) for x in cfg.targets.global_files()}
        home_c = canonical(real_home())
        for p in cfg.projects:
            if p.path == home_c:
                continue  # the home directory's .codex/config.toml is the user-level file
            for rel in ((".agents", "mcp_config.json"), (".codex", "config.toml")):
                f = p.path.joinpath(*rel)
                if canonical(f) in globals_:
                    continue
                data = read_bytes_or_none(f)
                if data and contains_secret(data.decode("utf-8", "replace"), secrets):
                    note_leak(f, p.id)
        if leaks:
            add("workspace-secrets", "fail", "credential values in project directories: " + ", ".join(leaks)
                + (" (outside a `workspace_credentials: local-file` project, tracked by Git, not ignored, or readable by others)"))
        elif allowed:
            add("workspace-secrets", "warn", "local-only credential fallback (workspace_credentials: local-file), owner-only and "
                "ignored by Git: " + ", ".join(allowed))
        else:
            add("workspace-secrets", "ok", "no vault values in project workspace files")

    # Hooks
    for h in hook_status(cfg):
        if h.state == "file-missing":
            add("hook", "info", f"{h.client}: {contract_str(str(h.file))} not present (client not installed?)")
        elif h.state != "installed":
            add("hook", "warn", f"{h.client}: accident guard not installed ({h.state})")
        else:
            add("hook", "warn" if h.note else "ok", f"{h.client}: accident guard installed" + (f"; {h.note}" if h.note else ""))

    try:
        _check_credential_files(cfg, add)
    except Exception as exc:  # noqa: BLE001 - whatever makes the hook allow everything
        add("credential-files", "fail", f"the accident guard cannot load its policy: {exc}")

    # Entry points (interpreter consistency)
    for name in ("arei", "arei-memory", "arei-safety-hook"):
        p = find_executable(name)
        if not p:
            add("entrypoint", "warn", f"'{name}' not on PATH")
            continue
        detail = _entry_interpreter(Path(p))
        add("entrypoint", "ok" if detail[0] else "warn", f"{name}: {detail[1]}")

    # Rules and skills
    for r in rules_status(cfg):
        add("rules", "ok" if r.state == "ok" else "warn", f"{contract_str(str(r.dest))}: {r.state}" + (f" ({r.detail})" if r.detail else ""))
    bad_skills = [s for s in skills_status(cfg) if s.state != "ok"]
    if cfg.skills:
        add("skills", "ok" if not bad_skills else "warn", "skill mirrors consistent" if not bad_skills else
            "; ".join(f"{contract_str(str(s.dest))}: {s.state}" for s in bad_skills[:6]))
    _check_duplicate_rules(cfg, add)
    _check_project_skills(cfg, desired, add)

    # Supply chain: unpinned launchers
    unpinned = []
    for name, spec in cfg.servers.items():
        if spec.get("transport") != "stdio":
            continue
        cmd = re.split(r"[\\/]", str(spec.get("command", "")))[-1].lower()
        for suf in (".exe", ".cmd", ".bat"):
            if cmd.endswith(suf):
                cmd = cmd[:-len(suf)]
                break
        args = [a for a in spec.get("args") or [] if not a.startswith("-")]
        if cmd in ("npx", "bunx", "pnpx") and args and (UNPINNED_RE.match(args[0]) or "@" not in args[0].lstrip("@")):
            unpinned.append(name)
        if cmd in ("uvx", "pipx") and args and not re.search(r"(==|@)[0-9]", args[0]):
            unpinned.append(name)
    add("pinning", "warn" if unpinned else "ok", ("unpinned package launchers (run unreviewed new code on each start): " + ", ".join(unpinned))
        if unpinned else "all package launchers pinned to exact versions")

    # Secondary Antigravity homes: they must share the main configuration, and no entry point
    # in ~/.local/bin may resolve into them (it would run under the other account's HOME).
    lb = real_home() / ".local" / "bin"
    for h in cfg.targets.antigravity_shared_homes:
        link = h / ".gemini" / "config"
        if cfg.targets.antigravity:
            ok = link.is_symlink() and canonical(link) == canonical(cfg.targets.antigravity.config.parent)
            add("shared-home", "ok" if ok else "warn", f"{contract_str(str(link))} {'shares' if ok else 'does not share'} the Antigravity config")
        if lb.is_dir() and not IS_WINDOWS:
            leaks = [p.name for p in lb.iterdir() if p.is_symlink() and is_within(Path(os.path.realpath(p)), h)]
            add("shared-home-leaks", "fail" if leaks else "ok",
                f"~/.local/bin entries resolving into {contract_str(str(h))}: {', '.join(leaks)}" if leaks
                else f"no ~/.local/bin entries resolve into {contract_str(str(h))}")

    # Legacy artifacts
    if (cfg.root / "memory" / "index.sqlite").exists():
        add("legacy", "warn", "v2 all-zone memory index still present (memory/index.sqlite); `arei migrate` removes it")
    # Disk and snapshots
    try:
        free = shutil.disk_usage(real_home()).free / 1024**3
        add("disk", "ok" if free >= 50 else "warn", f"{free:.1f} GiB free")
    except OSError:
        pass
    from .snapshots import list_snapshots

    snaps = list_snapshots(st.snapshots_path)
    add("snapshots", "info", f"{sum(1 for _, legacy in snaps if not legacy)} v3 snapshot(s), {sum(1 for _, legacy in snaps if legacy)} legacy v2 ({cfg.snapshot_encryption} encryption)")
    return out


def _local_only(path: Path) -> bool:
    """Owner-only, not tracked and ignored by Git (when inside a repository)."""
    from .gitutil import is_ignored, is_tracked, repo_info

    if not IS_WINDOWS:
        try:
            if stat.S_IMODE(path.stat().st_mode) & 0o077:
                return False
        except OSError:
            return False
    root = path.parent.parent
    if repo_info(root) is None:
        return True
    rel = f"{path.parent.name}/{path.name}"
    return not is_tracked(root, rel) and is_ignored(root, rel)


def _entry_interpreter(path: Path) -> tuple[bool, str]:
    try:
        with open(path, "rb") as fh:
            first = fh.readline(512).decode("utf-8", "replace").strip()
    except OSError:
        return False, "unreadable"
    if not first.startswith("#!"):
        return True, f"{contract_str(str(path))} (binary launcher)"
    interp = first[2:].strip().split()
    if not interp:
        return False, "empty shebang"
    if os.path.basename(interp[0]) == "env":
        return False, f"{contract_str(str(path))} uses '#!/usr/bin/env', so the Python on PATH decides whether dependencies exist"
    ok = Path(interp[0]).exists()
    return ok, f"{contract_str(str(path))} -> {contract_str(interp[0])}" + ("" if ok else " (missing interpreter)")


def render(checks: list[Check], *, as_json: bool = False, verbose: bool = False) -> tuple[str, int]:
    """Text or JSON, and the exit code. The text names only what needs attention unless ``verbose``."""
    count = {level: sum(c.level == level for c in checks) for level in ("ok", "info", "warn", "fail")}
    code = 1 if count["fail"] else 0
    if as_json:
        return json.dumps({"healthy": not code, "checks": [asdict(c) for c in checks]}, indent=2), code
    shown = [c for c in checks if verbose or c.level in ("warn", "fail")]
    lines = [f"  [{c.level.upper():4s}] {c.id:17s} {c.message}" for c in shown]
    summary = f"{'Not healthy' if code else 'Healthy'}: {count['fail']} failed, {count['warn']} warning(s), {count['ok']} passed"
    return "\n".join([*lines, *([""] if lines else []), summary + ("." if verbose else " (--verbose lists all).")]), code
