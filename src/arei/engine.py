"""Plan, apply, roll back and recover native configuration changes.

Guarantees (see docs/architecture.md, "Transactions"):

* **Validate before writing.** Every input and every target file is parsed and
  every rendered result re-parsed before the first write. A malformed file
  anywhere aborts the operation with no writes.
* **Ownership.** Only entries recorded in the ledger (or explicitly adopted)
  are changed. A same-name entry AREI does not own is a conflict. Fields that
  native clients add to an owned entry are preserved.
* **Invariant check.** Before writing, the planner proves that everything
  outside the managed entries is semantically identical to what was read.
* **One file at a time is atomic; the operation is recoverable.** A journal
  lists every planned write with before/after hashes. If the process dies,
  ``arei recover`` restores pre-images (or ``--forward`` finishes). This is a
  recoverable multi-file transaction, not a multi-file atomic commit.
* **Concurrency.** One AREI writer at a time (OS file lock). Concurrent edits
  by native clients are detected by hash immediately before each rename and
  the affected file is re-planned against the new content.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __version__, scoped_skills
from .adapters import Locator, adapter_for, loc_from_key, loc_key, remove_hook
from .config import Config
from .desired import (
    AGY_HOOK_KEY,
    HOOK_SUFFIX,
    OLD_AGY_HOOK_MATCHERS,
    OLD_CLAUDE_HOOK_MATCHERS,
    DesiredState,
    FileTarget,
    build,
)
from .errors import ConflictError, ValidationError
from .fsutil import (
    ConcurrentChange,
    FileLock,
    atomic_write,
    read_bytes_or_none,
    remove_file,
    sha256_bytes,
    unique_id,
)
from .linkage import link_pending_rules, rules_pending
from .paths import canonical, contract_str, is_within, mangled_by_posix_shell, path_key, runs_executable
from .secrets import Vault, redact
from .snapshots import Crypto, Snapshot, SnapshotWriter, annotate, list_snapshots, load, prune, read_payload
from .state import Ledger, StateDir, entry_digest, now_iso

SHOW_VALUE_FIELDS = {"command", "args", "url", "serverUrl", "type", "matcher", "enabled_tools", "disabled_tools",
                     "enabledTools", "disabledTools", "startup_timeout_sec", "tool_timeout_sec", "enabled", "disabled",
                     "bearer_token_env_var", "env_vars", "default_tools_approval_mode"}


@dataclass
class EntryChange:
    kind: str  # create | update | remove | adopt | conflict | recreate
    loc: Locator
    label: str
    fields: list[str] = field(default_factory=list)
    details: list[str] = field(default_factory=list)
    drift: bool = False


@dataclass
class FilePlan:
    target: FileTarget
    before: bytes | None
    after: bytes | None
    changes: list[EntryChange]
    conflicts: list[EntryChange]
    ledger_record: dict | None
    replannable: bool = True  # False for whole-file plans (migrate, rollback)
    mode: int | None = None  # explicit file mode (restores); None keeps the existing mode

    @property
    def before_sha(self) -> str | None:
        return sha256_bytes(self.before) if self.before is not None else None

    @property
    def after_sha(self) -> str | None:
        return sha256_bytes(self.after) if self.after is not None else None

    @property
    def writes(self) -> bool:
        return self.after != self.before


@dataclass
class Plan:
    files: list[FilePlan]
    ledger: Ledger
    desired: DesiredState | None

    @property
    def conflicts(self) -> list[tuple[FilePlan, EntryChange]]:
        return [(fp, c) for fp in self.files for c in fp.conflicts]

    @property
    def writes(self) -> list[FilePlan]:
        return [fp for fp in self.files if fp.writes]


# --------------------------------------------------------------------------- planning helpers


def _diff_fields(a: Any, b: Any) -> list[str]:
    if not isinstance(a, dict) or not isinstance(b, dict):
        return [] if a == b else ["(value)"]
    out = []
    for k in sorted(set(a) | set(b), key=str):
        va, vb = a.get(k), b.get(k)
        if va == vb:
            continue
        if isinstance(va, dict) or isinstance(vb, dict):
            sa, sb = va if isinstance(va, dict) else {}, vb if isinstance(vb, dict) else {}
            ks = sorted(sk for sk in set(sa) | set(sb) if sa.get(sk) != sb.get(sk))
            out.append(f"{k}{{{','.join(ks)}}}")
        else:
            out.append(str(k))
    return out


def _details(a: Any, b: Any, secrets: dict[str, str]) -> list[str]:
    if not isinstance(a, dict) or not isinstance(b, dict):
        return []
    out = []
    for k in sorted(set(a) | set(b), key=str):
        if k in SHOW_VALUE_FIELDS and a.get(k) != b.get(k):
            line = f"{k}: {json.dumps(a.get(k))} -> {json.dumps(b.get(k))}"
            out.append(redact(line, secrets))
    return out


def _merge(cur: Any, want: Any, prev_keys: set[str]) -> Any:
    if not isinstance(cur, dict) or not isinstance(want, dict):
        return copy.deepcopy(want)
    merged = copy.deepcopy(cur)
    for k in prev_keys - set(want):
        merged.pop(k, None)
    merged.update(copy.deepcopy(want))
    return merged


def _record(want: Any, policy: str, project: str | None) -> dict:
    keys = sorted(want.keys()) if isinstance(want, dict) and policy == "merge" else None
    return {"policy": policy, "keys": keys, "digest": entry_digest(want, keys), "project": project}


def _widen_hook_matcher(cur: Any, loc: Locator, want: Any, client: str) -> tuple[dict, str] | None:
    """Upgrade a matcher AREI itself wrote earlier. A matcher the user changed,
    or a group shared with other hooks, is left alone."""
    if not isinstance(cur, dict) or not isinstance(want, dict):
        return None
    if client == "claude" and loc[-1].startswith("@hook:"):
        widened = _widened(cur, want, OLD_CLAUDE_HOOK_MATCHERS, loc[-1][6:])
        return (widened, f"matcher: {json.dumps(cur.get('matcher'))} -> {json.dumps(want['matcher'])}") if widened else None
    if client != "antigravity" or loc != (AGY_HOOK_KEY,):
        return None
    groups, wanted = cur.get("PreToolUse"), want.get("PreToolUse")
    if not (isinstance(groups, list) and len(groups) == 1 and isinstance(groups[0], dict) and wanted):
        return None
    widened = _widened(groups[0], wanted[0], OLD_AGY_HOOK_MATCHERS, HOOK_SUFFIX)
    if not widened:
        return None
    detail = f"matcher: {json.dumps(groups[0].get('matcher'))} -> {json.dumps(wanted[0]['matcher'])}"
    return {**cur, "PreToolUse": [widened]}, detail


def _widened(group: dict, want: dict, old_matchers: tuple[str, ...], suffix: str) -> dict | None:
    old, new = group.get("matcher"), want.get("matcher")
    hooks = group.get("hooks") or []
    if old == new or old not in old_matchers or not all(
            isinstance(h, dict) and runs_executable(str(h.get("command", "")), suffix) for h in hooks):
        return None
    return {**group, "matcher": new}


def _repair_hook_command(cur: Any, loc: Locator, want: Any, client: str) -> tuple[dict, str] | None:
    """An ensure-present hook entry is otherwise left exactly as found. Repair only
    a command that cannot run in a POSIX shell (such as an unquoted backslash
    Windows path, which Claude Code's Git Bash turns into ``C:Users...``, or an
    unquoted path with spaces/shell metacharacters). Every other field keeps its
    native edits.

    Returns (repaired entry, detail line), or None when nothing needs repair."""
    if not isinstance(cur, dict) or not isinstance(want, dict):
        return None
    if client == "claude" and loc[-1].startswith("@hook:"):
        new = next((h.get("command") for h in want.get("hooks") or [] if isinstance(h, dict)), None)
        if not isinstance(new, str) or mangled_by_posix_shell(new):
            return None
        suffix = loc[-1][6:]
        fixed = copy.deepcopy(cur)
        old = None
        for h in fixed.get("hooks") or []:
            cmd = h.get("command") if isinstance(h, dict) else None
            if isinstance(cmd, str) and runs_executable(cmd, suffix) and mangled_by_posix_shell(cmd):
                old = old or cmd
                h["command"] = new
        return (fixed, f"command: {json.dumps(old)} -> {json.dumps(new)}") if old else None
    if client == "antigravity" and loc == (AGY_HOOK_KEY,):
        new = next(
            (h.get("command") for g in want.get("PreToolUse") or [] if isinstance(g, dict)
             for h in g.get("hooks") or [] if isinstance(h, dict)),
            None,
        )
        if not isinstance(new, str) or mangled_by_posix_shell(new):
            return None
        fixed = copy.deepcopy(cur)
        old = None
        for g in fixed.get("PreToolUse") or []:
            if not isinstance(g, dict):
                continue
            for h in g.get("hooks") or []:
                cmd = h.get("command") if isinstance(h, dict) else None
                if isinstance(cmd, str) and runs_executable(cmd, HOOK_SUFFIX) and mangled_by_posix_shell(cmd):
                    old = old or cmd
                    h["command"] = new
        return (fixed, f"command: {json.dumps(old)} -> {json.dumps(new)}") if old else None
    return None


def _strip(doc: Any, loc: Locator) -> None:
    """Remove the managed subtree at ``loc``, then prune containers along the
    locator path that are empty. Applied to both sides of the invariant check,
    so empty scaffolding along a managed path never counts as a change."""
    chain: list[tuple[Any, Any]] = []
    node = doc
    complete = True
    for seg in loc[:-1]:
        if not isinstance(node, dict) or seg not in node:
            complete = False
            break
        chain.append((node, seg))
        node = node[seg]
    if complete:
        last = loc[-1]
        if last.startswith("@hook:"):
            if isinstance(node, list):
                remove_hook(node, last[6:])  # other handlers in the same group must survive
        elif isinstance(node, dict):
            node.pop(last, None)
    for parent, seg in reversed(chain):
        child = parent.get(seg)
        if isinstance(child, (dict, list)) and not child:
            del parent[seg]
        else:
            break


def _is_empty(adapter_kind: str, plain: Any) -> bool:
    if adapter_kind == "text-block":
        return not any(line.strip() for line in plain)
    if not isinstance(plain, dict):
        return False
    return all(isinstance(v, (dict, list)) and not v for v in plain.values())


def plan_file(ft: FileTarget, record: dict | None, current: bytes | None, *, adopt: str, frozen: set[str],
              secrets: dict[str, str]) -> FilePlan:
    adapter = adapter_for(ft.adapter)
    before = adapter.read(current, ft.path)
    doc: Any = None

    def editable() -> Any:
        """The formatting-preserving form. Most plans change nothing and never need it."""
        nonlocal doc
        if doc is None:
            doc = adapter.parse(current, ft.path)
        return doc

    owned: dict[str, dict] = dict((record or {}).get("entries") or {})
    created = bool((record or {}).get("created", current is None))
    changes: list[EntryChange] = []
    conflicts: list[EntryChange] = []
    new_entries: dict[str, dict] = {}
    desired = {loc_key(k): v for k, v in ft.entries.items()}
    touched: list[Locator] = []

    for key in sorted(set(desired) | set(owned)):
        loc = loc_from_key(key)
        want = desired.get(key)
        rec = owned.get(key)
        cur = adapter.get(before, loc)
        label = want.label if want else (rec or {}).get("label") or "/".join(loc)
        if want is None:
            if rec and rec.get("project") in frozen:
                new_entries[key] = rec
                continue
            if cur is not None:
                adapter.delete(editable(), loc)
                touched.append(loc)
                changes.append(EntryChange("remove", loc, label))
            continue
        touched.append(loc)
        if want.policy == "ensure-present":
            if cur is None:
                adapter.put(editable(), loc, want.value)
                changes.append(EntryChange("recreate" if rec else "create", loc, label))
            else:
                fields, details = [], []
                if ft.client in ("claude", "antigravity") and (fix := _repair_hook_command(cur, loc, want.value, ft.client)):
                    cur = fix[0]
                    fields.append("hooks{command}")
                    details.append(fix[1])
                if fix := _widen_hook_matcher(cur, loc, want.value, ft.client):
                    cur = fix[0]
                    fields.append("matcher")
                    details.append(fix[1])
                if fields:
                    adapter.put(editable(), loc, cur)
                    changes.append(EntryChange("update", loc, label, fields, details))
            new_entries[key] = {**_record(want.value, "ensure-present", want.project), "label": label}
            continue
        if cur is None:
            adapter.put(editable(), loc, want.value)
            changes.append(EntryChange("recreate" if rec else "create", loc, label, _diff_fields({}, want.value)))
            new_entries[key] = {**_record(want.value, "merge", want.project), "label": label}
            continue
        drift = False
        if rec is None:
            if cur == want.value:
                new_entries[key] = {**_record(want.value, "merge", want.project), "label": label}
                changes.append(EntryChange("adopt", loc, label))
                continue
            if adopt == "none":
                conflicts.append(EntryChange("conflict", loc, label, _diff_fields(cur, want.value)))
                continue
            prev = set(cur) if (adopt == "wholesale" and isinstance(cur, dict)) else (set(want.value) if isinstance(want.value, dict) else set())
        else:
            prev = set(rec.get("keys") or [])
            drift = isinstance(cur, dict) and rec.get("keys") is not None and entry_digest(cur, rec.get("keys")) != rec.get("digest")
        merged = _merge(cur, want.value, prev)
        if merged != cur:
            adapter.put(editable(), loc, merged)
            changes.append(EntryChange("update", loc, label, _diff_fields(cur, merged), _details(cur, merged, secrets), drift))
        elif rec is None:
            changes.append(EntryChange("adopt", loc, label))
        new_entries[key] = {**_record(want.value, "merge", want.project), "label": label}

    after = current
    if doc is not None:
        disposable = (ft.delete_if_empty and created) or (current is None and not new_entries)
        after = None if disposable and _is_empty(ft.adapter, adapter.plain(doc)) else adapter.dump(doc)
    if after is not None and after != current:
        _verify_invariant(ft, adapter, before, after, touched)
    rec_out = None
    if new_entries or (after is not None and record):
        rec_out = {"adapter": ft.adapter, "client": ft.client, "scope": ft.scope, "label": ft.label,
                   "project": ft.project, "created": created, "entries": new_entries}
    if after is None and current is not None and not new_entries:
        rec_out = None
    return FilePlan(ft, current, after, changes, conflicts, rec_out)


def _verify_invariant(ft: FileTarget, adapter, before: Any, after: bytes, touched: list[Locator]) -> None:
    """Compare what was read (consumed here) with what would be written, managed entries aside."""
    # Both sides go through the same strict parser: the editing parser and the validating
    # parser may legitimately disagree on representation (tomlkit keeps CRLF inside
    # multi-line strings, tomllib normalises it), which is not a change.
    a, b = before, adapter.validate_bytes(after, ft.path)
    if ft.adapter == "text-block":
        from .adapters import TextBlockAdapter

        tb = TextBlockAdapter()
        tb.delete(a, ("block",))
        tb.delete(b, ("block",))
    else:
        for loc in touched:
            _strip(a, loc)
            _strip(b, loc)
    if a != b:
        raise ValidationError(
            f"internal safety check failed for {contract_str(str(ft.path))}: unmanaged content would change; nothing was written",
            hint="please report this with `arei doctor --json` output",
        )


def make_plan(cfg: Config, desired: DesiredState, ledger: Ledger, secrets: dict[str, str], *, adopt: str = "none") -> Plan:
    files: list[FilePlan] = []
    new_ledger = Ledger({})
    targets: dict[str, FileTarget] = {str(p): t for p, t in desired.files.items()}
    seen_norm = {path_key(p) for p in targets}
    # Files AREI owns entries in but no longer targets: plan removal of owned entries.
    for path_str, rec in ledger.files.items():
        if path_key(path_str) not in seen_norm:
            targets[path_str] = FileTarget(
                path=Path(path_str), adapter=rec.get("adapter", "json"), client=rec.get("client", "?"),
                scope=rec.get("scope", "?"), label=rec.get("label", contract_str(path_str)), private=rec.get("scope") != "repo-meta",
                project=rec.get("project"), delete_if_empty=rec.get("scope") == "workspace",
            )
            seen_norm.add(path_key(path_str))
    for path_str in sorted(targets):
        ft = targets[path_str]
        current = read_bytes_or_none(ft.path)
        fp = plan_file(ft, ledger.file(ft.path), current, adopt=adopt, frozen=desired.frozen_projects, secrets=secrets)
        files.append(fp)
        if fp.ledger_record:
            new_ledger.files[path_str] = fp.ledger_record
    return Plan(files, new_ledger, desired)


# --------------------------------------------------------------------------- reporting


def describe(plan: Plan, *, verbose: bool = False) -> list[str]:
    lines: list[str] = []
    for fp in plan.files:
        visible = [c for c in fp.changes if c.kind != "adopt" or verbose] + fp.conflicts
        if not visible:
            continue
        action = "create" if fp.before is None and fp.after is not None else ("delete" if fp.after is None and fp.before is not None else "modify")
        lines.append(f"{action} {fp.target.label}  ({contract_str(str(fp.target.path))})")
        sym = {"create": "+", "recreate": "+", "update": "~", "remove": "-", "adopt": "=", "conflict": "!"}
        for c in visible:
            extra = f"  [{', '.join(c.fields)}]" if c.fields else ""
            note = "  (managed fields had been edited natively; restoring)" if c.drift else ""
            tag = "  CONFLICT: an entry AREI does not own already uses this name (use --adopt to take it over)" if c.kind == "conflict" else ""
            lines.append(f"    {sym.get(c.kind, '?')} {c.label}{extra}{note}{tag}")
            for d in c.details:
                lines.append(f"        {d}")
    return lines


# --------------------------------------------------------------------------- execution


def crypto_for(cfg: Config) -> dict[str, Crypto]:
    return {"age": Crypto("age", cfg.secrets.age_key_file), "none": Crypto("none", None)}


def _write_one(fp: FilePlan, sw: SnapshotWriter, ledger_before: Ledger, frozen: set[str], secrets: dict[str, str], adopt: str) -> FilePlan:
    for _attempt in range(6):
        try:
            if fp.after is None:
                cur = read_bytes_or_none(fp.target.path)
                if (sha256_bytes(cur) if cur is not None else None) != fp.before_sha:
                    raise ConcurrentChange(str(fp.target.path))
                remove_file(fp.target.path)
                _remove_empty_workspace_dir(fp.target.path)
            else:
                atomic_write(fp.target.path, fp.after, mode=fp.mode, private=fp.target.private and fp.mode is None,
                             expect_sha=fp.before_sha)
            return fp
        except ConcurrentChange:
            if not fp.replannable:
                raise ConflictError(f"{contract_str(str(fp.target.path))} changed during the operation; "
                                    "run `arei recover` to restore the files already written") from None
            cur = read_bytes_or_none(fp.target.path)
            sw.capture(fp.target.path, cur, read=False)
            sw.flush()
            fp = plan_file(fp.target, ledger_before.file(fp.target.path), cur, adopt=adopt, frozen=frozen, secrets=secrets)
            if fp.conflicts:
                raise ConflictError(f"{contract_str(str(fp.target.path))} changed during apply and now conflicts") from None
            if not fp.writes:
                return fp
    raise ConflictError(f"{contract_str(str(fp.target.path))} kept changing during apply; try again")


def _remove_empty_workspace_dir(path: Path) -> None:
    """Remove ``.agents``/``.codex`` if deleting an AREI file left it empty."""
    parent = path.parent
    if parent.name in (".agents", ".codex"):
        try:
            parent.rmdir()  # only succeeds when empty
        except OSError:
            pass


def execute(cfg: Config, st: StateDir, plan: Plan, operation: str, *, secrets: dict[str, str], adopt: str = "none",
            receipt_extra: dict | None = None, snapshot_meta: dict | None = None) -> dict:
    """Run a plan's writes under the journal. Caller holds the lock."""
    to_write = plan.writes
    ledger_before = st.load_ledger()
    txid = unique_id("tx-")
    crypto = crypto_for(cfg)[cfg.snapshot_encryption]
    sw = SnapshotWriter(st.snapshots_dir, crypto, operation, ledger_before.files, txid)
    for fp in to_write:
        sw.capture(fp.target.path, fp.before, read=False)
    sw.flush()
    journal = {
        "schema_version": 1, "txid": txid, "operation": operation, "snapshot": sw.id, "started": now_iso(),
        "arei_version": __version__,
        "files": [{"path": str(fp.target.path), "before_sha": fp.before_sha, "after_sha": fp.after_sha, "state": "pending"} for fp in to_write],
    }
    st.write_journal(journal)
    frozen = plan.desired.frozen_projects if plan.desired else set()
    for i, fp in enumerate(to_write):
        done = _write_one(fp, sw, ledger_before, frozen, secrets, adopt)
        if done is not fp:
            to_write[i] = done
            if done.ledger_record:
                plan.ledger.files[str(done.target.path)] = done.ledger_record
            else:
                plan.ledger.files.pop(str(done.target.path), None)
        journal["files"][i].update(before_sha=done.before_sha, after_sha=done.after_sha, state="written")
        st.write_journal(journal)
    st.save_ledger(plan.ledger)
    sw.commit({str(fp.target.path): fp.after_sha for fp in to_write}, snapshot_meta)
    receipt = {
        "txid": txid, "operation": operation, "snapshot": sw.id,
        "files": {str(fp.target.path): fp.after_sha for fp in plan.files if fp.after is not None},
        **(receipt_extra or {}),
    }
    st.write_receipt(**receipt)
    st.clear_journal()
    protect = {sw.id}
    prune(st.snapshots_dir, cfg.snapshot_retain, protect)
    return {"txid": txid, "snapshot": sw.id, "written": len(to_write)}


def load_secrets(cfg: Config) -> dict[str, str]:
    return Vault(cfg.secrets).load()


def apply(cfg: Config, *, dry_run: bool = False, adopt: str = "none", lock_timeout: float = 10.0, verbose: bool = False,
          out=print, operation: str = "apply") -> int:
    st = StateDir(cfg.root)
    if dry_run:
        # Read-only: no lock, no state directory, no snapshot.
        st.require_no_journal()
        return _apply_locked(cfg, st, dry_run=True, adopt=adopt, verbose=verbose, out=out, operation=operation)
    with FileLock(st.lock_path, timeout=lock_timeout):
        st.require_no_journal()
        return _apply_locked(cfg, st, dry_run=False, adopt=adopt, verbose=verbose, out=out, operation=operation)


def _apply_locked(cfg: Config, st: StateDir, *, dry_run: bool, adopt: str, verbose: bool, out, operation: str) -> int:
    secrets = load_secrets(cfg)
    desired = build(cfg, secrets)
    ledger = st.load_ledger()
    plan = make_plan(cfg, desired, ledger, secrets, adopt=adopt)
    links = scoped_skills.plan_links(cfg, desired.skill_links, desired.frozen_projects)
    rules = rules_pending(cfg)
    _report_desired(desired, out)
    for line in [*describe(plan, verbose=verbose), *scoped_skills.describe(links), *describe_rules(rules)]:
        out(line)
    if plan.conflicts:
        raise ConflictError(f"{len(plan.conflicts)} conflicting entr{'y' if len(plan.conflicts) == 1 else 'ies'}; nothing written",
                            hint="inspect the entries, then rerun with --adopt preserve (keep their extra fields) or --adopt wholesale")
    if not plan.writes and not links.writes and not rules:
        if not dry_run:
            if plan.ledger.files != ledger.files:
                st.save_ledger(plan.ledger)
            scoped_skills.apply_links(cfg, links, out)  # records adopted links only
        out("No changes.")
        return 0
    if dry_run:
        out(f"Dry run: {len(plan.writes)} file(s) and {len(links.writes) + len(rules)} link(s) would change; nothing written.")
        return 0
    if plan.writes:
        res = execute(cfg, st, plan, operation, secrets=secrets, adopt=adopt, receipt_extra=_receipt_summary(desired))
        out(f"Applied {res['written']} file change(s). Snapshot: {res['snapshot']}")
    done = scoped_skills.apply_links(cfg, links, out)
    if links.writes:
        out(f"Updated {done} skill link(s).")
    if rules:
        out(f"Linked the shared rules into {link_pending_rules(cfg)} client(s).")
    return 0


def describe_rules(pending: list[Path]) -> list[str]:
    return ["shared rules", *(f"    + {contract_str(str(p))}" for p in pending)] if pending else []


def _receipt_summary(desired: DesiredState) -> dict:
    return {
        "global_servers": desired.global_servers,
        "global_skipped": desired.global_skipped,
        "projects": {p.intent.id: {"status": p.status, "zone": p.zone, "servers": p.servers, "skipped": p.skipped} for p in desired.projects},
    }


def _report_desired(desired: DesiredState, out) -> None:
    out(f"Global servers ({len(desired.global_servers)}): {', '.join(desired.global_servers) or '-'}")
    for name, why in sorted(desired.global_skipped.items()):
        out(f"  skipped {name}: {why}")
    for p in desired.projects:
        extra = f" skipped={p.skipped}" if p.skipped else ""
        out(f"Project {p.intent.id} [{p.zone}] {p.status}: {', '.join(p.servers) or '-'}{extra}")
    for d in desired.diagnostics:
        if d.level in ("warn", "blocked", "error"):
            out(f"  {d.level.upper()}: {d.message}")
        else:
            out(f"  note: {d.message}")


# --------------------------------------------------------------------------- rollback


def authorised_paths(cfg: Config, ledger: Ledger) -> tuple[set[Path], list[Path]]:
    """Exact files and directory roots a restore may write to."""
    exact = {canonical(p) for p in cfg.targets.global_files()}
    exact |= {canonical(p) for p in ledger.files}
    roots: list[Path] = []
    from .gitutil import repo_info

    for p in cfg.projects:
        roots.append(p.path)
        info = repo_info(p.path) if p.path.is_dir() else None
        if info:
            roots.extend(info.worktrees)
            exact.add(canonical(info.common_dir / "info" / "exclude"))
    return exact, roots


# Files AREI writes inside a project: (parent folder, name).
_PROJECT_FILES = {(".codex", "config.toml"), (".agents", "mcp_config.json"), ("info", "exclude")}


def _check_authorised(snap: Snapshot, exact: set[Path], roots: list[Path], config_root: Path | None = None) -> None:
    state = canonical(config_root / "state") if config_root else None
    # Removing a project takes its files out of the current ledger; undoing that restores
    # them. The snapshot's own ledger names them, and cannot name any other kind of file.
    exact = exact | {c for p in snap.ledger if ((c := canonical(p)).parent.name, c.name) in _PROJECT_FILES}
    for sf in snap.latest().values():
        c = canonical(sf.path)
        if c in exact:
            continue
        if config_root and is_within(c, canonical(config_root)) and not (state and is_within(c, state)):
            continue
        if any(is_within(c, r) and (c.name in ("config.toml", "mcp_config.json") or (c.name == "profile.yaml" and c.parent.name == ".arei"))
               for r in roots):
            continue
        raise ValidationError(f"snapshot {snap.id} references a path that is not an AREI target; refusing to restore",
                              hint="the snapshot may be from a different configuration or has been tampered with")


def resolve_snapshot(st: StateDir, snap_id: str | None) -> str:
    snaps = list_snapshots(st.snapshots_path)
    if snap_id:
        return snap_id
    receipt = st.load_receipt() or {}
    if receipt.get("snapshot"):
        return receipt["snapshot"]
    if not snaps:
        raise ValidationError("no snapshots available")
    return snaps[-1][0]


def verify_snapshot(cfg: Config, snap_id: str, *, out=print) -> int:
    st = StateDir(cfg.root)
    snap = load(st.snapshots_path, snap_id, crypto_for(cfg))
    crypto = crypto_for(cfg)[snap.encryption]
    n = 0
    for sf in snap.files:
        read_payload(snap, sf, crypto)
        n += 1
    exact, roots = authorised_paths(cfg, st.load_ledger())
    _check_authorised(snap, exact, roots, cfg.root)
    out(f"Snapshot {snap.id} ({'legacy v2' if snap.legacy else snap.operation}): {n} captures verified, all destinations authorised.")
    return 0


def rollback(cfg: Config, snap_id: str | None = None, *, exact: bool = False, dry_run: bool = False, force: bool = False,
             lock_timeout: float = 10.0, out=print) -> int:
    """Restore the state before a snapshot's transaction.

    Default (semantic): only AREI-owned entries are reverted inside the
    current files, so native changes made since are kept. ``exact`` restores
    whole files byte-for-byte and refuses files modified since the
    transaction unless ``force``.
    """
    st = StateDir(cfg.root)
    with FileLock(st.lock_path, timeout=lock_timeout):
        st.require_no_journal()
        sid = resolve_snapshot(st, snap_id)
        snap = load(st.snapshots_dir, sid, crypto_for(cfg))
        crypto = crypto_for(cfg)[snap.encryption]
        ledger_now = st.load_ledger()
        exact_ok, roots = authorised_paths(cfg, ledger_now)
        _check_authorised(snap, exact_ok, roots, cfg.root)
        images = {path: read_payload(snap, sf, crypto) for path, sf in snap.latest().items()}  # verify all first
        if (snap.legacy or snap.operation == "migrate") and not exact:
            raise ValidationError(f"{'legacy v2' if snap.legacy else 'migration'} snapshots support only --exact restores")
        if exact and not force and not snap.legacy:
            blockers = _exact_restore_blockers(st, snap, crypto_for(cfg))
            if blockers:
                raise ConflictError("an exact restore would discard later changes:\n  - " + "\n  - ".join(blockers),
                                    hint="roll back the later transactions first (newest first), use semantic rollback, or pass --force")
        secrets: dict[str, str] = {}
        files: list[FilePlan] = []
        new_ledger = ledger_now.copy()
        pre = snap.latest()
        for path_str, before in images.items():
            path = Path(path_str)
            current = read_bytes_or_none(path)
            rec_now = ledger_now.file(path)
            rec_then = Ledger(snap.ledger).file(path) if snap.ledger else None
            if current is None and (rec_then or {}).get("scope") in ("workspace", "repo-meta") and not path.parent.parent.is_dir():
                out(f"  skipped {contract_str(path_str)}: its project folder no longer exists")
                continue
            kind = (rec_now or rec_then or {}).get("adapter") or ("toml" if path.suffix == ".toml" else "json")
            label = (rec_now or rec_then or {}).get("label") or contract_str(path_str)
            scope = (rec_now or rec_then or {}).get("scope", "?")
            ft = FileTarget(path=path, adapter=kind, client=(rec_now or rec_then or {}).get("client", "?"),
                            scope=scope, label=label, private=scope != "repo-meta")
            mode_then = pre[path_str].mode if before is not None else None
            unchanged_since = snap.written is not None and path_str in snap.written and \
                snap.written[path_str] == (sha256_bytes(current) if current is not None else None)
            if exact or unchanged_since or (current is None and before is not None):
                # Exact restore; or nothing changed this file since the transaction (semantic and
                # exact coincide); or the transaction deleted it and nobody recreated it:
                # put the pre-transaction bytes and mode back.
                what = "whole file" if exact else ("restore deleted file" if current is None else "restore previous content")
                files.append(FilePlan(ft, current, before, [EntryChange("update", ("(file)",), what)] if current != before else [], [],
                                      rec_then, replannable=False, mode=mode_then))
                if not exact:
                    old_k = new_ledger.key_for(path)
                    if rec_then:
                        if old_k and old_k != path_str:
                            new_ledger.files.pop(old_k, None)
                        new_ledger.files[path_str] = rec_then
                    elif old_k:
                        new_ledger.files.pop(old_k, None)
                continue
            adapter = adapter_for(kind)
            doc = adapter.parse(current, path)
            then_doc = adapter.parse(before, path)
            locs = set((rec_now or {}).get("entries", {}).keys()) | set((rec_then or {}).get("entries", {}).keys())
            changes = []
            for key in sorted(locs):
                loc = loc_from_key(key)
                v_then = adapter.get(then_doc, loc)
                v_now = adapter.get(doc, loc)
                if v_then == v_now:
                    continue
                if v_then is None:
                    adapter.delete(doc, loc)
                    changes.append(EntryChange("remove", loc, "/".join(loc[-2:])))
                else:
                    adapter.put(doc, loc, v_then)
                    changes.append(EntryChange("update" if v_now is not None else "create", loc, "/".join(loc[-2:]), _diff_fields(v_now or {}, v_then)))
            after = current
            if changes:
                after = adapter.dump(doc)
                if before is None and _is_empty(kind, adapter.plain(doc)):
                    after = None
            files.append(FilePlan(ft, current, after, changes, [], rec_then, replannable=False, mode=mode_then))
            old_k = new_ledger.key_for(path)
            if rec_then:
                if old_k and old_k != path_str:
                    new_ledger.files.pop(old_k, None)
                new_ledger.files[path_str] = rec_then
            elif old_k:
                new_ledger.files.pop(old_k, None)
        if exact and not snap.legacy:
            new_ledger = Ledger(json.loads(json.dumps(snap.ledger)))
        plan = Plan(files, new_ledger, None)
        out(f"Rollback to before {snap.id} ({'exact' if exact else 'semantic: AREI-owned entries only'})")
        for line in describe(plan):
            out(line)
        if not plan.writes:
            out("No changes.")
            return 0
        if dry_run:
            out(f"Dry run: {len(plan.writes)} file(s) would change; nothing written.")
            return 0
        res = execute(cfg, st, plan, "rollback", secrets=secrets, receipt_extra={"rolled_back": snap.id},
                      snapshot_meta={"rolled_back": snap.id, "kind": "exact" if exact else "semantic"})
        out(f"Rolled back {res['written']} file(s). New snapshot (to undo this rollback): {res['snapshot']}")
        return 0


def _exact_restore_blockers(st: StateDir, snap: Snapshot, crypto_map: dict[str, Crypto]) -> list[str]:
    """Reasons an exact restore of ``snap`` would discard changes made after it.

    Safe means: every later transaction was rolled back (newest first), no
    later transaction was left interrupted, and every file the transaction
    wrote still has exactly the bytes it wrote.
    """
    problems: list[str] = []
    stack: list[tuple[str, str]] = []
    for sid, legacy in list_snapshots(st.snapshots_dir):
        if legacy or sid <= snap.id:
            continue
        try:
            s = load(st.snapshots_dir, sid, crypto_map)
        except (ValidationError, KeyError):
            problems.append(f"snapshot {sid} cannot be read")
            continue
        if s.meta.get("recovered") == "restored":
            continue  # interrupted, then fully restored: no lasting effect
        if s.written is None and not s.meta.get("recovered"):
            problems.append(f"transaction {sid} ({s.operation}) was interrupted and has not been recovered")
            continue
        target = s.meta.get("rolled_back")
        if target and stack and stack[-1][0] == target:
            stack.pop()
        else:
            stack.append((sid, s.operation))
    problems += [f"later transaction {sid} ({op}) has not been rolled back" for sid, op in stack]
    if snap.written is None:
        if snap.meta.get("recovered") != "restored":
            problems.append("this snapshot has no commit record, so its files cannot be verified")
    else:
        for path, sha in sorted(snap.written.items()):
            cur = read_bytes_or_none(Path(path))
            if (sha256_bytes(cur) if cur is not None else None) != sha:
                problems.append(f"{contract_str(path)} changed after the transaction")
    return problems


def recover(cfg: Config, *, forward: bool = False, lock_timeout: float = 10.0, out=print) -> int:
    st = StateDir(cfg.root)
    with FileLock(st.lock_path, timeout=lock_timeout):
        j = st.load_journal()
        if not j:
            out("No interrupted transaction.")
            return 0
        snap = load(st.snapshots_dir, j["snapshot"], crypto_for(cfg))
        crypto = crypto_for(cfg)[snap.encryption]
        images = snap.latest()
        report = []
        for f in j["files"]:
            cur = read_bytes_or_none(Path(f["path"]))
            cur_sha = sha256_bytes(cur) if cur is not None else None
            state = "written" if cur_sha == f["after_sha"] else ("untouched" if cur_sha == f["before_sha"] else "changed-since")
            report.append((f, state))
        for f, state in report:
            out(f"  {state:13s} {contract_str(f['path'])}")
        if forward and j.get("operation") not in ("apply", "recover-forward"):
            raise ValidationError(f"--forward cannot finish a '{j.get('operation')}' transaction; run `arei recover` to restore instead")
        if forward:
            annotate(snap, crypto, {"recovered": "forward"})
            st.clear_journal()
            out("Journal cleared; re-running apply to finish the generation.")
            return _apply_locked(cfg, st, dry_run=False, adopt="none", verbose=False, out=out, operation="recover-forward")
        conflicts = []
        for f, state in report:
            if state != "written":
                if state == "changed-since":
                    conflicts.append(f["path"])
                continue
            sf = images.get(f["path"])
            if sf is None:
                conflicts.append(f["path"])
                continue
            data = read_payload(snap, sf, crypto)
            path = Path(f["path"])
            if data is None:
                remove_file(path)
            else:
                atomic_write(path, data, mode=sf.mode or 0o600, expect_sha=f["after_sha"])
        st.save_ledger(Ledger(dict(snap.ledger)))
        annotate(snap, crypto, {"recovered": "restored" if not conflicts else "partial"})
        st.write_receipt(txid=j["txid"], operation="recover", snapshot=j["snapshot"], files={},
                         note="pre-transaction content restored for files AREI had written")
        st.clear_journal()
        for c in conflicts:
            out(f"  NOT RESTORED (modified after the interruption): {contract_str(c)}")
        out("Recovered: files written by the interrupted transaction were restored to their previous content.")
        return 4 if conflicts else 0
