"""AREI-owned runtime state: ownership ledger, receipt and recovery journal.

All files live under ``<config>/state`` (mode 0700) and are written with
:func:`arei.fsutil.atomic_write`. None of them contain credential values.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import STATE_SCHEMA_VERSION, __version__
from .errors import RecoveryRequired, ValidationError
from .fsutil import atomic_write, secure_mkdir
from .paths import IS_WINDOWS, path_key


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def entry_digest(value: Any, keys: list[str] | None = None) -> str:
    if isinstance(value, dict) and keys is not None:
        value = {k: value.get(k) for k in keys}
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


class StateDir:
    """Paths under ``<config>/state``. Reading never creates anything; the
    directory (mode 0700) is created on the first write."""

    def __init__(self, root: Path):
        self.root = root
        self.base = root / "state"

    def ensure(self) -> Path:
        return secure_mkdir(self.base)

    @property
    def dir(self) -> Path:
        return self.ensure()

    @property
    def lock_path(self) -> Path:
        return self.ensure() / "arei.lock"

    @property
    def ledger_path(self) -> Path:
        return self.base / "ledger.json"

    @property
    def receipt_path(self) -> Path:
        return self.base / "receipt.json"

    @property
    def journal_path(self) -> Path:
        return self.base / "journal.json"

    @property
    def snapshots_dir(self) -> Path:
        return secure_mkdir(self.ensure() / "snapshots")

    @property
    def snapshots_path(self) -> Path:
        return self.base / "snapshots"

    def _read(self, path: Path) -> dict | None:
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except FileNotFoundError:
            return None
        except (ValueError, UnicodeDecodeError):
            raise ValidationError(f"state file {path.name} is corrupt; restore it from a snapshot or remove it after review") from None
        if not isinstance(data, dict):
            raise ValidationError(f"state file {path.name} is corrupt")
        return data

    def _write(self, path: Path, data: dict) -> None:
        self.ensure()
        atomic_write(path, (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), mode=0o600)

    # ledger -------------------------------------------------------------
    def load_ledger(self) -> Ledger:
        raw = self._read(self.ledger_path) or {"schema_version": STATE_SCHEMA_VERSION, "files": {}}
        return Ledger(raw.get("files") or {})

    def save_ledger(self, ledger: Ledger) -> None:
        self._write(self.ledger_path, {"schema_version": STATE_SCHEMA_VERSION, "updated": now_iso(), "files": ledger.files})

    # receipt ------------------------------------------------------------
    def load_receipt(self) -> dict | None:
        return self._read(self.receipt_path)

    def write_receipt(self, **fields: Any) -> None:
        self._write(self.receipt_path, {"schema_version": STATE_SCHEMA_VERSION, "arei_version": __version__, "completed": now_iso(), **fields})

    # journal ------------------------------------------------------------
    def load_journal(self) -> dict | None:
        return self._read(self.journal_path)

    def require_no_journal(self) -> None:
        j = self.load_journal()
        if j:
            raise RecoveryRequired(
                f"an interrupted '{j.get('operation')}' transaction ({j.get('txid')}) must be recovered first",
                hint="run `arei recover` (restores pre-transaction content) or `arei recover --forward` (finishes it)",
            )

    def write_journal(self, data: dict) -> None:
        self._write(self.journal_path, data)

    def clear_journal(self) -> None:
        try:
            self.journal_path.unlink()
        except FileNotFoundError:
            pass


@dataclass
class Ledger:
    """Which native entries AREI owns, per file, and what it last wrote."""

    files: dict[str, dict] = field(default_factory=dict)

    def key_for(self, path: Path | str) -> str | None:
        s = str(path)
        if s in self.files:
            return s
        if IS_WINDOWS:
            want = path_key(s)
            for k in self.files:
                if path_key(k) == want:
                    return k
        return None

    def file(self, path: Path | str) -> dict | None:
        k = self.key_for(path)
        return self.files.get(k) if k is not None else None

    def entries(self, path: Path | str) -> dict[str, dict]:
        return (self.file(path) or {}).get("entries") or {}

    def copy(self) -> Ledger:
        return Ledger(json.loads(json.dumps(self.files)))
