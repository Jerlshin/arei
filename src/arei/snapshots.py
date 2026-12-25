"""Pre-change snapshots of native files.

Layout: ``state/snapshots/<id>/`` (mode 0700) holding numbered payloads and a
manifest. With ``encryption: age`` both payloads *and* the manifest (paths,
modes, hashes, ownership ledger) are age-encrypted to the recipient derived
from the local identity with ``age-keygen -y``. With ``encryption: none`` they
are owner-only plaintext (same exposure class as the native files they copy).

Restores never trust snapshot metadata alone: every destination must be an
authorised AREI target, and every payload must decrypt and match its SHA-256
before the first write.

v2 snapshots (``<timestamp>/manifest.json`` + ``NN_name.age``) are readable
for verification and exact restore.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from . import STATE_SCHEMA_VERSION, __version__
from .errors import DependencyError, ValidationError
from .fsutil import atomic_write, json_bytes, read_bytes_or_none, secure_mkdir, sha256_bytes, unique_id
from .paths import IS_WINDOWS, find_executable
from .state import now_iso


@dataclass
class SnapFile:
    path: str
    existed: bool
    is_symlink: bool
    real_path: str
    mode: int | None
    sha256: str | None
    payload: str | None
    seq: int


@dataclass
class Snapshot:
    id: str
    dir: Path
    operation: str
    created: str
    encryption: str
    files: list[SnapFile] = field(default_factory=list)
    ledger: dict = field(default_factory=dict)
    txid: str | None = None
    legacy: bool = False
    meta: dict = field(default_factory=dict)  # e.g. {"rolled_back": id} or {"recovered": "restored"}
    written: dict | None = None  # path -> sha256 written by the committed transaction; None if never committed

    def latest(self) -> dict[str, SnapFile]:
        """Last captured pre-image per path."""
        out: dict[str, SnapFile] = {}
        for f in sorted(self.files, key=lambda f: f.seq):
            out[f.path] = f
        return out


class Crypto:
    def __init__(self, encryption: str, identity: Path | None):
        self.encryption = encryption
        self.identity = identity
        self._recipient: str | None = None

    def recipient(self) -> str:
        if self._recipient:
            return self._recipient
        keygen = find_executable("age-keygen")
        if not keygen:
            raise DependencyError("'age-keygen' not found; needed for encrypted snapshots", hint="install age, or set snapshots.encryption: none")
        if not self.identity or not self.identity.exists():
            raise DependencyError("age identity file not found; needed for encrypted snapshots")
        proc = subprocess.run([keygen, "-y", str(self.identity)], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", check=False)
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        if proc.returncode != 0 or not lines:
            raise DependencyError("could not derive the age recipient from the identity file")
        self._recipient = lines[0]
        return self._recipient

    def encrypt(self, data: bytes) -> bytes:
        if self.encryption == "none":
            return data
        age = find_executable("age")
        if not age:
            raise DependencyError("'age' not found; needed for encrypted snapshots")
        proc = subprocess.run([age, "-r", self.recipient()], input=data, capture_output=True, check=False)
        if proc.returncode != 0:
            raise DependencyError("age encryption failed")
        return proc.stdout

    def decrypt(self, data: bytes) -> bytes:
        if self.encryption == "none":
            return data
        age = find_executable("age")
        if not age:
            raise DependencyError("'age' not found; needed to read encrypted snapshots")
        if not self.identity or not self.identity.exists():
            raise DependencyError("age identity file not found")
        proc = subprocess.run([age, "-d", "-i", str(self.identity)], input=data, capture_output=True, check=False)
        if proc.returncode != 0:
            raise DependencyError("snapshot payload could not be decrypted with the configured identity")
        return proc.stdout


class SnapshotWriter:
    """Create a snapshot directory and capture pre-images.

    :meth:`capture` stores a payload; the snapshot can only be restored from once
    :meth:`flush` has written the manifest that lists it. Call it before changing
    any captured file."""

    def __init__(self, snapshots_dir: Path, crypto: Crypto, operation: str, ledger: dict, txid: str):
        self.crypto = crypto
        for _ in range(5):
            self.id = unique_id()
            self.dir = snapshots_dir / self.id
            try:
                self.dir.mkdir(mode=0o700, parents=False, exist_ok=False)  # never shared between callers
                break
            except FileExistsError:  # pragma: no cover - needs a same-microsecond PID+random collision
                continue
        else:  # pragma: no cover
            raise DependencyError("could not allocate a unique snapshot directory")
        if not IS_WINDOWS:
            os.chmod(self.dir, 0o700)
        self.snap = Snapshot(self.id, self.dir, operation, now_iso(), crypto.encryption, ledger=ledger, txid=txid)
        self._seq = 0

    def capture(self, path: Path, data: bytes | None = None, *, read: bool = True) -> SnapFile:
        if read:
            data = read_bytes_or_none(path)
        is_link = path.is_symlink()
        real = Path(os.path.realpath(path)) if is_link else path
        mode = None
        if data is not None:
            try:
                mode = stat.S_IMODE(os.stat(real).st_mode)
            except FileNotFoundError:
                mode = None
        payload = None
        if data is not None:
            payload = f"{self._seq:04d}.{'age' if self.crypto.encryption == 'age' else 'bin'}"
            atomic_write(self.dir / payload, self.crypto.encrypt(data), mode=0o600)
        sf = SnapFile(str(path), data is not None, is_link, str(real), mode, sha256_bytes(data) if data is not None else None, payload, self._seq)
        self._seq += 1
        self.snap.files.append(sf)
        return sf

    def flush(self) -> None:
        manifest = {
            "schema_version": STATE_SCHEMA_VERSION,
            "arei_version": __version__,
            "id": self.snap.id,
            "operation": self.snap.operation,
            "txid": self.snap.txid,
            "created": self.snap.created,
            "encryption": self.crypto.encryption,
            "files": [f.__dict__ for f in self.snap.files],
            "ledger": self.snap.ledger,
            "meta": self.snap.meta,
            "written": self.snap.written,
        }
        name = "manifest.json.age" if self.crypto.encryption == "age" else "manifest.json"
        atomic_write(self.dir / name, self.crypto.encrypt(json_bytes(manifest, indent=1)), mode=0o600)
        # A cleartext marker carries no paths: it lets listing work without decrypting.
        atomic_write(self.dir / "SNAPSHOT",
                     f"arei-snapshot v{STATE_SCHEMA_VERSION} {self.crypto.encryption} {self.snap.operation}\n".encode(), mode=0o600)

    def commit(self, written: dict[str, str | None], meta: dict | None = None) -> None:
        """Record what the transaction wrote (and what it undid) once all writes succeeded."""
        self.snap.written = dict(written)
        self.snap.meta.update(meta or {})
        self.flush()


def list_snapshots(snapshots_dir: Path) -> list[tuple[str, bool]]:
    """Return [(id, legacy)] sorted oldest first."""
    if not snapshots_dir.is_dir():
        return []
    out = []
    for d in sorted(snapshots_dir.iterdir()):
        if not d.is_dir():
            continue
        if (d / "SNAPSHOT").exists():
            out.append((d.name, False))
        elif (d / "manifest.json").exists():
            out.append((d.name, True))
    return out


def load(snapshots_dir: Path, snap_id: str, crypto_for: dict[str, Crypto]) -> Snapshot:
    if not snap_id or "/" in snap_id or "\\" in snap_id or ":" in snap_id or snap_id in (".", "..") or Path(snap_id).name != snap_id:
        raise ValidationError("invalid snapshot id")
    d = snapshots_dir / snap_id
    if not d.is_dir():
        raise ValidationError(f"snapshot '{snap_id}' not found")
    if (d / "SNAPSHOT").exists():
        marker = (d / "SNAPSHOT").read_text(encoding="utf-8").split()
        enc = marker[2] if len(marker) >= 3 else "age"
        crypto = crypto_for[enc]
        name = "manifest.json.age" if enc == "age" else "manifest.json"
        try:
            m = json.loads(crypto.decrypt((d / name).read_bytes()))
        except (OSError, ValueError):
            raise ValidationError(f"snapshot '{snap_id}' manifest is missing or corrupt") from None
        files = [SnapFile(**f) for f in m.get("files") or []]
        return Snapshot(m["id"], d, m.get("operation", "?"), m.get("created", "?"), enc, files, m.get("ledger") or {}, m.get("txid"),
                        meta=m.get("meta") or {}, written=m.get("written"))
    # legacy v2
    try:
        m = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ValidationError(f"snapshot '{snap_id}' manifest is missing or corrupt") from None
    files = [
        SnapFile(f["original_path"], True, False, f["original_path"], f.get("mode"), f["sha256"], f["encrypted_file"], i)
        for i, f in enumerate(m.get("files") or [])
    ]
    return Snapshot(snap_id, d, "legacy-apply", m.get("timestamp", snap_id), "age", files, {}, None, legacy=True)


def read_payload(snap: Snapshot, sf: SnapFile, crypto: Crypto) -> bytes | None:
    """Decrypt and verify one payload. Raises ValidationError on mismatch."""
    if not sf.existed:
        return None
    if not sf.payload or "/" in sf.payload or "\\" in sf.payload or ":" in sf.payload or Path(sf.payload).name != sf.payload:
        raise ValidationError(f"snapshot {snap.id}: invalid payload reference")
    try:
        raw = (snap.dir / sf.payload).read_bytes()
    except OSError:
        raise ValidationError(f"snapshot {snap.id}: payload {sf.payload} is missing") from None
    data = crypto.decrypt(raw)
    if sha256_bytes(data) != sf.sha256:
        raise ValidationError(f"snapshot {snap.id}: checksum mismatch for payload {sf.payload}")
    return data


def annotate(snap: Snapshot, crypto: Crypto, meta: dict) -> None:
    """Add metadata to an existing snapshot's (encrypted) manifest."""
    name = "manifest.json.age" if snap.encryption == "age" else "manifest.json"
    m = json.loads(crypto.decrypt((snap.dir / name).read_bytes()))
    m.setdefault("meta", {}).update(meta)
    snap.meta.update(meta)
    atomic_write(snap.dir / name, crypto.encrypt(json_bytes(m, indent=1)), mode=0o600)


def marker_operation(snapshots_dir: Path, snap_id: str) -> str | None:
    try:
        parts = (snapshots_dir / snap_id / "SNAPSHOT").read_text(encoding="utf-8").split()
    except OSError:
        return None
    return parts[3] if len(parts) >= 4 else None


def prune(snapshots_dir: Path, keep: int, protect: set[str]) -> list[str]:
    """Delete the oldest v3 snapshots beyond ``keep``.

    Legacy (v2) snapshots, migration snapshots and ``protect``-ed ones are never deleted.
    """
    current = [sid for sid, legacy in list_snapshots(snapshots_dir) if not legacy and marker_operation(snapshots_dir, sid) != "migrate"]
    victims = [s for s in current[:-keep] if s not in protect] if len(current) > keep else []
    for sid in victims:
        shutil.rmtree(snapshots_dir / sid, ignore_errors=True)
    return victims


def ensure_dir(p: Path) -> Path:
    return secure_mkdir(p)
