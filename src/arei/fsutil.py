"""Filesystem primitives: atomic replacement, owner-only creation, fingerprints,
cross-process locking and collision-resistant identifiers.

Guarantees and limits (documented in docs/architecture.md):

* :func:`atomic_write` replaces a single file atomically on POSIX and on
  Windows (``os.replace``). Readers see the old or the new content, never a
  truncated file. Symlinked targets are written through to their resolved
  path, so the link itself is preserved.
* New files are created with the requested mode from the first byte
  (``O_CREAT|O_EXCL`` with an explicit mode), not ``chmod`` after writing.
* :class:`FileLock` uses ``fcntl.flock`` (POSIX) or ``msvcrt.locking``
  (Windows). The OS releases the lock if the holder dies, so there is no stale
  lock file to clean up.
* Nothing here makes several files change atomically together; that is the
  job of the journal in :mod:`arei.state` and :mod:`arei.engine`.
"""

from __future__ import annotations

import datetime as dt
import errno
import hashlib
import json
import os
import secrets
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import ConflictError
from .paths import IS_WINDOWS


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_bytes(obj: Any, *, indent: int | None = None) -> bytes:
    """``obj`` as UTF-8 JSON. Clients can store half of a surrogate pair (a truncated
    emoji, say), which UTF-8 cannot encode; it is written as the escape it was read from."""
    return json.dumps(obj, indent=indent, ensure_ascii=False).encode("utf-8", "backslashreplace")


def unique_id(prefix: str = "") -> str:
    """Sortable, collision-resistant ID: UTC time to microseconds + PID + random."""
    now = dt.datetime.now(dt.timezone.utc)
    return f"{prefix}{now:%Y%m%dT%H%M%S}{now.microsecond:06d}Z-{os.getpid()}-{secrets.token_hex(4)}"


def secure_mkdir(path: Path, mode: int = 0o700) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    if not IS_WINDOWS:
        os.chmod(path, mode)
    return path


@dataclass(frozen=True)
class Fingerprint:
    exists: bool
    sha256: str | None
    is_symlink: bool
    mode: int | None
    size: int | None

    def same_content(self, other: Fingerprint) -> bool:
        return self.exists == other.exists and self.sha256 == other.sha256


def fingerprint(path: Path) -> Fingerprint:
    is_link = path.is_symlink()
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return Fingerprint(False, None, is_link, None, None)
    st = os.stat(path)
    return Fingerprint(True, sha256_bytes(data), is_link, stat.S_IMODE(st.st_mode), len(data))


def read_bytes_or_none(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _fsync_dir(directory: Path) -> None:
    if IS_WINDOWS:
        return
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def resolve_write_target(path: Path) -> Path:
    """Return the path to replace: symlinks are followed so the link survives."""
    return Path(os.path.realpath(path)) if path.is_symlink() else path


class ConcurrentChange(Exception):
    """The target changed between planning and replacement."""


_NO_CHECK = object()


def atomic_write(
    path: Path, data: bytes, *, mode: int | None = None, private: bool = False, expect_sha: object = _NO_CHECK
) -> Path:
    """Atomically replace ``path`` with ``data``.

    ``mode``: explicit POSIX mode. Otherwise the existing mode is kept, or
    0o600 for new files. ``private=True`` strips group/other bits whatever the
    existing mode was (credential-bearing files).
    ``expect_sha``: if given (a hex digest, or ``None`` for "must not exist"),
    the current content is re-checked immediately before the rename and
    :class:`ConcurrentChange` is raised on mismatch. A residual window of a
    few microseconds between that check and the rename remains; no
    cross-application lock exists for files that native clients rewrite.
    Returns the real path written.
    """
    target = resolve_write_target(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if mode is None:
        try:
            mode = stat.S_IMODE(os.stat(target).st_mode)
        except FileNotFoundError:
            mode = 0o600
    if private:
        mode &= 0o700
    tmp = target.with_name(f".{target.name}.arei-tmp-{os.getpid()}-{secrets.token_hex(3)}")
    open_mode = 0o600 if IS_WINDOWS else mode
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), open_mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if not IS_WINDOWS:
            os.chmod(tmp, mode)  # umask may have narrowed O_CREAT's mode
        if expect_sha is not _NO_CHECK:
            current = read_bytes_or_none(target)
            current_sha = sha256_bytes(current) if current is not None else None
            if current_sha != expect_sha:
                raise ConcurrentChange(str(target))
        _replace_with_retry(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _fsync_dir(target.parent)
    return target


def _replace_with_retry(src: Path, dst: Path) -> None:
    # On Windows a reader holding the file open without FILE_SHARE_DELETE makes
    # os.replace fail transiently; retry briefly instead of failing the apply.
    attempts = 20 if IS_WINDOWS else 1
    for i in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == attempts - 1:
                raise
            time.sleep(0.05)


def atomic_symlink(target: str, link: Path) -> None:
    """Point ``link`` at ``target`` without a window where ``link`` is missing."""
    tmp = link.with_name(f".{link.name}.arei-tmp-{secrets.token_hex(3)}")
    os.symlink(target, tmp)
    try:
        os.replace(tmp, link)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def remove_file(path: Path) -> None:
    target = resolve_write_target(path)
    attempts = 20 if IS_WINDOWS else 1
    for i in range(attempts):
        try:
            target.unlink()
            return
        except FileNotFoundError:
            return
        except PermissionError:
            if i == attempts - 1:
                raise
            time.sleep(0.05)


class FileLock:
    """Exclusive advisory lock on ``path``; waits up to ``timeout`` seconds."""

    def __init__(self, path: Path, timeout: float = 10.0):
        self.path = path
        self.timeout = timeout
        self._fd: int | None = None

    def acquire(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        deadline = time.monotonic() + max(self.timeout, 0.0)
        while True:
            try:
                self._try_lock(fd)
                break
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK, errno.EDEADLK):
                    os.close(fd)
                    raise
                if time.monotonic() >= deadline:
                    holder = self._holder(fd)
                    os.close(fd)
                    raise ConflictError(
                        f"another AREI operation holds the lock{holder}",
                        hint="wait for it to finish, then retry",
                    ) from None
                time.sleep(0.1)
        try:  # holder note for diagnostics only; not needed for correctness
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            # On Windows byte 0 is mandatorily locked by msvcrt.locking, so prefix a
            # 1-byte sentinel allowing waiting processes to read the note from offset 1.
            prefix = b" " if IS_WINDOWS else b""
            os.write(fd, prefix + f"pid={os.getpid()} since={dt.datetime.now(dt.timezone.utc).isoformat()}\n".encode())
        except OSError:
            pass
        self._fd = fd

    @staticmethod
    def _try_lock(fd: int) -> None:
        if IS_WINDOWS:
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    @staticmethod
    def _holder(fd: int) -> str:
        try:
            os.lseek(fd, 1 if IS_WINDOWS else 0, os.SEEK_SET)
            text = os.read(fd, 200).decode("utf-8", "replace").strip()
        except OSError:
            return ""
        return f" ({text})" if text else ""

    def release(self) -> None:
        if self._fd is None:
            return
        try:
            if IS_WINDOWS:
                import msvcrt

                os.lseek(self._fd, 0, os.SEEK_SET)
                msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self._fd, fcntl.LOCK_UN)
        finally:
            os.close(self._fd)
            self._fd = None

    def __enter__(self) -> FileLock:
        self.acquire()
        return self

    def __exit__(self, *exc: object) -> None:
        self.release()


def file_mode(path: Path) -> int | None:
    try:
        return stat.S_IMODE(os.stat(path).st_mode)
    except FileNotFoundError:
        return None
