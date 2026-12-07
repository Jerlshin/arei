"""Error classes with stable, documented exit codes.

Messages must never include credential values or raw configuration content.
"""

from __future__ import annotations


class AreiError(Exception):
    """Base class. ``exit_code`` is part of the public CLI contract."""

    exit_code = 1
    category = "error"

    def __init__(self, message: str, *, hint: str | None = None):
        super().__init__(message)
        self.hint = hint


class ValidationError(AreiError):
    """Configuration or input is malformed or semantically invalid."""

    exit_code = 2
    category = "invalid"


class AccessDenied(AreiError):
    """A trust-zone or path-containment policy refused the request."""

    exit_code = 3
    category = "denied"


class ConflictError(AreiError):
    """Another writer holds the lock, a file changed concurrently, or an
    unmanaged entry already uses an AREI-managed name."""

    exit_code = 4
    category = "conflict"


class DependencyError(AreiError):
    """A required executable, identity, vault or agent installation is missing
    or unusable."""

    exit_code = 5
    category = "dependency"


class UnsupportedError(AreiError):
    """The requested mode cannot be provided on this platform (for example
    restricted execution without an enforcement backend)."""

    exit_code = 6
    category = "unsupported"


class RecoveryRequired(AreiError):
    """An interrupted transaction must be recovered before further writes."""

    exit_code = 7
    category = "recovery-required"


class DriftDetected(AreiError):
    """``--exit-code`` checks found pending changes."""

    exit_code = 8
    category = "drift"


EXIT_CODES = {
    0: "success",
    1: "unexpected error",
    2: ValidationError.category,
    3: AccessDenied.category,
    4: ConflictError.category,
    5: DependencyError.category,
    6: UnsupportedError.category,
    7: RecoveryRequired.category,
    8: DriftDetected.category,
}
