"""SOPS + age vault access.

Values are held in memory only and never printed, logged or passed on argv.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
import yaml

from .config import SecretsConfig
from .errors import DependencyError, ValidationError
from .fsutil import atomic_write
from .paths import IS_WINDOWS, find_executable, real_home

KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,127}$")


@dataclass
class VaultStatus:
    backend: str
    state: str  # disabled | absent | ok | error
    populated: list[str] = field(default_factory=list)
    empty: list[str] = field(default_factory=list)
    detail: str = ""


def _env(cfg: SecretsConfig) -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = str(real_home())
    if IS_WINDOWS:
        env["USERPROFILE"] = str(real_home())
    if cfg.age_key_file:
        env["SOPS_AGE_KEY_FILE"] = str(cfg.age_key_file)
    return env


def _require(tool: str) -> str:
    path = find_executable(tool)
    if not path:
        raise DependencyError(f"'{tool}' executable not found on PATH", hint=f"install {tool} (see docs/install.md)")
    return path


def _classify_sops_failure(stderr: str) -> str:
    low = stderr.lower()
    if "no identity matched" in low or "failed to get the data key" in low or "no key could decrypt" in low:
        return "no configured age identity can decrypt the vault (wrong or missing key)"
    if "mac mismatch" in low or "integrity" in low:
        return "vault integrity check failed (file modified or corrupt)"
    if "error unmarshalling" in low or "parse" in low:
        return "vault file is not valid SOPS YAML"
    return "sops could not decrypt the vault"


class Vault:
    def __init__(self, cfg: SecretsConfig):
        self.cfg = cfg
        self._doc: dict | None = None  # decrypted once per instance; every sops run costs time

    @property
    def enabled(self) -> bool:
        return self.cfg.backend == "sops-age"

    def _decrypt_doc(self) -> dict:
        if self._doc is None:
            self._doc = self._decrypt()
        return dict(self._doc)

    def _decrypt(self) -> dict:
        if not self.enabled:
            return {}
        if self.cfg.vault_file is None:
            raise ValidationError("manifest.yaml: secrets.vault_file is required for the sops-age backend")
        if not self.cfg.vault_file.exists():
            return {}
        sops = _require("sops")
        if self.cfg.age_key_file and not self.cfg.age_key_file.exists():
            raise DependencyError("age identity file is missing", hint="restore it or update secrets.age_key_file in manifest.yaml")
        proc = subprocess.run(
            [sops, "--decrypt", str(self.cfg.vault_file)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=_env(self.cfg), check=False,
        )
        if proc.returncode != 0:
            raise DependencyError(f"vault: {_classify_sops_failure(proc.stderr)}")
        try:
            doc = yaml.safe_load(proc.stdout) or {}
        except yaml.YAMLError:
            raise DependencyError("vault: decrypted content is not a YAML mapping") from None
        if not isinstance(doc, dict):
            raise DependencyError("vault: decrypted content is not a YAML mapping")
        return doc

    def load(self) -> dict[str, str]:
        doc = self._decrypt_doc()
        return {str(k): str(v) for k, v in doc.items() if v is not None and str(v).strip() != ""}

    def status(self) -> VaultStatus:
        if not self.enabled:
            return VaultStatus("none", "disabled", detail="secrets backend is 'none'")
        if not self.cfg.vault_file or not self.cfg.vault_file.exists():
            return VaultStatus("sops-age", "absent", detail="vault file does not exist (no secrets configured)")
        try:
            doc = self._decrypt_doc()
        except DependencyError as exc:
            return VaultStatus("sops-age", "error", detail=str(exc))
        pop = sorted(str(k) for k, v in doc.items() if v is not None and str(v).strip())
        emp = sorted(str(k) for k, v in doc.items() if v is None or not str(v).strip())
        return VaultStatus("sops-age", "ok", pop, emp, "decrypted")

    # ----------------------------------------------------------------- writes

    def recipients(self) -> list[str]:
        """age recipients from the SOPS creation rules (not from identity comments)."""
        if not self.cfg.sops_config or not self.cfg.sops_config.exists():
            raise DependencyError("SOPS configuration (.sops.yaml) not found")
        doc = yaml.safe_load(self.cfg.sops_config.read_text(encoding="utf-8")) or {}
        out: list[str] = []
        for rule in doc.get("creation_rules") or []:
            raw = rule.get("age")
            if isinstance(raw, str):
                out += [r.strip() for r in raw.replace("\n", ",").split(",") if r.strip()]
            elif isinstance(raw, list):
                out += [str(r).strip() for r in raw if str(r).strip()]
        if not out:
            raise ValidationError(".sops.yaml has no age recipients")
        for r in out:
            if not re.fullmatch(r"age1[0-9a-z]+", r):
                raise ValidationError(".sops.yaml contains a malformed age recipient")
        return out

    def identity_recipient(self) -> str | None:
        if not self.cfg.age_key_file or not self.cfg.age_key_file.exists():
            return None
        keygen = find_executable("age-keygen")
        if not keygen:
            return None
        proc = subprocess.run([keygen, "-y", str(self.cfg.age_key_file)], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", check=False)
        if proc.returncode != 0:
            return None
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        return lines[0] if lines else None

    def _encrypt(self, doc: dict) -> str:
        sops = _require("sops")
        if not self.cfg.vault_file or not self.cfg.sops_config:
            raise ValidationError("manifest.yaml: secrets.vault_file and secrets.sops_config are required to write the vault")
        plaintext = yaml.safe_dump(doc, sort_keys=True)
        base = [sops, "--config", str(self.cfg.sops_config), "--encrypt",
                "--filename-override", str(self.cfg.vault_file), "--input-type", "yaml", "--output-type", "yaml"]
        if not IS_WINDOWS:
            proc = subprocess.run(base + ["/dev/stdin"], input=plaintext, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", env=_env(self.cfg), check=False)
        else:  # pragma: no cover - exercised on Windows CI only
            # Windows has no /dev/stdin: use an owner-only temp file deleted immediately after.
            self.cfg.vault_file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".vault-", dir=str(self.cfg.vault_file.parent))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(plaintext)
                proc = subprocess.run(base + [tmp], capture_output=True, text=True,
                                      encoding="utf-8", errors="replace", env=_env(self.cfg), check=False)
            finally:
                try:
                    os.unlink(tmp)
                except FileNotFoundError:
                    pass
        if proc.returncode != 0:
            raise DependencyError("vault: sops could not encrypt (check .sops.yaml recipients)")
        return proc.stdout

    def _verify_ciphertext(self, ciphertext: str, expected: dict) -> None:
        sops = _require("sops")
        base = [sops, "--decrypt", "--input-type", "yaml", "--output-type", "yaml"]
        if not IS_WINDOWS:
            proc = subprocess.run(base + ["/dev/stdin"], input=ciphertext, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", env=_env(self.cfg), check=False)
        else:  # pragma: no cover - exercised on Windows CI only; ciphertext is not sensitive
            self.cfg.vault_file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".vault-verify-", dir=str(self.cfg.vault_file.parent))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(ciphertext)
                proc = subprocess.run(base + [tmp], capture_output=True, text=True,
                                      encoding="utf-8", errors="replace", env=_env(self.cfg), check=False)
            finally:
                try:
                    os.unlink(tmp)
                except FileNotFoundError:
                    pass
        if proc.returncode != 0 or (yaml.safe_load(proc.stdout) or {}) != expected:
            raise DependencyError(
                "vault: new ciphertext did not round-trip with the local identity; vault left unchanged",
                hint="ensure your age identity is one of the .sops.yaml recipients",
            )

    def update(self, changes: dict[str, str | None]) -> None:
        """Set (str) or remove (None) keys. Atomic: an interruption leaves the old vault."""
        if not self.enabled:
            raise ValidationError("secrets backend is 'none'")
        for k in changes:
            if not KEY_RE.match(k):
                raise ValidationError("secret names must match ^[A-Z][A-Z0-9_]*$")
        self.recipients()  # validates .sops.yaml before touching anything
        own = self.identity_recipient()
        if own and own not in self.recipients():
            raise ValidationError(
                "your age identity is not a recipient in .sops.yaml; refusing to write a vault you could not decrypt"
            )
        doc = self._decrypt()  # not a remembered copy: the file may have changed
        for k, v in changes.items():
            if v is None:
                doc.pop(k, None)
            else:
                doc[k] = v
        ciphertext = self._encrypt(doc)
        self._verify_ciphertext(ciphertext, doc)
        atomic_write(self.cfg.vault_file, ciphertext.encode("utf-8"), mode=0o600)
        self._doc = doc


def redact(text: str, secret_values: dict[str, str]) -> str:
    """Replace any occurrence of a secret value with ``<redacted:NAME>``."""
    for name, value in sorted(secret_values.items(), key=lambda kv: -len(kv[1])):
        if len(value) >= 4:
            text = text.replace(value, f"<redacted:{name}>")
    return text


def read_secret_input(prompt: str, *, from_stdin: bool) -> str:
    import getpass
    import sys

    if from_stdin:
        value = sys.stdin.read()
        if value.endswith("\r\n"):
            value = value[:-2]
        elif value.endswith("\n"):
            value = value[:-1]
    else:
        if not sys.stdin.isatty():
            raise ValidationError("no TTY for a hidden prompt; pipe the value and pass --stdin")
        value = getpass.getpass(prompt)
    if not value.strip():
        raise ValidationError("empty value; use `arei secrets unset` to remove a key")
    return value


__all__ = ["Vault", "VaultStatus", "redact", "read_secret_input"]
