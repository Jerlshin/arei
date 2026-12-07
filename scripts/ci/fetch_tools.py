"""Install sops and age for CI from their GitHub releases, verifying SHA-256 digests.

Digests are the ones GitHub publishes for each release asset; a mismatch stops
the job. The binaries go to ``$RUNNER_TEMP/arei-tools`` and that directory is
added to ``$GITHUB_PATH``.
"""

from __future__ import annotations

import hashlib
import io
import os
import platform
import stat
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

SOPS = "v3.13.3"
AGE = "v1.4.0"

ASSETS = {
    ("linux", "x86_64"): {
        "sops": (f"https://github.com/getsops/sops/releases/download/{SOPS}/sops-{SOPS}.linux.amd64",
                 "e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b"),
        "age": (f"https://github.com/FiloSottile/age/releases/download/{AGE}/age-{AGE}-linux-amd64.tar.gz",
                "63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd"),
    },
    ("darwin", "arm64"): {
        "sops": (f"https://github.com/getsops/sops/releases/download/{SOPS}/sops-{SOPS}.darwin.arm64",
                 "b97c0d434aab577dc40310e8d22ff9e45eef4c80638ab978daae9b4681c59286"),
        "age": (f"https://github.com/FiloSottile/age/releases/download/{AGE}/age-{AGE}-darwin-arm64.tar.gz",
                "4df1e454ac5385da12332df159e74c1c834cd59aac80dc084d0dcac3a9ce4876"),
    },
    ("windows", "amd64"): {
        "sops": (f"https://github.com/getsops/sops/releases/download/{SOPS}/sops-{SOPS}.amd64.exe",
                 "a4a9a398858fe8b2ef72d9686d930bf7c5cece9be74ad83ac3b53cfdd70e6b1c"),
        "age": (f"https://github.com/FiloSottile/age/releases/download/{AGE}/age-{AGE}-windows-amd64.zip",
                "127128b0b996b289f83515cf623665c720260cbfbb3546fbf5954e5f50b7b45f"),
    },
}


def fetch(url: str, sha256: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as r:  # noqa: S310 - fixed https URLs above
        data = r.read()
    got = hashlib.sha256(data).hexdigest()
    if got != sha256:
        sys.exit(f"checksum mismatch for {url}: expected {sha256}, got {got}")
    return data


def main() -> None:
    system = platform.system().lower()
    machine = platform.machine().lower()
    machine = {"amd64": "amd64" if system == "windows" else "x86_64", "aarch64": "arm64"}.get(machine, machine)
    key = (system, machine)
    if key not in ASSETS:
        sys.exit(f"no pinned sops/age assets for {key}")
    dest = Path(os.environ.get("RUNNER_TEMP", ".")) / "arei-tools"
    dest.mkdir(parents=True, exist_ok=True)
    exe = ".exe" if system == "windows" else ""

    url, digest = ASSETS[key]["sops"]
    (dest / f"sops{exe}").write_bytes(fetch(url, digest))

    url, digest = ASSETS[key]["age"]
    blob = fetch(url, digest)
    wanted = {f"age{exe}", f"age-keygen{exe}"}
    if url.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for name in z.namelist():
                if Path(name).name in wanted:
                    (dest / Path(name).name).write_bytes(z.read(name))
    else:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as t:
            for m in t.getmembers():
                if m.isfile() and Path(m.name).name in wanted:
                    f = t.extractfile(m)
                    assert f is not None
                    (dest / Path(m.name).name).write_bytes(f.read())
    for name in [f"sops{exe}", *wanted]:
        p = dest / name
        if not p.exists():
            sys.exit(f"{name} missing after extraction")
        p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    gh_path = os.environ.get("GITHUB_PATH")
    if gh_path:
        with open(gh_path, "a", encoding="utf-8") as fh:
            fh.write(f"{dest}\n")
    print(f"installed sops {SOPS} and age {AGE} into {dest}")


if __name__ == "__main__":
    main()
