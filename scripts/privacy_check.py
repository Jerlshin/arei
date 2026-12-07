"""Refuse to publish private material.

Scans every file Git would publish (tracked plus untracked-but-not-ignored)
for patterns that should never be in this repository: absolute home paths,
e-mail addresses, private keys, age identities, SOPS-encrypted payloads and
common credential formats.

A second, private deny-list can be supplied with ``AREI_PRIVACY_DENYLIST``
(a file with one case-insensitive literal per line, e.g. your project names).
That list lives outside the repository; CI runs without it.

Exit 1 lists file:line and the rule name, never the matched value.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

RULES: list[tuple[str, re.Pattern[str]]] = [
    ("absolute-home-path", re.compile(r"(/Users/(?!runner\b|you\b|me\b|<)[A-Za-z0-9._-]+|/home/(?!runner\b|user\b|you\b|<)[a-z0-9._-]+|[A-Za-z]:\\\\?Users\\\\?(?!runneradmin\b|you\b|<)[A-Za-z0-9._-]+)")),
    ("email-address", re.compile(r"\b[A-Za-z0-9._%+-]+@(?!example\.(?:invalid|com|org)\b|users\.noreply\.github\.com\b|anthropic\.com\b)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("age-identity", re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]{20,}")),
    ("sops-ciphertext", re.compile(r"ENC\[AES256_GCM,data:")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{40,}")),
    ("huggingface-token", re.compile(r"\bhf_[A-Za-z0-9]{34,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("tavily-key", re.compile(r"\btvly-(?:dev-)?[A-Za-z0-9]{24,}\b")),
    ("openai-style-key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}\b")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
]

# This file necessarily contains the patterns themselves.
SELF = Path(__file__).resolve()


def publishable_files() -> list[Path]:
    out = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                         cwd=ROOT, capture_output=True, check=True).stdout
    return [ROOT / p for p in out.decode("utf-8").split("\0") if p]


def main() -> int:
    deny: list[str] = []
    dl = os.environ.get("AREI_PRIVACY_DENYLIST")
    if dl:
        deny = [ln.strip().lower() for ln in Path(dl).expanduser().read_text(encoding="utf-8").splitlines()
                if ln.strip() and not ln.startswith("#")]
    problems: list[str] = []
    files = publishable_files()
    for f in files:
        if f.resolve() == SELF or not f.is_file():
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            problems.append(f"{f.relative_to(ROOT)}: binary file (review and allow explicitly)")
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for name, rx in RULES:
                if rx.search(line):
                    problems.append(f"{f.relative_to(ROOT)}:{n}: {name}")
            low = line.lower()
            for i, word in enumerate(deny):
                if word in low:
                    problems.append(f"{f.relative_to(ROOT)}:{n}: private-denylist entry #{i + 1}")
    if problems:
        print("privacy check failed:", *problems, sep="\n  ")
        return 1
    print(f"privacy check passed: {len(files)} publishable files, {len(RULES)} rules"
          + (f", {len(deny)} private deny-list entries" if deny else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
