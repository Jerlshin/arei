"""Shared fixtures. Every test runs against a disposable home directory.

No test reads the real home, personal credentials, paid services or network
resources. Vault tests generate throwaway age identities.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

IS_WINDOWS = os.name == "nt"
ROOT = Path(__file__).resolve().parent.parent


def has_sops() -> bool:
    return bool(shutil.which("sops") and shutil.which("age") and shutil.which("age-keygen"))


def has_git() -> bool:
    return bool(shutil.which("git"))


# CI sets AREI_REQUIRE_SOPS=1 so vault tests fail instead of silently skipping.
requires_sops = pytest.mark.skipif(not has_sops() and not os.environ.get("AREI_REQUIRE_SOPS"), reason="sops/age not installed")
requires_git = pytest.mark.skipif(not has_git(), reason="git not installed")
posix_only = pytest.mark.skipif(IS_WINDOWS, reason="POSIX file modes")


def git(cwd: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid", HOME=str(cwd))
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout


def write(path: Path, value) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(value, (dict, list)):
        value = json.dumps(value, indent=2) + "\n"
    if isinstance(value, bytes):
        path.write_bytes(value)
    else:
        path.write_text(value, encoding="utf-8", newline="")
    return path


def digest_tree(root: Path, *, skip: tuple[str, ...] = ()) -> dict[str, str]:
    out = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if any(rel == s or rel.startswith(s + "/") for s in skip) or "/.git/objects" in "/" + rel:
            continue
        if p.is_file() and not p.is_symlink():
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


@dataclass
class Result:
    code: int
    out: str
    err: str


class Sandbox:
    """A fake home with installed Claude Code, Codex and Antigravity files."""

    def __init__(self, base: Path, monkeypatch):
        self.home = base / "home"
        self.home.mkdir()
        self.arei = self.home / ".arei"
        self.mp = monkeypatch
        monkeypatch.setenv("AREI_REAL_HOME", str(self.home))
        monkeypatch.setenv("AREI_HOME", str(self.arei))
        monkeypatch.setenv("HOME", str(self.home))
        monkeypatch.setenv("USERPROFILE", str(self.home))
        from arei import gitutil

        gitutil.clear_cache()

    # ------------------------------------------------------------- natives
    def natives(self) -> Sandbox:
        write(self.home / ".claude.json", {"numStartups": 3, "oauthAccount": {"fixture": True},
                                           "mcpServers": {"mine": {"type": "stdio", "command": "my-server", "args": []}},
                                           "projects": {"/elsewhere": {"allowedTools": []}}})
        write(self.home / ".claude" / "settings.json", {"permissions": {"allow": ["Bash(ls:*)"]},
                                                        "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "other-hook"}]}]}})
        write(self.home / ".codex" / "config.toml",
              '# user comment\nmodel = "gpt-5"\nnote = """first\n\n\nlast"""\n\n[mcp_servers.node_repl] # inline comment\ncommand = "node"\n\n[projects."/x"]\ntrust_level = "trusted"\n')
        write(self.home / ".codex" / "hooks.json", {"hooks": {}})
        write(self.home / ".gemini" / "config" / "mcp_config.json", {"mcpServers": {"user-agy": {"command": "x"}}})
        write(self.home / ".gemini" / "config" / "hooks.json", {})
        return self

    def init(self, *, vault: bool = False) -> Sandbox:
        r = self.cli("init", *(["--with-vault"] if vault else []))
        assert r.code == 0, r.err
        return self

    def repo(self, name: str = "proj", *, worktree: str | None = None) -> Path:
        p = self.home / name
        p.mkdir(parents=True)
        git(p, "init", "-q")
        git(p, "commit", "-q", "--allow-empty", "-m", "init")
        if worktree:
            git(p, "worktree", "add", "-q", "--detach", str(self.home / worktree))
        from arei import gitutil

        gitutil.clear_cache()
        return p

    def edit_yaml(self, rel: str, fn) -> None:
        import yaml

        p = self.arei / rel
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        fn(doc)
        p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")

    def add_project(self, path: Path, *profiles: str, pid: str | None = None, replace: bool = False) -> None:
        args = ["project", "add", str(path)] + [x for p in profiles for x in ("--profile", p)] + (["--id", pid] if pid else [])
        args += ["--replace"] if replace else []
        r = self.cli(*args)
        assert r.code == 0, r.err

    # ------------------------------------------------------------- running
    def cli(self, *args: str) -> Result:
        from arei import cli, gitutil

        gitutil.clear_cache()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(args))
        return Result(code, out.getvalue(), err.getvalue())

    def memory(self, *args: str, cwd: Path | None = None) -> Result:
        from arei import gitutil, memory

        gitutil.clear_cache()
        out, err = io.StringIO(), io.StringIO()
        old = Path.cwd()
        try:
            if cwd:
                os.chdir(cwd)
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = memory.main(list(args))
        finally:
            os.chdir(old)
        return Result(code, out.getvalue(), err.getvalue())

    def subprocess_cli(self, *args: str, prelude: str = "", timeout: int = 60, cwd: Path | None = None) -> subprocess.CompletedProcess:
        """Run the CLI in a child interpreter (for crashes, signals and concurrency)."""
        code = f"import sys\n{prelude}\nfrom arei.cli import main\nsys.exit(main(sys.argv[1:]))\n"
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.run([sys.executable, "-c", code, *args], capture_output=True, text=True, timeout=timeout,
                              env=env, cwd=cwd or self.home)

    def json(self, rel: str) -> dict:
        return json.loads((self.home / rel).read_text(encoding="utf-8"))

    def toml(self, rel: str) -> dict:
        import tomllib

        return tomllib.loads((self.home / rel).read_text(encoding="utf-8"))


@pytest.fixture
def sb(tmp_path, monkeypatch) -> Sandbox:
    return Sandbox(tmp_path, monkeypatch)


@pytest.fixture
def ready(sb) -> Sandbox:
    """Sandbox with native files and a fresh configuration (no vault)."""
    return sb.natives().init()


# ----------------------------------------------------------------- synthetic vault


SYNTHETIC = {
    "GITHUB_MCP_PAT": "ghp_SYNTHETICsyntheticSYNTHETIC0001",  # gitleaks:allow - synthetic test value
    "TAVILY_API_KEY": "tvly-SYNTHETIC-0002",  # gitleaks:allow - synthetic test value
    "HF_TOKEN": "hf_SYNTHETICsynthetic0003",  # gitleaks:allow - synthetic test value
    "DEVELOPERKNOWLEDGE_API_KEY": "AIzaSYNTHETIC0004",  # gitleaks:allow - synthetic test value
}


def make_vault(sb: Sandbox, values: dict[str, str] | None = None) -> None:
    """Create a throwaway age identity and SOPS vault in the sandbox."""
    import yaml

    key = sb.home / ".config" / "sops" / "age" / "keys.txt"
    key.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["age-keygen", "-o", str(key)], check=True, capture_output=True)
    if not IS_WINDOWS:
        os.chmod(key, 0o600)
    recipient = subprocess.run(["age-keygen", "-y", str(key)], check=True, capture_output=True, text=True).stdout.strip()
    sec = sb.arei / "secrets"
    sec.mkdir(parents=True, exist_ok=True)
    write(sec / ".sops.yaml", f"creation_rules:\n  - age: {recipient}\n")
    plain = sec / "plain.yaml"
    write(plain, yaml.safe_dump(values if values is not None else SYNTHETIC))
    env = dict(os.environ, SOPS_AGE_KEY_FILE=str(key))
    enc = subprocess.run(["sops", "--config", str(sec / ".sops.yaml"), "--encrypt", "--filename-override",
                          str(sec / "secrets.sops.yaml"), str(plain)], check=True, capture_output=True, text=True, env=env).stdout
    plain.unlink()
    write(sec / "secrets.sops.yaml", enc)
