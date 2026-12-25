"""Structured accident-guard checks over parsed shell commands.

Each check looks at what a command would *do*: its program, its flags and the
paths it names. Text that is only data (quoted strings, comments, search
patterns, commit messages, here-documents) never triggers a check.

Limits, by construction: a command string cannot show what a script, an
interpreter one-liner, an alias or a remote host will do, and a value that only
exists at run time (``rm -rf "$DIR"``) is not guessed at.

Every tool call of every agent imports this module once, so it stays clear of
``dataclasses``, ``pathlib`` and other modules that take milliseconds to load.
"""

from __future__ import annotations

import itertools
import os
import posixpath
import re
from fnmatch import fnmatchcase

from . import paths
from .shellparse import Command, Value, braces, expand, mask, parse

CHECKS = ("recursive_delete", "force_push", "secret_read", "vault_decrypt")
_MAX_DEPTH = 6


class Rule:
    __slots__ = ("id", "description", "regex", "check", "paths", "dirs", "exclude", "branches")

    def __init__(self, id: str, description: str, *, regex: re.Pattern[str] | None = None, check: str | None = None,
                 paths: tuple[str, ...] = (), dirs: tuple[str, ...] = (), exclude: tuple[str, ...] = (),
                 branches: tuple[str, ...] = ("main", "master")):
        self.id = id
        self.description = description
        self.regex = regex  # matched against the raw command text
        self.check = check
        self.paths = paths
        self.dirs = dirs
        self.exclude = exclude
        self.branches = branches


# --------------------------------------------------------------------------- paths


def norm(path: str) -> str:
    """Comparable form: forward slashes, ``..`` collapsed, case-folded where the
    filesystem ignores case (macOS and Windows)."""
    if paths.IS_WINDOWS:
        path = path.replace("\\", "/")
        if m := re.match(r"^/([A-Za-z])(/|$)", path):
            path = f"{m.group(1)}:/{path[m.end():]}"
    path = posixpath.normpath(path)
    if path.startswith("//"):
        path = "/" + path.lstrip("/")
    if paths.IS_WINDOWS or paths.IS_MACOS:
        path = path.casefold()
    return path


def _is_absolute(path: str) -> bool:
    return path.startswith("/") or (paths.IS_WINDOWS and bool(re.match(r"^[A-Za-z]:|^\\", path)))


def absolute(path: str, cwd: str | None) -> str | None:
    if _is_absolute(path):
        return norm(path)
    return norm(posixpath.join(cwd, path)) if cwd else None


_GLOBS = frozenset("*?[")


def _has_glob(masked: str) -> bool:
    return any(c in masked for c in "*?[")


def _sweeping(component: str) -> bool:
    """A glob that names no particular file: ``*``, ``.*``, ``*.*``, ``.[!.]*``.
    ``*.[oa]`` picks files; a negated class or a range does not."""
    return "*" in component and not re.sub(r"\[[!^][^\]]*\]|\[[^\]]*-[^\]]*\]|[*?.]", "", component)


def _glob_covers(pattern: str, target: str) -> bool:
    """Would the unquoted shell ``pattern`` expand to ``target``? Component-wise;
    a leading dot has to be written out, as in the shell."""
    a, b = pattern.split("/"), target.split("/")
    if len(a) != len(b):
        return False
    return all(
        x == y or (not (y.startswith(".") and not x.startswith(".")) and fnmatchcase(y, x))
        for x, y in zip(a, b, strict=True)
    )


def _within(child: str, parent: str) -> bool:
    return child == parent or child.startswith(parent.rstrip("/") + "/")


def _followed(path: str, *, last: bool = True) -> str:
    """``path`` with symlinks resolved, up to its first wildcard: a second home may link
    its ``.ssh`` or its projects to the first one's. ``last=False`` leaves a link in the
    final position alone (`rm link` removes the link, not what it points to)."""
    parts = path.split("/")
    end = next((i for i, part in enumerate(parts) if _GLOBS.intersection(part)), len(parts) if last else len(parts) - 1)
    head = "/".join(parts[:end])
    if head.endswith(":"):
        head += "/"  # `c:` alone means the current directory of that drive
    return posixpath.join(norm(os.path.realpath(head)), *parts[end:]) if head else path


# --------------------------------------------------------------------------- invocation


class Invocation:
    __slots__ = ("name", "args", "cwd", "inputs", "expanded")

    def __init__(self, name: str, args: list[Value], cwd: str | None, inputs: list[Value] | None = None, expanded: bool = False):
        self.name = name  # program basename ("" for a bare redirection)
        self.args = args
        self.cwd = cwd
        self.inputs = inputs or []  # files redirected into stdin
        self.expanded = expanded  # operands came from find/xargs, so a directory means its contents


class Context:
    __slots__ = ("rules", "blocks", "home", "session_cwd", "powershell", "variables", "cwds", "stacks", "branches", "serial")

    def __init__(self, rules: list[Rule], blocks: list, home: str, session_cwd: str, powershell: bool = False):
        self.rules = rules
        self.blocks = blocks  # (zone path prefixes, zone name, blocked command names)
        self.home = home
        self.session_cwd = session_cwd
        self.powershell = powershell
        self.variables: dict[tuple[int, ...], dict[str, str | None]] = {}  # these three by subshell scope
        self.cwds: dict[tuple[int, ...], str | None] = {}
        self.stacks: dict[tuple[int, ...], list[str | None]] = {}
        self.branches: dict[str, str | None] = {}  # by git directory
        self.serial = itertools.count(1)

    def lookup(self, table: dict, scope: tuple[int, ...]):
        for n in range(len(scope), -1, -1):
            if scope[:n] in table:
                return table[scope[:n]]
        return None


def _program(value: str) -> str:
    name = value.replace("\\", "/").rsplit("/", 1)[-1] if paths.IS_WINDOWS or "/" in value else value
    if paths.IS_WINDOWS:
        name = re.sub(r"\.(exe|cmd|bat|ps1)$", "", name, flags=re.IGNORECASE).lower()
    return name


_KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "fi", "done", "esac", "coproc"}


def _assignment(text: str) -> tuple[str, bool, str] | None:
    """(name, whether it appends, value) of ``NAME=value`` or ``NAME+=value``."""
    name, equals, value = text.partition("=")
    append = name.endswith("+")
    if append:
        name = name[:-1]
    return (name, append, value) if equals and name.isascii() and name.isidentifier() else None


# wrapper -> (options that take a value, number of leading operands before the command)
_WRAPPERS: dict[str, tuple[set[str], int]] = {
    "sudo": ({"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "--user", "--group"}, 0),
    "doas": ({"-u", "-C"}, 0),
    "env": ({"-u", "-C", "-S", "--unset", "--chdir"}, 0),
    "nohup": (set(), 0),
    "time": (set(), 0),
    "command": (set(), 0),
    "builtin": (set(), 0),
    "exec": ({"-a"}, 0),
    "noglob": (set(), 0),
    "setsid": (set(), 0),
    "nice": ({"-n", "--adjustment"}, 0),
    "ionice": ({"-c", "-n", "-p"}, 0),
    "stdbuf": ({"-i", "-o", "-e"}, 0),
    "timeout": ({"-s", "-k", "--signal", "--kill-after"}, 1),
    "gtimeout": ({"-s", "-k", "--signal", "--kill-after"}, 1),
    "caffeinate": ({"-t", "-w"}, 0),
    "arch": (set(), 0),
    "xargs": ({"-I", "-n", "-P", "-L", "-s", "-E", "-d", "-a", "-R", "-J"}, 0),
}


def _strip_options(args: list[Value], with_value: set[str]) -> list[Value]:
    i = 0
    while i < len(args):
        t = args[i].text
        if t == "--":
            return args[i + 1:]
        if not t.startswith("-") or t == "-":
            break
        i += 2 if t in with_value else 1
    return args[i:]


_RUNNER_OPTIONS = {"-n", "--name", "-p", "--python", "--with", "--with-requirements", "--project", "--directory", "--extra",
                   "--group", "--no-group", "--only-group", "--env-file", "--index", "--from"}


def _unwrap(args: list[Value]) -> tuple[list[Value], bool, list[Value]]:
    """Remove ``sudo``, ``env``, ``timeout`` and friends from the front. Also
    returns the ``NAME=value`` words ``env`` set for the command."""
    via_xargs = False
    env: list[Value] = []
    for _ in range(8):
        if not args:
            break
        name = _program(args[0].text)
        if name in _WRAPPERS:
            if name == "command" and len(args) > 1 and args[1].text in ("-v", "-V"):
                return args, via_xargs, env  # only looks a command up
            with_value, operands = _WRAPPERS[name]
            via_xargs = via_xargs or name == "xargs"
            args = _strip_options(args[1:], with_value)[operands:]
            while name == "time" and args and args[0].text in _KEYWORDS:  # `time { ...`
                args = args[1:]
            while args and _assignment(args[0].text):
                env.append(args[0])
                args = args[1:]
        elif name in ("uv", "poetry", "pipenv", "conda", "pipx") and len(args) > 1 and args[1].text == "run":
            args = _strip_options(args[2:], _RUNNER_OPTIONS)
        elif name == "uv" and [a.text for a in args[1:3]] == ["tool", "run"]:
            args = _strip_options(args[3:], _RUNNER_OPTIONS)
        elif name == "uvx":
            args = _strip_options(args[1:], _RUNNER_OPTIONS)
        elif name.startswith("python") and not name[6:].strip("0123456789.") and len(args) > 2 and args[1].text == "-m":
            args = args[2:]
        else:
            break
    return args, via_xargs, env


_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}


def _shell_input(args: list[Value]) -> tuple[str | None, bool]:
    """(script given with ``-c``, whether the shell reads its script from stdin)."""
    i, command = 0, False
    while i < len(args):
        t = args[i].text
        if t == "--":
            i += 1
            break
        if len(t) < 2 or t[0] not in "-+":
            break
        if t.startswith("--"):
            i += 2 if t in ("--rcfile", "--init-file") else 1
            continue
        command = command or (t[0] == "-" and "c" in t[1:])
        i += 2 if t[-1] in "oO" else 1  # -o pipefail, -euo pipefail
    if command:
        return (args[i].text if i < len(args) else None), False
    return None, i >= len(args) or any(a.text == "-s" for a in args[:i])


# --------------------------------------------------------------------------- evaluation


def decide(command: str, cwd: str, rules: list[Rule], blocks: list, *, home: str, powershell: bool = False,
           env: dict[str, str] | None = None) -> str | None:
    """Return a deny reason, or None to allow."""
    for r in rules:
        if r.regex and r.regex.search(command):
            return r.description
    if not blocks and not any(r.check for r in rules):
        return None
    ctx = Context(rules, blocks, home, norm(cwd) if cwd else "", powershell)
    base = {"HOME": home, **(env or {})}
    if paths.IS_WINDOWS:
        base.update({"USERPROFILE": home, "env:USERPROFILE": home, "env:HOME": home})
    ctx.variables[()] = base
    ctx.cwds[()] = ctx.session_cwd or None
    return _script(command, ctx, (), 0)


def _script(text: str, ctx: Context, parent: tuple[int, ...], depth: int) -> str | None:
    if depth > _MAX_DEPTH:
        return None
    windows = paths.IS_WINDOWS or ctx.powershell
    # A fresh id range per script, so two scripts never share subshell state.
    for cmd in parse(text, windows=windows, first_id=next(ctx.serial) * 100_000):
        reason = _command(cmd, ctx, (*parent, *cmd.scope), depth)
        if reason:
            return reason
    return None


def _variables(ctx: Context, scope: tuple[int, ...]) -> dict[str, str | None]:
    variables: dict[str, str | None] = {}
    for n in range(len(scope) + 1):
        variables.update(ctx.variables.get(scope[:n], {}))
    if cwd := ctx.lookup(ctx.cwds, scope):
        variables["PWD"] = cwd
    return variables


def _values(cmd: Command, ctx: Context, scope: tuple[int, ...]) -> list[Value]:
    variables = _variables(ctx, scope)
    values = [expand(w, variables, ctx.home, _substituter(ctx, scope)) for w in cmd.words]
    if values and not values[0].resolved and len(parts := cmd.words[0].parts) == 1:
        default = parts[0].default
        if default and not set("$`") & set(default):  # `${EDITOR:-vi} file` runs vi unless told otherwise
            values[0] = Value(default, True)
    return values


_BRANCH_QUERIES = (["git", "branch", "--show-current"], ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                   ["git", "symbolic-ref", "--short", "HEAD"])


def _substituter(ctx: Context, scope: tuple[int, ...]):
    """Answer the few ``$(...)`` queries whose result we can read safely."""

    def answer(text: str) -> str | None:
        words = text.split()
        cwd = ctx.lookup(ctx.cwds, scope)
        if words == ["pwd"]:
            return cwd
        return _branch(ctx, cwd) if words in _BRANCH_QUERIES else None

    return answer


def _assign(ctx: Context, scope: tuple[int, ...], words: list[Value]) -> None:
    table = ctx.variables.setdefault(scope, {})
    for word in words:
        if m := _assignment(word.text):
            name, append, value = m
            old = _variables(ctx, scope).get(name) if append else ""
            # None means "set to something unknown": the old value must not show through.
            table[name] = old + value if word.resolved and old is not None else None


def _bind_loop(ctx: Context, scope: tuple[int, ...], name: str, items: list[Value]) -> None:
    """``for d in ~/*``: the body may act on any item, written here as ``{a,b}``."""
    usable = len(items) <= 8 and all(v.resolved and not set("{},") & set(v.text) for v in items)
    value = None
    if usable:
        value = items[0].text if len(items) == 1 else "{" + ",".join(v.text for v in items) + "}"
    ctx.variables.setdefault(scope, {})[name] = value


def _command(cmd: Command, ctx: Context, scope: tuple[int, ...], depth: int) -> str | None:
    args = _values(cmd, ctx, scope)
    while args and args[0].text in _KEYWORDS:
        args = args[1:]
    if args and args[0].text == "for" and len(args) > 3 and args[2].text == "in":
        _bind_loop(ctx, scope, args[1].text, args[3:])
    if args and args[0].text in ("for", "case", "select", "function"):
        args = []  # a header: its words are data, the body follows as separate commands
    assigned: list[Value] = []
    while args and _assignment(args[0].text):
        assigned.append(args[0])
        args = args[1:]
    if assigned and not args:
        _assign(ctx, scope, assigned)
    args, via_xargs, env = _unwrap(args)
    cwd = ctx.lookup(ctx.cwds, scope)
    name = _program(args[0].text) if args else ""
    rest = args[1:]
    expanded = False

    if name in ("cd", "pushd"):  # (13) pushd and popd keep a stack
        target = next((a for a in rest if not a.text.startswith("-") or a.text == "-"), None)
        if name == "pushd":
            ctx.stacks.setdefault(scope, []).append(cwd)
        if target is None:
            ctx.cwds[scope] = norm(ctx.home) if name == "cd" else None
        elif not target.resolved or target.text == "-":
            ctx.cwds[scope] = None
        else:
            ctx.cwds[scope] = absolute(target.text, cwd)
    elif name == "popd":
        stack = ctx.stacks.get(scope)
        ctx.cwds[scope] = stack.pop() if stack else None
    elif name in ("export", "local", "declare", "typeset", "readonly"):
        _assign(ctx, scope, rest)
    elif name == "unset":
        ctx.variables.setdefault(scope, {}).update({a.text: None for a in rest})
    elif via_xargs and cmd.piped_from:  # operands arriving on stdin, when we can see them
        source = _values(cmd.piped_from, ctx, scope)
        producer = _program(source[0].text) if source else ""
        if producer in ("echo", "printf"):
            rest = [*rest, *(a for a in source[1:] if not a.text.startswith("-"))]
        elif producer == "ls":
            listed = [a for a in source[1:] if not a.text.startswith("-")]
            if not any(a.text.startswith("-") and "l" in a.text for a in source[1:]):
                if not listed:  # `ls | xargs` hands over everything here
                    rest = [*rest, Value("*", True)]
                rest = [*rest, *(a for a in listed if _has_glob(a.masked))]
        elif producer == "find":
            starts, expression = _find_parts(source[1:])
            if not _narrowed(expression):
                rest, expanded = [*rest, *starts], True
    elif via_xargs:
        rest = [*rest, *(Value(mask(word), True) for text in _stdin_texts(cmd, ctx, scope) for word in text.split())]
    if name == "git":
        _track_branch(ctx, cwd, rest)

    variables = _variables(ctx, scope)
    inputs = [expand(w, variables, ctx.home, _substituter(ctx, scope)) for op, w in cmd.redirects if op in ("<", "<>")]
    inv = Invocation(name, rest, cwd, inputs, expanded)
    return _nested(inv, cmd, ctx, scope, depth, [*assigned, *env]) or _check(inv, ctx)


def _stdin_texts(cmd: Command, ctx: Context, scope: tuple[int, ...]) -> list[str]:
    """What here-documents and here-strings feed to the command."""
    if not cmd.stdin_words:
        return cmd.stdin_data
    variables = _variables(ctx, scope)
    return [*cmd.stdin_data, *(expand(w, variables, ctx.home, _substituter(ctx, scope)).text for w in cmd.stdin_words)]


def _nested(inv: Invocation, cmd: Command, ctx: Context, scope: tuple[int, ...], depth: int,
            env: list[Value]) -> str | None:
    """Scripts carried inside this command: ``bash -c``, ``eval``, a shell fed on stdin, ``find -exec``."""
    scripts: list[str] = []
    if inv.name in _SHELLS:
        script, from_stdin = _shell_input(inv.args)
        if script is not None:
            scripts.append(script)
        elif from_stdin:
            scripts.extend(_stdin_texts(cmd, ctx, scope))
            if cmd.piped_from:
                source = _values(cmd.piped_from, ctx, scope)
                if source and _program(source[0].text) in ("echo", "printf"):
                    scripts.append(" ".join(a.text for a in source[1:]))
                scripts.extend(_stdin_texts(cmd.piped_from, ctx, scope))
    elif inv.name == "trap" and len(inv.args) > 1 and not inv.args[0].text.startswith("-"):
        scripts.append(inv.args[0].text)
    elif inv.name == "eval":  # runs in the current shell, so its cd and variables persist
        return _script(" ".join(a.text for a in inv.args), ctx, scope, depth + 1)
    for s in scripts:
        child = (*scope, -next(ctx.serial))
        ctx.cwds[child] = inv.cwd
        _assign(ctx, child, env)
        if reason := _script(s, ctx, child, depth + 1):
            return reason
    if inv.name == "find":
        return _find_exec(inv, ctx, scope)
    return None


def _find_exec(inv: Invocation, ctx: Context, scope: tuple[int, ...]) -> str | None:
    starts, expression = _find_parts(inv.args)
    words = [a.text for a in expression]
    names = [] if "!" in words or "-not" in words else [
        words[i + 1] for i, w in enumerate(words) if w in ("-name", "-iname") and i + 1 < len(words)]
    for i, w in enumerate(words):
        if w not in ("-exec", "-execdir", "-ok", "-okdir"):
            continue
        tail = list(itertools.takewhile(lambda v: v.text not in (";", "+"), expression[i + 1:]))
        for start in starts:
            # With -name we know which files are passed on; otherwise everything below the start.
            operands = [Value(f"{start.masked.rstrip('/')}/{n}", start.resolved) for n in names] or [start]
            for operand in operands:
                unwrapped, _, _ = _unwrap([operand if v.text == "{}" else v for v in tail])
                if not unwrapped:
                    continue
                inner = Invocation(_program(unwrapped[0].text), unwrapped[1:], inv.cwd, expanded=not names)
                if inner.name != "rm" and (reason := _check(inner, ctx)):
                    return reason
    return None


def _check(inv: Invocation, ctx: Context) -> str | None:
    if reason := _zone(inv, ctx):
        return reason
    for rule in ctx.rules:
        if rule.check and (detail := _CHECKERS[rule.check](inv, rule, ctx)):
            return f"{rule.description}: {detail}"
    return None


def _zone(inv: Invocation, ctx: Context) -> str | None:
    def blocked(commands: list[str]) -> bool:
        return inv.name in ([c.lower() for c in commands] if paths.IS_WINDOWS else commands)

    if not inv.name or not any(blocked(commands) for _, _, commands in ctx.blocks):
        return None
    places = [ctx.session_cwd, _followed(inv.cwd) if inv.cwd else None]
    # A linked worktree can be anywhere (Codex keeps them under ~/.codex); its git directory is in the repository.
    places += [_followed(gitdir) for gitdir in map(_git_dir, places) if gitdir]
    for cwd in places:
        best = None
        for prefixes, zone, commands in ctx.blocks:
            for prefix in prefixes:
                p = norm(prefix)
                if cwd and _within(cwd, p) and (best is None or len(p) > best[0]):
                    best = (len(p), zone, commands)
        if best and blocked(best[2]):
            return f"'{inv.name}' is blocked inside the '{best[1]}' zone (accident guard, not isolation)."
    return None


# ------------------------------------------------------------------ recursive delete

_FIND_GLOBALS = {"-H", "-L", "-P", "-E", "-X", "-d", "-s", "-x"}
_FIND_FILTERS = {"-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-wholename", "-newer", "-mtime", "-mmin",
                 "-ctime", "-cmin", "-atime", "-amin", "-size", "-empty", "-perm", "-user", "-group", "-links", "-inum", "-samefile",
                 "-lname", "-ilname"}


def _find_parts(args: list[Value]) -> tuple[list[Value], list[Value]]:
    i = 0
    while i < len(args) and args[i].text in _FIND_GLOBALS:
        i += 1
    starts = []
    while i < len(args) and not (args[i].text.startswith("-") or args[i].text in ("(", "!", "\\(")):
        starts.append(args[i])
        i += 1
    return starts or [Value(".", True)], args[i:]


def _narrowed(expression: list[Value]) -> bool:
    """Does the find expression pick particular files rather than everything?"""
    words = _without_exclusions([a.text for a in expression])
    for i, w in enumerate(words):
        value = words[i + 1] if i + 1 < len(words) else ""
        if (w in _FIND_FILTERS or w.startswith("-newer")) and value not in ("*", ".*"):
            return True
        if w in ("-type", "-xtype") and value in ("l", "s", "p", "b", "c"):
            return True
    return False


_NAME_FILTERS = {"-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-wholename"}


def _without_exclusions(words: list[str]) -> list[str]:
    """Drop ``! -name x`` and ``! ( -name x -o -name y )``: they leave things out."""
    out, i = [], 0
    while i < len(words):
        if words[i] in ("!", "-not") and i + 1 < len(words):
            if words[i + 1] in _NAME_FILTERS:
                i += 3
                continue
            if words[i + 1] == "(" and ")" in words[i + 2:]:
                close = words.index(")", i + 2)
                if all(not w.startswith("-") or w in _NAME_FILTERS or w in ("-o", "-or", "-a", "-and") for w in words[i + 2:close]):
                    i = close + 1
                    continue
        out.append(words[i])
        i += 1
    return out


def _sync_or_clean_targets(inv: Invocation) -> list[Value]:
    """``rsync --delete`` empties its destination; ``git clean -fd`` its directory."""
    if inv.name == "rsync":
        options = [a.text for a in inv.args if a.text.startswith("-")]
        if not any(o.startswith("--delete") for o in options) or "--dry-run" in options or any(
                not o.startswith("--") and "n" in o for o in options):
            return []
        operands = [a for a in _strip_values(inv.args, {"-e", "--rsh", "--exclude", "--include"}) if not a.text.startswith("-")]
        return [operands[-1]] if len(operands) > 1 and not _is_remote(operands[-1].text) else []
    if inv.name != "git":
        return []
    i, cwd = _git_command(inv.args, inv.cwd)
    if i >= len(inv.args) or inv.args[i].text != "clean":
        return []
    rest = inv.args[i + 1:]
    flags = "".join(a.text[1:] for a in rest if a.text.startswith("-") and not a.text.startswith("--"))
    words = [a.text for a in rest]
    if "n" in flags or "--dry-run" in words or "d" not in flags or not ("f" in flags or "--force" in words):
        return []
    specs = [a for a in _strip_values(rest, {"-e", "--exclude"}) if not a.text.startswith("-")] or [Value(".", True)]
    return [Value(path, True) for a in specs if a.resolved and (path := absolute(a.text, cwd))]


def _is_remote(path: str) -> bool:
    """``host:path``, as rsync reads it: a colon before the first slash. A drive letter is no host."""
    host, colon, _ = path.replace("\\", "/").partition("/")[0].partition(":")
    return bool(colon) and not (paths.IS_WINDOWS and len(host) == 1)


def _strip_values(args: list[Value], with_value: set[str]) -> list[Value]:
    return [a for i, a in enumerate(args) if not (i and args[i - 1].text in with_value)]


def _delete_targets(inv: Invocation, ctx: Context) -> list[Value]:
    if inv.name == "rm" and not ctx.powershell:
        recursive, targets, options = False, [], True
        for a in inv.args:
            t = a.text
            if options and t == "--":
                options = False
            elif options and t.startswith("--"):
                recursive = recursive or (len(t) > 3 and "--recursive".startswith(t))
            elif options and t.startswith("-") and len(t) > 1:
                recursive = recursive or "r" in t or "R" in t
            else:
                targets.append(a)
        return targets if recursive else []
    if (ctx.powershell or paths.IS_WINDOWS) and inv.name.lower() in ("remove-item", "ri", "rm", "rd", "rmdir", "del", "erase"):
        flags = [a.text.lower() for a in inv.args if a.text.startswith(("-", "/")) and len(a.text) < 12]
        if not any("-recurse".startswith(f) and len(f) > 1 or f == "/s" or re.fullmatch(r"-[rf]*r[rf]*", f) for f in flags):
            return []
        return [a for a in inv.args if not a.text.startswith("-") and a.text.lower() not in ("/s", "/q", "/f")]
    if inv.name == "find":
        starts, expression = _find_parts(inv.args)
        words = [a.text for a in expression]
        removes = "-delete" in words or any(
            w in ("-exec", "-execdir") and (tail := _unwrap(expression[i + 1:])[0]) and _program(tail[0].text) == "rm"
            for i, w in enumerate(words))
        return starts if removes and not _narrowed(expression) else []
    return _sync_or_clean_targets(inv)


def _recursive_delete(inv: Invocation, rule: Rule, ctx: Context) -> str | None:
    targets = _delete_targets(inv, ctx)
    if not targets:
        return None
    protected = [norm(p) for p in rule.paths]
    for target in targets:
        if not target.resolved:
            continue
        for alternative in braces(target.masked):
            raw = Value(alternative, True).text
            if not raw:
                continue
            path = absolute(raw, inv.cwd)
            if path is None:
                continue
            globbed = _has_glob(alternative)
            inside = globbed or raw in (".", "..") or raw.endswith(("/", "/.", "/.."))
            for reached in dict.fromkeys((path, _followed(path, last=inside))):
                if hit := _deletes(reached, globbed, protected):
                    return f"'{raw}' would delete {hit}"
    return None


def _deletes(path: str, globbed: bool, protected: list[str]) -> str | None:
    """The protected directory that deleting ``path`` would take with it."""
    while globbed and _sweeping(path.rsplit("/", 1)[-1]):
        path = path.rsplit("/", 1)[0] or "/"
        globbed = _has_glob(path)
    for p in protected:
        if any(_glob_covers(path, a) for a in _ancestors(p)) if globbed else _within(p, path):  # globbed: ~/Proj*
            return p
    return None


def _ancestors(path: str) -> list[str]:
    out = [path]
    while (parent := posixpath.dirname(out[-1])) != out[-1]:
        out.append(parent)
    return out


# ------------------------------------------------------------------------ force push

_GIT_VALUE_OPTIONS = {"-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix", "--exec-path"}
_PUSH_VALUE_OPTIONS = {"-o", "--push-option", "--receive-pack", "--exec", "--repo"}


def _git_command(args: list[Value], cwd: str | None) -> tuple[int, str | None]:
    """Index of the git subcommand and the directory it acts in (``-C``)."""
    i = 0
    while i < len(args) and args[i].text.startswith("-"):
        t = args[i].text
        if t == "-C" and i + 1 < len(args):
            cwd = absolute(args[i + 1].text, cwd) if args[i + 1].resolved else None
            i += 2
        else:
            i += 2 if t in _GIT_VALUE_OPTIONS else 1
    return i, cwd


def _read(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _git_dir(cwd: str | None) -> str | None:
    """The repository's git directory: no subprocess, works in linked worktrees."""
    folder, child = cwd, None
    while folder and folder != child:
        dot = os.path.join(folder, ".git")
        try:
            if os.path.isfile(dot):  # a linked worktree or a submodule
                dot = os.path.join(folder, _read(dot).partition(":")[2].strip())
            if os.path.isfile(os.path.join(dot, "HEAD")):
                return dot
        except OSError:
            return None
        folder, child = os.path.dirname(folder), folder
    return None


def _branch(ctx: Context, cwd: str | None) -> str | None:
    """The branch HEAD will be on at this point of the command."""
    gitdir = _git_dir(cwd)
    if gitdir is None:
        return None
    if gitdir in ctx.branches:
        return ctx.branches[gitdir]
    try:
        head = _read(os.path.join(gitdir, "HEAD")).strip()
    except OSError:
        return None
    return head.removeprefix("ref: refs/heads/") if head.startswith("ref: ") else None


def _track_branch(ctx: Context, cwd: str | None, args: list[Value]) -> None:
    """Remember ``git checkout``/``switch``, so a later push sees the new branch."""
    i, cwd = _git_command(args, cwd)
    if i >= len(args) or args[i].text not in ("checkout", "switch"):
        return
    rest = args[i + 1:]
    words = [a.text for a in rest]
    gitdir = _git_dir(cwd)
    if gitdir is None or "--" in words:  # `checkout -- file` restores paths
        return
    positional = [a for a in rest if a.text == "-" or not a.text.startswith("-")]
    created = next((rest[j + 1] for j, w in enumerate(words[:-1])
                    if w in ("-b", "-B", "-c", "-C", "--create", "--force-create", "--orphan")), None)
    if created is not None:
        branch = created.text if created.resolved else None
    elif "--detach" in words or "-d" in words:
        branch = None
    elif len(positional) != 1:
        return
    else:
        target = positional[0]
        if args[i].text == "checkout" and target.resolved and (path := absolute(target.text, cwd)) and os.path.exists(path):
            return  # a file, not a branch
        branch = None if not target.resolved or target.text == "-" else target.text
        if branch and ("-t" in words or "--track" in words):
            branch = branch.partition("/")[2] or branch
    ctx.branches[gitdir] = branch


def _force_push(inv: Invocation, rule: Rule, ctx: Context) -> str | None:
    if inv.name != "git":
        return None
    args = inv.args
    i, cwd = _git_command(args, inv.cwd)
    if i >= len(args) or args[i].text != "push":
        return None
    force = delete = mirror = every = tags = repo_option = False
    positional: list[str] = []
    rest = [a.text for a in args[i + 1:]]
    j = 0
    while j < len(rest):
        t = rest[j]
        if t == "--":
            positional.extend(rest[j + 1:])
            break
        if t.startswith("--"):
            flag = t.partition("=")[0]
            force = force or flag in ("--force", "--force-with-lease")
            delete = delete or flag == "--delete"
            mirror = mirror or flag == "--mirror"
            every = every or flag in ("--all", "--branches")
            repo_option = repo_option or flag == "--repo"
            tags = tags or flag == "--tags"
            if flag == "--dry-run":
                return None
        elif t.startswith("-") and len(t) > 1:
            letters = t[1:].partition("o")[0]  # -o takes the rest as its value
            force = force or "f" in letters
            delete = delete or "d" in letters
            if "n" in letters:
                return None
        else:
            positional.append(t)
            j += 1
            continue
        j += 2 if t in _PUSH_VALUE_OPTIONS else 1
    refspecs = positional if repo_option else positional[1:]
    if mirror:
        return "--mirror overwrites every branch on the remote"
    if every and force:
        return "forced push of all branches"
    if not refspecs:
        if not force or every or tags:  # --tags pushes no branch
            return None
        branch = _branch(ctx, cwd)
        return f"forced push of the current branch '{branch}'" if branch in rule.branches else None
    for spec in refspecs:
        forced = force or spec.startswith("+")
        spec = spec.lstrip("+")
        src, sep, dst = spec.partition(":")
        deleting = delete or (sep and not src)
        if not (forced or deleting):
            continue
        dst = dst if sep else src
        if dst in ("HEAD", "@"):
            dst = _branch(ctx, cwd) or ""
        if dst.startswith("refs/") and not dst.startswith("refs/heads/"):
            continue
        dst = dst.removeprefix("refs/heads/")
        if any(fnmatchcase(b, dst) for b in rule.branches):
            return f"{'deleting' if deleting else 'force-pushing'} '{dst}'"
    return None


# ----------------------------------------------------------------------- secret read

# Programs that print, copy or transmit the content of the files they are given.
_READERS = {
    "cat", "tac", "head", "tail", "less", "more", "most", "bat", "nl", "pr", "fold", "base64", "base32", "xxd", "hexdump",
    "od", "strings", "cut", "sort", "uniq", "paste", "tr", "rev", "diff", "cmp", "comm", "vi", "vim", "nvim", "view", "nano",
    "emacs", "pbcopy", "xclip", "openssl", "gpg", "dd", "grep", "egrep", "fgrep", "rg", "ag", "awk", "gawk", "sed", "jq",
    "yq", "cp", "mv", "ln", "scp", "sftp", "rsync", "ditto", "install", "tar", "zip", "gzip", "gunzip", "bzip2", "xz", "7z",
    "curl", "wget", "nc", "ncat", "socat",
    "Get-Content", "gc", "type", "Copy-Item",
}
_SOURCES_ONLY = {"cp", "mv", "ln", "scp", "rsync", "ditto", "install"}  # the last operand is written, not read
_SEARCHERS = {"grep": "ef", "egrep": "ef", "fgrep": "ef", "rg": "ef", "ag": "", "awk": "f", "gawk": "f", "sed": "ef", "jq": "f",
              "yq": ""}
_VALUE_OPTIONS = {
    "grep": {"-m", "-A", "-B", "-C", "-d", "-D"},
    "rg": {"-m", "-A", "-B", "-C", "-g", "-t", "-T", "-M", "-r", "--glob", "--type"},
    "awk": {"-F", "-v"},
    "gawk": {"-F", "-v"},
    "scp": {"-i", "-o", "-J", "-F", "-P", "-l", "-S", "-c"},
    "sftp": {"-i", "-o", "-J", "-F", "-P", "-b", "-c"},
    "rsync": {"-e", "--rsh"},
    "openssl": {"-inkey", "-signkey", "-CAkey", "-key", "-out", "-keyout", "-passin", "-passout"},
}


_SKIPPED_VALUES = {"--exclude", "--include", "--exclude-dir", "--include-dir"}  # names being left out, not read
_FILE_OPTIONS = {"--file", "--from-file", "--to-file", "--files-from", "--exclude-from", "--include-from", "--rawfile",
                 "--slurpfile"}


def _file_arguments(inv: Invocation) -> list[Value]:
    """The operands of a reader that name files it will read."""
    name, args = inv.name, inv.args
    if name == "tar":
        return _tar_sources(args)
    if name in ("curl", "wget"):
        out = []
        for i, a in enumerate(args):
            t = a.masked
            if i and args[i - 1].text in ("-T", "--upload-file", "-K", "--config", "--post-file", "--body-file"):
                out.append(a)
            elif m := re.search(r"(?:^@|=@|=<|^<|^-d@|^--[a-z-]+=@|^--(?:post|body)-file=|^file://)(.+)$", t):
                out.append(Value(m.group(1), a.resolved))
        return out
    with_value = _VALUE_OPTIONS.get(name, set()) | _SKIPPED_VALUES
    pattern_flags = _SEARCHERS.get(name)
    need_pattern = pattern_flags is not None
    out, i = [], 0
    while i < len(args):
        t = args[i].text
        if name == "zip" and t in ("-x", "-i"):
            break  # what follows are patterns, not files
        if name == "jq" and t in ("--arg", "--argjson", "--rawfile", "--slurpfile"):
            if t in ("--rawfile", "--slurpfile") and i + 2 < len(args):
                out.append(args[i + 2])
            i += 3  # option, variable name, value
            continue
        if name == "jq" and t in ("--args", "--jsonargs"):
            break  # the rest are strings
        if t in with_value and not (pattern_flags and t[-1] in pattern_flags):
            i += 2  # exact option with a value, including openssl's long single-dash ones
            continue
        if t.startswith("--"):
            flag, sep, _ = t.partition("=")
            if flag in ("--regexp", "--expression", "--file"):
                need_pattern = False
            if flag in _FILE_OPTIONS:
                if sep:
                    out.append(Value(args[i].masked.partition("=")[2], args[i].resolved))
                elif i + 1 < len(args):
                    out.append(args[i + 1])
                    i += 1
            elif flag in with_value and not sep:
                i += 1
            i += 1
            continue
        if t.startswith("-") and len(t) > 1:  # short options may be bundled: -qi KEY, -rf FILE
            for j, letter in enumerate(t[1:], start=1):
                reads_pattern = bool(pattern_flags) and letter in pattern_flags
                if not (reads_pattern or f"-{letter}" in with_value):
                    continue
                attached = j < len(t) - 1
                if reads_pattern:
                    need_pattern = False
                    if letter == "f":
                        if attached:
                            out.append(Value(args[i].masked[j + 1:], args[i].resolved))
                        elif i + 1 < len(args):
                            out.append(args[i + 1])
                if not attached:
                    i += 1
                break
            i += 1
            continue
        if need_pattern:
            need_pattern = False
        elif name == "dd":
            if t.startswith("if="):
                out.append(Value(args[i].masked[3:], args[i].resolved))
        else:
            out.append(args[i])
        i += 1
    if name in _SOURCES_ONLY and not any(a.text in ("-t", "--target-directory") for a in args):
        out = out[:-1]
    return out


def _tar_sources(args: list[Value]) -> list[Value]:
    """The files ``tar`` archives. Extracting or listing reads none of them."""
    clusters = [a.text[1:] for a in args if a.text.startswith("-") and not a.text.startswith("--")]
    if args and not args[0].text.startswith("-"):  # old style: tar xzf
        clusters.append(args[0].text)
        args = args[1:]
        bundled_file = "f" in clusters[-1]
    else:
        bundled_file = False
    words = {a.text for a in args}
    if not any(set("cru") & set(c) for c in clusters) and (any(set("xt") & set(c) for c in clusters) or words & {
            "--extract", "--get", "--list"}):
        return []
    out, base, i = [], "", 1 if bundled_file else 0
    while i < len(args):
        t = args[i].text
        if t in ("-C", "--directory") and i + 1 < len(args):
            base = args[i + 1].masked
            i += 2
        elif t.startswith("-"):
            i += 2 if t in ("--exclude", "-X", "-T") or re.fullmatch(r"-[A-Za-z]*f", t) else 1
        else:
            relative = base and not t.startswith(("/", "~"))
            out.append(Value(f"{base.rstrip('/')}/{args[i].masked}" if relative else args[i].masked, args[i].resolved))
            i += 1
    return out


def _recurses(inv: Invocation) -> bool:
    if inv.name in ("tar", "rg", "ag", "rsync", "ditto", "7z"):
        return True
    short = "".join(a.text[1:] for a in inv.args if a.text.startswith("-") and not a.text.startswith("--"))
    long = [a.text for a in inv.args if a.text.startswith("--")]
    if "--recursive" in long or "--archive" in long:
        return True
    return any(c in short for c in {"grep": "rR", "egrep": "rR", "fgrep": "rR", "cp": "rRa", "scp": "r", "zip": "r",
                                    "diff": "r"}.get(inv.name, ""))


def _existing(patterns: tuple[str, ...]) -> list[str]:
    import glob

    return [norm(m) for p in patterns for m in glob.glob(p, include_hidden=False)]


def secret_match(path: str, masked: str, rule: Rule, *, recursive: bool = False) -> bool:
    """Would reading ``path`` (normalised, absolute) expose a protected file?"""
    return any(_exposes(reached, masked, rule, recursive) for reached in dict.fromkeys((path, _followed(path))))


def _exposes(path: str, masked: str, rule: Rule, recursive: bool) -> bool:
    def excluded(p: str) -> bool:
        return any(fnmatchcase(p.rsplit("/", 1)[-1], e) for e in rule.exclude)

    if _has_glob(masked):
        if any(_glob_covers(path, found) and not excluded(found) for found in _existing(rule.paths)):
            return True
    elif not excluded(path) and any(_glob_covers(norm(p), path) for p in rule.paths):
        return True
    # copying or searching a secrets folder as a whole
    return recursive and any(_glob_covers(path, norm(d)) if _has_glob(masked) else _glob_covers(norm(d), path) for d in rule.dirs)


def _secret_read(inv: Invocation, rule: Rule, ctx: Context) -> str | None:
    reader = inv.name in _READERS
    candidates = _file_arguments(inv) if reader else []
    recursive = reader and (_recurses(inv) or inv.expanded)
    inputs = [] if inv.name == "wc" else inv.inputs  # counting bytes reveals nothing
    for value, deep in [*((v, recursive) for v in candidates), *((v, False) for v in inputs)]:
        if not value.resolved:
            continue
        for alternative in braces(value.masked):
            raw = Value(alternative, True).text
            path = absolute(raw, inv.cwd) if raw else None
            if path and secret_match(path, alternative, rule, recursive=deep):
                return f"'{raw}' holds a private credential"
    return None


# --------------------------------------------------------------------- vault decrypt

_SOPS_SAFE = {"encrypt", "updatekeys", "filestatus", "set", "unset", "rotate", "publish", "groups", "keyservice", "help",
              "-e", "--encrypt", "-r", "--rotate", "--set", "-h", "--help", "--version"}
_SOPS_READS = {"decrypt", "edit", "exec-env", "exec-file", "-d", "--decrypt"}


def _vault_decrypt(inv: Invocation, rule: Rule, ctx: Context) -> str | None:
    if inv.name != "sops":
        return None
    words = [a.text for a in inv.args]
    if not _SOPS_READS.intersection(words) and _SOPS_SAFE.intersection(words):
        return None
    for a in inv.args:
        if a.resolved and not a.text.startswith("-"):
            path = absolute(a.text.split(" ")[0], inv.cwd)
            if path and any(_glob_covers(norm(p), reached) for p in rule.paths for reached in (path, _followed(path))):
                return f"'{a.text}' is the credential vault"
    return None


_CHECKERS = {
    "recursive_delete": _recursive_delete,
    "force_push": _force_push,
    "secret_read": _secret_read,
    "vault_decrypt": _vault_decrypt,
}

__all__ = ["CHECKS", "Rule", "absolute", "decide", "norm", "secret_match"]
