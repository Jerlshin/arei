"""Tolerant shell lexer for the accident guard.

It turns a command string into the simple commands a POSIX shell would run, so
that checks can tell *running* ``rm -rf ~`` from merely *mentioning* it in a
quoted string, a comment or a here-document. It never executes anything and
never raises on malformed input: an unterminated quote swallows the rest of the
line, exactly as much as a shell would refuse to run.

Deliberately not a full shell: no arithmetic, no word splitting of expanded
variables, no aliases or functions.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Callable
from dataclasses import dataclass, field

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ASSIGNMENT_PREFIX = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_META = " \t\r\n;&|<>()"
# Backslash keeps its escaping role before these even where paths use it (Windows).
_SPECIAL_AFTER_BACKSLASH = " \t\r\n\"'$`\\;&|<>()#*?[]{}~!"
_GLOB_CHARS = "*?[]{},"
_MAX_DEPTH = 12
_MAX_VALUE = 8192


@dataclass(frozen=True)
class Part:
    kind: str  # lit | var | sub | tilde
    text: str = ""
    quoted: bool = False
    default: str | None = None  # ${VAR:-default} or ${VAR-default}
    or_empty: bool = False  # the `:-` form also replaces an empty value


@dataclass
class Word:
    parts: list[Part] = field(default_factory=list)

    @property
    def raw_literal(self) -> str:
        return "".join(p.text for p in self.parts if p.kind == "lit")


@dataclass
class Command:
    scope: tuple[int, ...]
    words: list[Word] = field(default_factory=list)
    redirects: list[tuple[str, Word]] = field(default_factory=list)
    stdin_data: list[str] = field(default_factory=list)  # here-documents and here-strings
    piped_from: Command | None = None

    @property
    def empty(self) -> bool:
        return not (self.words or self.redirects or self.stdin_data)


class _Lexer:
    def __init__(self, text: str, windows: bool, out: list[Command], ids, depth: int = 0):
        self.s, self.n = text, len(text)
        self.windows = windows
        self.out = out
        self.ids = ids
        self.depth = depth
        self.heredocs: list[tuple[str, bool, bool, Command]] = []  # bodies still to come

    # ------------------------------------------------------------ statements
    def script(self, i: int, scope: tuple[int, ...], closer: str | None) -> int:
        cmd = Command(scope)
        subshells: list[tuple[int, ...]] = []
        functions: list[tuple[int, tuple[int, ...]]] = []  # (brace depth, scope to restore)
        cases, pattern, braces_open, defining = 0, False, 0, False
        s, n = self.s, self.n

        def end(piped: bool = False) -> None:
            nonlocal cmd
            prev = cmd
            if not cmd.empty:
                self.out.append(cmd)
            cmd = Command(scope)
            if piped and not prev.empty:
                cmd.piped_from = prev

        while i < n:
            c = s[i]
            if pattern:
                i, cases, pattern = self._case_pattern(i, scope, cases)
            elif cases and s.startswith((";;", ";&"), i):
                end()
                i += 3 if s.startswith(";;&", i) else 2
                pattern = True
            elif c in " \t\r":
                i += 1
            elif s.startswith("\\\n", i):
                i += 2
            elif c == "#":
                j = s.find("\n", i)
                i = n if j < 0 else j
            elif c == "\n":
                i += 1
                if self.heredocs:
                    pending, self.heredocs = self.heredocs, []
                    i = self._heredoc_bodies(i, pending)
                if not cmd.empty:  # a newline after `|` continues the pipeline
                    end()
            elif closer and c == closer and not subshells:
                end()
                return i + 1
            elif s.startswith("((", i) and (j := self._arithmetic_end(i + 2)) is not None:
                i = j
            elif c == "(" and len(cmd.words) in (1, 2) and (empty := re.compile(r"\(\s*\)").match(s, i)):
                cmd = Command(scope)  # `name()`: a definition, not a command
                defining = True
                i = empty.end()
            elif c == "(":
                end()
                subshells.append(scope)
                scope = (*scope, next(self.ids))
                cmd = Command(scope)
                i += 1
            elif c == ")":
                end()
                if subshells:
                    scope = subshells.pop()
                    cmd = Command(scope)
                i += 1
            elif s.startswith("&>", i):
                i = self._redirect(i, "&>>" if s.startswith("&>>", i) else "&>", cmd, scope)
            elif c in ";&|":
                two = s[i:i + 2]
                if two in ("&&", "||", ";;"):
                    end()
                    i += 2
                elif c == "|":
                    end(piped=True)
                    i += 2 if two == "|&" else 1
                else:
                    end()
                    i += 1
            else:
                m = re.compile(r"\d*(<<<|<<-|<<|<>|<&|>>|>&|>\||<|>)").match(s, i)
                if m and not s.startswith(("<(", ">("), m.start(1)):
                    i = self._redirect(m.start(1), m.group(1), cmd, scope)
                else:
                    word, i = self.word(i, scope)
                    cmd.words.append(word)
                    bare = "" if any(x.quoted or x.kind != "lit" for x in word.parts) else word.raw_literal
                    head = next((x.raw_literal for x in cmd.words if x.raw_literal not in ("then", "do", "else", "{", "!")), "")
                    if bare == "in" and head == "case" and len(cmd.words) >= 3:
                        end()
                        cases, pattern = cases + 1, True
                    elif bare == "esac" and cases and len(cmd.words) == 1:
                        cases -= 1
                    elif bare == "{" and (len(cmd.words) == 1 or head == "function"):
                        braces_open += 1
                        if defining or head == "function":
                            functions.append((braces_open, scope))
                            defining = False
                            scope = (*scope, next(self.ids))  # a body's `cd` does not affect what follows
                            cmd = Command(scope)
                    elif bare == "}" and len(cmd.words) == 1:
                        if functions and functions[-1][0] == braces_open:
                            _, scope = functions.pop()
                            cmd = Command(scope)
                        braces_open -= 1
        if closer is None and self.heredocs:
            self._heredoc_bodies(i, self.heredocs)
        end()
        return i

    def _case_pattern(self, i: int, scope: tuple[int, ...], cases: int) -> tuple[int, int, bool]:
        """One step through ``pattern | pattern)``. Returns (index, open cases, still in a pattern)."""
        s = self.s
        if s[i] in " \t\r\n|(":
            return i + 1, cases, True
        if s[i] == "#":
            j = s.find("\n", i)
            return (self.n if j < 0 else j), cases, True
        if s[i] == ")":
            return i + 1, cases, False
        if re.compile(r"esac(?=[\s;&|)<>]|$)").match(s, i):
            return i + 4, cases - 1, False
        _, i = self.word(i, scope)
        return i, cases, True

    def _redirect(self, i: int, op: str, cmd: Command, scope: tuple[int, ...]) -> int:
        i += len(op)
        while i < self.n and self.s[i] in " \t":
            i += 1
        word, i = self.word(i, scope)
        if op in ("<<", "<<-"):
            quoted = any(p.quoted for p in word.parts)
            self.heredocs.append((word.raw_literal, op == "<<-", quoted, cmd))
        elif op == "<<<":
            cmd.stdin_data.append(word.raw_literal)
        else:
            cmd.redirects.append((op, word))
        return i

    def _heredoc_bodies(self, i: int, heredocs: list) -> int:
        for delim, strip_tabs, quoted, cmd in heredocs:
            body: list[str] = []
            while i < self.n:
                j = self.s.find("\n", i)
                line = self.s[i:] if j < 0 else self.s[i:j]
                i = self.n if j < 0 else j + 1
                if (line.lstrip("\t") if strip_tabs else line) == delim:
                    break
                body.append(line)
            text = "\n".join(body)
            cmd.stdin_data.append(text)
            if not quoted:  # substitutions in an unquoted here-document do run
                self._substitutions_in(text, cmd.scope)
        return i

    def _substitutions_in(self, text: str, scope: tuple[int, ...]) -> None:
        if self.depth >= _MAX_DEPTH:
            return
        sub = _Lexer(text, self.windows, self.out, self.ids, self.depth + 1)
        i = 0
        while i < sub.n:
            if text[i] == "\\":
                i += 2
            elif text.startswith("$(", i) and not text.startswith("$((", i):
                i = sub.script(i + 2, (*scope, next(self.ids)), ")")
            elif text[i] == "`":
                i = sub._backtick(i, scope)
            else:
                i += 1

    def _backtick(self, i: int, scope: tuple[int, ...]) -> int:
        j, buf = i + 1, []
        while j < self.n and self.s[j] != "`":
            if self.s[j] == "\\" and j + 1 < self.n and self.s[j + 1] in "`\\$":
                j += 1
            buf.append(self.s[j])
            j += 1
        if self.depth < _MAX_DEPTH:
            _Lexer("".join(buf), self.windows, self.out, self.ids, self.depth + 1).script(0, (*scope, next(self.ids)), None)
        return j + 1

    # ----------------------------------------------------------------- words
    def word(self, i: int, scope: tuple[int, ...]) -> tuple[Word, int]:
        s, n = self.s, self.n
        w = Word()
        buf: list[str] = []
        buf_quoted = False

        def flush() -> None:
            if buf:
                w.parts.append(Part("lit", "".join(buf), buf_quoted))
                buf.clear()

        def add(text: str, quoted: bool) -> None:
            nonlocal buf_quoted
            if buf and buf_quoted != quoted:
                flush()
            buf_quoted = quoted
            buf.append(text)

        start = i
        while i < n:
            c = s[i]
            if s.startswith(("<(", ">("), i):  # process substitution
                flush()
                i = self._sub(i + 2, scope, w, quoted=False)
            elif c == "(" and buf and buf[-1].endswith("="):  # array assignment
                flush()
                i = self._array(i + 1, scope)
                w.parts.append(Part("sub"))  # its value is not tracked
            elif c in _META:
                break
            elif c == "'":
                j = s.find("'", i + 1)
                j = n if j < 0 else j
                flush()
                w.parts.append(Part("lit", s[i + 1:j], True))
                i = j + 1
            elif s.startswith("$'", i):
                j = i + 2
                out = []
                while j < n and s[j] != "'":
                    if s[j] == "\\" and j + 1 < n:
                        out.append({"n": "\n", "t": "\t", "r": "\r"}.get(s[j + 1], s[j + 1]))
                        j += 2
                    else:
                        out.append(s[j])
                        j += 1
                flush()
                w.parts.append(Part("lit", "".join(out), True))
                i = j + 1
            elif c == '"':
                flush()
                i = self._double_quoted(i + 1, scope, w)
            elif c == "\\":
                nxt = s[i + 1:i + 2]
                if nxt == "\n":
                    i += 2
                elif self.windows and (not nxt or nxt not in _SPECIAL_AFTER_BACKSLASH):
                    add("\\", False)
                    i += 1
                else:
                    add(nxt, True)
                    i += 2
            elif c == "$" or c == "`":
                flush()
                i = self._dollar_or_backtick(i, scope, w, quoted=False)
            elif c == "~" and (i == start or _ASSIGNMENT_PREFIX.fullmatch(s, start, i)) and (i + 1 >= n or s[i + 1] in _META + "/" or (self.windows and s[i + 1] == "\\")):
                flush()
                w.parts.append(Part("tilde"))
                i += 1
            else:
                add(c, False)
                i += 1
        flush()
        if i == start and i < n:  # never loop on a stray metacharacter
            i += 1
        return w, i

    def _array(self, i: int, scope: tuple[int, ...]) -> int:
        """Skip ``( ... )`` of ``name=(...)``; quotes and substitutions count."""
        s, n = self.s, self.n
        while i < n and s[i] != ")":
            if s[i] in " \t\r\n":
                i += 1
            elif s[i] == "#":
                j = s.find("\n", i)
                i = n if j < 0 else j
            else:
                _, i = self.word(i, scope)
        return i + 1

    def _arithmetic_end(self, i: int) -> int | None:
        """``i`` is just past ``((``. The index after the closing ``))``, or None
        when this is really two nested subshells."""
        depth = 2
        for j in range(i, self.n):
            depth += {"(": 1, ")": -1}.get(self.s[j], 0)
            if depth == 1:
                return j + 2 if self.s[j + 1:j + 2] == ")" else None
        return None

    def _double_quoted(self, i: int, scope: tuple[int, ...], w: Word) -> int:
        s, n = self.s, self.n
        buf: list[str] = []

        def flush() -> None:
            w.parts.append(Part("lit", "".join(buf), True))
            buf.clear()

        while i < n and s[i] != '"':
            c = s[i]
            if c == "\\" and i + 1 < n and s[i + 1] in '"$`\\\n':
                if s[i + 1] != "\n":
                    buf.append(s[i + 1])
                i += 2
            elif c == "$" or c == "`":
                flush()
                i = self._dollar_or_backtick(i, scope, w, quoted=True)
            else:
                buf.append(c)
                i += 1
        flush()
        return i + 1

    def _dollar_or_backtick(self, i: int, scope: tuple[int, ...], w: Word, *, quoted: bool) -> int:
        s, n = self.s, self.n
        if s[i] == "`":
            j = s.find("`", i + 1)
            w.parts.append(Part("sub", s[i + 1:n if j < 0 else j], quoted))
            return self._backtick(i, scope)
        if s.startswith("$((", i):
            depth, j = 2, i + 3
            while j < n and depth:
                depth += {"(": 1, ")": -1}.get(s[j], 0)
                j += 1
            w.parts.append(Part("sub", "", quoted))
            return j
        if s.startswith("$(", i):
            return self._sub(i + 2, scope, w, quoted=quoted)
        if s.startswith("${", i):
            j, depth = i + 2, 1
            while j < n and depth:
                depth += {"{": 1, "}": -1}.get(s[j], 0)
                j += 1
            inner = s[i + 2:j - 1]
            if "$(" in inner or "`" in inner:
                self._substitutions_in(inner, scope)
            m = _NAME.match(inner)
            plain = m and (m.end() == len(inner) or inner[m.end():].startswith((":-", "-", ":?", "?")))
            op = re.match(r":?-", inner[m.end():]) if plain else None
            default = inner[m.end() + op.end():] if op else None
            w.parts.append(Part("var", m.group(0), quoted, default, bool(op and op.group(0) == ":-")) if plain
                           else Part("sub", "", quoted))
            return j
        if s[i + 1:i + 5].lower() == "env:" and (m := _NAME.match(s, i + 5)):
            w.parts.append(Part("var", "env:" + m.group(0).upper(), quoted))
            return m.end()
        if m := _NAME.match(s, i + 1):
            w.parts.append(Part("var", m.group(0), quoted))
            return m.end()
        if i + 1 < n and s[i + 1] in "0123456789@*#?!$-":
            w.parts.append(Part("sub", "", quoted))
            return i + 2
        w.parts.append(Part("lit", "$", quoted))
        return i + 1

    def _sub(self, i: int, scope: tuple[int, ...], w: Word, *, quoted: bool) -> int:
        if self.depth >= _MAX_DEPTH:
            w.parts.append(Part("sub", "", quoted))
            return self.n
        self.depth += 1
        try:
            end = self.script(i, (*scope, next(self.ids)), ")")
        finally:
            self.depth -= 1
        w.parts.append(Part("sub", self.s[i:end - 1], quoted))
        return end


def parse(text: str, *, windows: bool = False, first_id: int = 1) -> list[Command]:
    """Simple commands in the order they would start. ``scope`` identifies subshells."""
    out: list[Command] = []
    _Lexer(text, windows, out, itertools.count(first_id)).script(0, (), None)
    return out


# --------------------------------------------------------------------------- expansion

_MASK = {c: chr(0xE000 + i) for i, c in enumerate(_GLOB_CHARS)}
_UNMASK = {v: k for k, v in _MASK.items()}


@dataclass(frozen=True)
class Value:
    masked: str  # quoted glob characters are replaced so they stay literal
    resolved: bool  # False if part of the word is only known at run time

    @property
    def text(self) -> str:
        return "".join(_UNMASK.get(c, c) for c in self.masked)


def expand(word: Word, variables: dict[str, str | None], home: str,
           substitute: Callable[[str], str | None] | None = None) -> Value:
    """Expand ``~``, the variables we know and the substitutions ``substitute``
    can answer. Anything else marks the value unresolved."""
    out: list[str] = []
    resolved = True
    size = 0
    for p in word.parts:
        piece: str | None = None
        if p.kind == "tilde":
            piece = variables.get("HOME", home)
        elif p.kind == "lit":
            piece = "".join(_MASK.get(c, c) for c in p.text) if p.quoted else p.text
        elif p.kind == "var":
            piece = variables.get(p.text)
            if p.default is not None and p.text in variables and piece == "" and p.or_empty:
                piece = None if set("$`") & set(p.default) else p.default
        elif substitute:
            piece = substitute(p.text)
        if piece is None or size + len(piece) > _MAX_VALUE:
            piece = "$" + (p.text if p.kind == "var" else "(...)")
            resolved = False
        size += len(piece)
        out.append(piece)
    return Value("".join(out), resolved)


def braces(masked: str, limit: int = 64) -> list[str]:
    """Unquoted ``{a,b}`` expansion (nesting allowed, ranges are left alone)."""
    if masked.count("{") > 16:  # no real command; do not recurse through it
        return [masked]
    depth, start, commas = 0, -1, []
    for i, c in enumerate(masked):
        if c == "{":
            if depth == 0:
                start, commas = i, []
            depth += 1
        elif c == "}" and depth:
            depth -= 1
            if depth == 0 and commas:
                head, tail = masked[:start], masked[i + 1:]
                edges = [start, *commas, i]
                out: list[str] = []
                for a, b in itertools.pairwise(edges):
                    out.extend(braces(head + masked[a + 1:b] + tail, limit))
                    if len(out) >= limit:
                        break
                return out[:limit]
        elif c == "," and depth == 1:
            commas.append(i)
    return [masked]


__all__ = ["Command", "Part", "Value", "Word", "braces", "expand", "parse"]
