"""Parser-aware native document adapters.

Each adapter parses a native file, gets/puts/deletes one *entry* addressed by
a locator tuple, and serialises the result. Everything outside the addressed
entries is carried through untouched: JSON key order is preserved and TOML is
edited with ``tomlkit`` so comments, formatting and unrelated tables survive
byte-for-byte.

Locator segments are dictionary keys, except a segment of the form
``@hook:<name>`` which selects the element of a hook-group list whose
``hooks[].command`` runs the executable ``<name>`` (see :func:`arei.paths.runs_executable`).
Users may add handlers of their own to that group: those, and the matcher they
share, are never changed or removed.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import tomlkit
from tomlkit.exceptions import TOMLKitError

from .errors import ValidationError
from .fsutil import json_bytes
from .paths import contract_str, runs_executable

Locator = tuple[str, ...]


def loc_key(loc: Locator) -> str:
    return json.dumps(list(loc), ensure_ascii=False)


def loc_from_key(key: str) -> Locator:
    return tuple(json.loads(key))


class Adapter:
    kind = "abstract"

    def parse(self, data: bytes | None, path: Path) -> Any:  # pragma: no cover
        raise NotImplementedError

    def read(self, data: bytes | None, path: Path) -> Any:
        """The document as plain data, for looking things up. Use ``parse`` to edit it."""
        return self.plain(self.parse(data, path))

    def dump(self, doc: Any) -> bytes:  # pragma: no cover
        raise NotImplementedError

    def plain(self, doc: Any) -> Any:
        return doc

    def get(self, doc: Any, loc: Locator) -> Any | None:  # pragma: no cover
        raise NotImplementedError

    def put(self, doc: Any, loc: Locator, value: Any) -> None:  # pragma: no cover
        raise NotImplementedError

    def delete(self, doc: Any, loc: Locator) -> None:  # pragma: no cover
        raise NotImplementedError

    def validate_bytes(self, data: bytes, path: Path) -> Any:
        """Re-parse rendered output; raises ValidationError if invalid."""
        return self.plain(self.parse(data, path))


# --------------------------------------------------------------------------- JSON


def _runs(handler: Any, name: str) -> bool:
    return isinstance(handler, dict) and runs_executable(str(handler.get("command", "")), name)


def _handlers(group: Any) -> list:
    handlers = group.get("hooks") if isinstance(group, dict) else None
    return handlers if isinstance(handlers, list) else []


def _hook_index(lst: list, name: str) -> int | None:
    return next((i for i, group in enumerate(lst) if any(_runs(h, name) for h in _handlers(group))), None)


def _replace_hook(group: dict, value: dict, name: str) -> dict:
    """``value`` in place of ``group``, except that a group shared with other handlers
    only has the handlers that run ``name`` replaced."""
    if all(_runs(h, name) for h in _handlers(group)):
        return copy.deepcopy(value)
    first = next(i for i, h in enumerate(group["hooks"]) if _runs(h, name))
    handlers = [h for h in group["hooks"] if not _runs(h, name)]
    handlers[first:first] = copy.deepcopy([h for h in _handlers(value) if _runs(h, name)])
    return {**group, "hooks": handlers}


def remove_hook(groups: list, name: str) -> None:
    """Remove the handlers that run ``name``, and the groups this leaves empty."""
    out = []
    for group in groups:
        kept = [h for h in _handlers(group) if not _runs(h, name)]
        if len(kept) == len(_handlers(group)):
            out.append(group)
        elif kept:
            out.append({**group, "hooks": kept})
    groups[:] = out


class JsonAdapter(Adapter):
    kind = "json"

    def parse(self, data: bytes | None, path: Path) -> Any:
        if data is None or not data.strip():
            return {}
        try:
            doc = json.loads(data.decode("utf-8-sig"))
        except UnicodeDecodeError:
            raise ValidationError(f"{contract_str(str(path))}: not valid UTF-8") from None
        except json.JSONDecodeError as exc:
            raise ValidationError(f"{contract_str(str(path))}: invalid JSON at line {exc.lineno} column {exc.colno}") from None
        if not isinstance(doc, dict):
            raise ValidationError(f"{contract_str(str(path))}: top level is not a JSON object")
        return doc

    def dump(self, doc: Any) -> bytes:
        return json_bytes(doc, indent=2) + b"\n"

    def _walk(self, doc: Any, loc: Locator, create: bool) -> tuple[Any, str | None]:
        """Return (container, final_segment). Container is a dict or list."""
        node = doc
        for i, seg in enumerate(loc[:-1]):
            if seg.startswith("@hook:"):
                raise ValidationError("hook selector must be the last locator segment")
            if not isinstance(node, dict):
                raise ValidationError(f"unexpected native structure at {'.'.join(loc)}")
            if seg not in node or node[seg] is None:
                if not create:
                    return None, None
                node[seg] = [] if loc[i + 1].startswith("@hook:") else {}
            node = node[seg]
        return node, loc[-1]

    def get(self, doc: Any, loc: Locator) -> Any | None:
        node, last = self._walk(doc, loc, create=False)
        if node is None:
            return None
        if last.startswith("@hook:"):
            if not isinstance(node, list):
                return None
            i = _hook_index(node, last[6:])
            return copy.deepcopy(node[i]) if i is not None else None
        if not isinstance(node, dict):
            return None
        v = node.get(last)
        return copy.deepcopy(v) if v is not None else None

    def put(self, doc: Any, loc: Locator, value: Any) -> None:
        node, last = self._walk(doc, loc, create=True)
        if last.startswith("@hook:"):
            if not isinstance(node, list):
                raise ValidationError(f"unexpected native structure at {'.'.join(loc[:-1])}")
            i = _hook_index(node, last[6:])
            if i is None:
                node.insert(0, copy.deepcopy(value))
            else:
                node[i] = _replace_hook(node[i], value, last[6:])
            return
        if not isinstance(node, dict):
            raise ValidationError(f"unexpected native structure at {'.'.join(loc)}")
        node[last] = copy.deepcopy(value)

    def delete(self, doc: Any, loc: Locator) -> None:
        node, last = self._walk(doc, loc, create=False)
        if node is None:
            return
        if last.startswith("@hook:"):
            if isinstance(node, list):
                remove_hook(node, last[6:])
        elif isinstance(node, dict):
            node.pop(last, None)
        self._prune(doc, loc)

    @staticmethod
    def _prune(doc: Any, loc: Locator) -> None:
        """Drop containers on the locator path that the deletion left empty.
        The top-level key itself is kept: clients may expect it to exist."""
        chain = []
        node = doc
        for seg in loc[:-1]:
            if not isinstance(node, dict) or seg not in node:
                break
            chain.append((node, seg))
            node = node[seg]
        for parent, seg in reversed(chain[1:]):
            child = parent.get(seg)
            if isinstance(child, (dict, list)) and not child:
                del parent[seg]
            else:
                break


# --------------------------------------------------------------------------- TOML


def _to_toml(value: Any) -> Any:
    if isinstance(value, dict):
        t = tomlkit.table()
        for k, v in value.items():
            if not isinstance(v, dict):
                t[k] = _to_toml(v)
        for k, v in value.items():
            if isinstance(v, dict):
                t[k] = _to_toml(v)
        return t
    return value


class TomlAdapter(Adapter):
    kind = "toml"

    def parse(self, data: bytes | None, path: Path) -> Any:
        try:
            text = "" if data is None else data.decode("utf-8-sig", errors="strict")
            return tomlkit.parse(text)
        except TOMLKitError as exc:
            line = getattr(exc, "line", None)
            where = f" at line {line}" if line else ""
            raise ValidationError(f"{contract_str(str(path))}: invalid TOML{where}") from None
        except UnicodeDecodeError:  # pragma: no cover
            raise ValidationError(f"{contract_str(str(path))}: not valid UTF-8") from None

    def read(self, data: bytes | None, path: Path) -> Any:
        """``tomllib`` is some twenty times faster than the parser that keeps formatting."""
        import tomllib

        try:
            return tomllib.loads("" if data is None else data.decode("utf-8-sig"))
        except tomllib.TOMLDecodeError as exc:
            line = re.search(r"at line (\d+)", str(exc))
            raise ValidationError(f"{contract_str(str(path))}: invalid TOML" + (f" at line {line[1]}" if line else "")) from None
        except UnicodeDecodeError:
            raise ValidationError(f"{contract_str(str(path))}: not valid UTF-8") from None

    def dump(self, doc: Any) -> bytes:
        return tomlkit.dumps(doc).encode("utf-8")

    def plain(self, doc: Any) -> Any:
        return doc.unwrap()

    def validate_bytes(self, data: bytes, path: Path) -> Any:
        import tomllib

        try:
            return tomllib.loads(data.decode("utf-8-sig"))
        except tomllib.TOMLDecodeError as exc:
            raise ValidationError(f"{contract_str(str(path))}: rendered TOML does not parse ({exc})") from None

    def _container(self, doc: Any, loc: Locator, create: bool) -> Any | None:
        node = doc
        for seg in loc[:-1]:
            if seg not in node:
                if not create:
                    return None
                node[seg] = tomlkit.table(is_super_table=True)
            node = node[seg]
        return node

    def get(self, doc: Any, loc: Locator) -> Any | None:
        node = self._container(doc, loc, create=False)
        if node is None or loc[-1] not in node:
            return None
        v = node[loc[-1]]
        return v.unwrap() if hasattr(v, "unwrap") else copy.deepcopy(v)

    def put(self, doc: Any, loc: Locator, value: Any) -> None:
        node = self._container(doc, loc, create=True)
        name = loc[-1]
        if name in node and isinstance(value, dict) and hasattr(node[name], "unwrap"):
            tbl = node[name]
            cur = tbl.unwrap()
            for k in [k for k in cur if k not in value]:
                del tbl[k]
            for k, v in value.items():
                if cur.get(k) != v:
                    if k in tbl:
                        del tbl[k]
                    tbl[k] = _to_toml(v)
            return
        if name in node:
            del node[name]
        item = _to_toml(value)
        if isinstance(item, tomlkit.items.Table):
            item.add(tomlkit.nl())  # keep a blank line between tables
        node[name] = item

    def delete(self, doc: Any, loc: Locator) -> None:
        node = self._container(doc, loc, create=False)
        if node is not None and loc[-1] in node:
            del node[loc[-1]]


# --------------------------------------------------------------------------- text block

BLOCK_BEGIN = "# >>> arei managed block (edit via `arei`, not by hand) >>>"
BLOCK_END = "# <<< arei managed block <<<"


class TextBlockAdapter(Adapter):
    """A single managed block of lines inside an otherwise user-owned text file."""

    kind = "text-block"

    def parse(self, data: bytes | None, path: Path) -> Any:
        return [] if data is None else data.decode("utf-8-sig", errors="replace").splitlines()

    def dump(self, doc: Any) -> bytes:
        return ("\n".join(doc) + "\n").encode("utf-8") if doc else b""

    def _bounds(self, lines: list[str]) -> tuple[int, int] | None:
        try:
            b = lines.index(BLOCK_BEGIN)
            e = lines.index(BLOCK_END, b)
            return b, e
        except ValueError:
            return None

    def get(self, doc: Any, loc: Locator) -> Any | None:
        bounds = self._bounds(doc)
        return list(doc[bounds[0] + 1 : bounds[1]]) if bounds else None

    def put(self, doc: Any, loc: Locator, value: Any) -> None:
        bounds = self._bounds(doc)
        block = [BLOCK_BEGIN, *value, BLOCK_END]
        if bounds:
            doc[bounds[0] : bounds[1] + 1] = block
        else:
            if doc and doc[-1].strip():
                doc.append("")
            doc.extend(block)

    def delete(self, doc: Any, loc: Locator) -> None:
        bounds = self._bounds(doc)
        if bounds:
            del doc[bounds[0] : bounds[1] + 1]
            while doc and not doc[-1].strip():
                doc.pop()

    def validate_bytes(self, data: bytes, path: Path) -> Any:
        return data.decode("utf-8-sig", errors="replace").splitlines()


ADAPTERS: dict[str, Adapter] = {"json": JsonAdapter(), "toml": TomlAdapter(), "text-block": TextBlockAdapter()}


def adapter_for(kind: str) -> Adapter:
    return ADAPTERS[kind]
