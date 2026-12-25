"""Change one list of mappings in a YAML file and leave the rest of its text alone.

PyYAML drops comments and layout when it writes a document. ``projects.yaml`` is
edited both by people and by ``arei project``, so only the lines of entries that
changed are rewritten. The result is parsed again and compared with what was
asked for: text that cannot be edited this way is reported (``None``), never
guessed at.
"""

from __future__ import annotations

from typing import Any

import yaml

_WIDE = 10**6  # never fold a value over two lines


def _dump(value: Any, *, flow: bool = False) -> list[str]:
    text = yaml.safe_dump(value, sort_keys=False, allow_unicode=True, width=_WIDE, default_flow_style=flow)
    return text.removesuffix("...\n").splitlines()


def _inline(node: yaml.Node) -> bool:
    return isinstance(node, yaml.ScalarNode) or bool(node.flow_style)


def _end_line(node: yaml.Node) -> int:
    """The line after the last one ``node`` occupies. (A block's own end mark lies
    beyond the comments that follow it.)"""
    if _inline(node):
        return node.end_mark.line + (node.end_mark.column > 0)
    last = node.value[-1]
    return _end_line(last[1] if isinstance(last, tuple) else last)


def _changed_pairs(lines: list[str], node: yaml.MappingNode, old: dict, new: dict) -> list[tuple[int, int, list[str]]] | None:
    """Edits (first line, line after the last, replacement) that turn ``old`` into ``new``."""
    if set(old) - set(new):
        return None
    edits = []
    column = node.start_mark.column
    for key, value in node.value:
        name = key.value
        if old[name] == new[name]:
            continue
        start = key.start_mark.line
        prefix = lines[start][:column]  # "- " or "  - " before an entry's first key
        if _inline(value):
            last = lines[value.end_mark.line]
            body = [f"{name}: {_dump(new[name], flow=True)[0]}" + last[value.end_mark.column:].rstrip("\r\n")]  # keeps `# notes`
        else:
            body = _dump({name: new[name]})
        edits.append((start, _end_line(value), [prefix + body[0], *(" " * column + b for b in body[1:])]))
    added = {k: v for k, v in new.items() if k not in old}
    if added:
        end = _end_line(node)
        edits.append((end, end, [" " * column + b for b in _dump(added)]))
    return edits


def _entry(item: dict, prefix: str) -> list[str]:
    body = _dump(item)
    return [prefix + body[0], *(" " * len(prefix) + b for b in body[1:])]


def _edits(lines: list[str], pair: tuple[yaml.Node, yaml.Node], old: list[dict], new: list[dict], by: str) -> list | None:
    key, seq = pair
    head = lines[key.start_mark.line][:key.end_mark.column]
    if not isinstance(seq, yaml.SequenceNode) or (_inline(seq) and seq.value):
        return None
    if not seq.value:
        body = [line for item in new for line in _entry(item, "  - ")]
        return [(key.start_mark.line, _end_line(seq), [f"{head}:", *body])] if new else []
    if any(not isinstance(n, yaml.MappingNode) or n.flow_style for n in seq.value):
        return None
    edits: list = []
    wanted = {item[by]: item for item in new}
    for node, item in zip(seq.value, old, strict=True):
        if item[by] not in wanted:
            edits.append((node.start_mark.line, _end_line(node), []))
        elif wanted[item[by]] != item:
            changed = _changed_pairs(lines, node, item, wanted[item[by]])
            if changed is None:
                return None
            edits += changed
    known = {item[by] for item in old}
    first, end = seq.value[0], _end_line(seq)
    prefix = lines[first.start_mark.line][:first.start_mark.column]
    edits += [(end, end, _entry(item, prefix)) for item in new if item[by] not in known]
    if not new:
        edits.append((key.start_mark.line, key.start_mark.line + 1, [f"{head}: []"]))
    return edits


def update_list(text: str, key: str, new: list[dict], *, by: str = "id") -> str | None:
    """``text`` with the top-level list ``key`` replaced by ``new``; entries are matched
    by their ``by`` value. ``None`` if the text's layout does not allow it."""
    try:
        doc = yaml.safe_load(text)
        root = yaml.compose(text, Loader=yaml.SafeLoader)
        pair = next(p for p in root.value if p[0].value == key)
        lines = text.splitlines(keepends=True)
        if lines and not lines[-1].endswith(("\n", "\r")):
            lines[-1] += "\n"
        edits = _edits(lines, pair, doc[key] or [], new, by)
        if edits is None:
            return None
        newline = "\r\n" if "\r\n" in text else "\n"
        # From the end, so line numbers stay valid; texts inserted at one place keep their order.
        for _, (start, end, body) in sorted(enumerate(edits), key=lambda e: (*e[1][:2], e[0]), reverse=True):
            lines[start:end] = [line + newline for line in body]
        out = "".join(lines)
        return out if yaml.safe_load(out) == {**doc, key: new} else None
    except (yaml.YAMLError, StopIteration, AttributeError, KeyError, TypeError, ValueError, IndexError):
        return None


__all__ = ["update_list"]
