"""Editing one list in a YAML file while the rest of its text stays put."""

from __future__ import annotations

import copy

import pytest
import yaml

from arei.yamledit import update_list

TEXT = """# header
version: 1   # v1

items:            # list
  # first
  - id: a         # note a
    path: /a
    tags: [x, "y"]   # flow

  - path: "/b c"
    id: b
    tags:
      - x  # why
      - z
# footer
other: {k: 1}
"""


def items(text=TEXT):
    return yaml.safe_load(text)["items"]


def changed(fn, text=TEXT):
    new = items(text)
    out = fn(new)
    return out if isinstance(out, list) else new


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("fn", [
    lambda i: i[0]["tags"].append("z"),
    lambda i: i[1]["tags"].remove("x"),
    lambda i: i[1].update(mode="all"),
    lambda i: i.append({"id": "c", "path": "/c", "tags": ["x"]}),
    lambda i: i.extend([{"id": "c", "path": "C:\\c", "tags": []}, {"id": "d", "path": "/d", "tags": ["#x", "a: b"]}]),
    lambda i: i.pop(0) and None,
    lambda i: i.pop() and None,
    lambda i: [],
    lambda i: [{"id": "n", "path": "/n", "tags": ["x"]}],
])
def test_edits_are_exact_and_leave_the_rest_alone(fn, newline):
    text = TEXT.replace("\n", newline)
    new = changed(fn, text)
    out = update_list(text, "items", new)
    assert out is not None and yaml.safe_load(out) == {**yaml.safe_load(text), "items": new}
    for kept in ("# header", "version: 1   # v1", "  # first", "# footer", "other: {k: 1}"):
        assert kept in out.split(newline)


def test_no_change_returns_the_same_text():
    assert update_list(TEXT, "items", items()) == TEXT


def test_an_empty_list_is_filled_in_place():
    out = update_list("# top\nitems: []\n# example\n", "items", [{"id": "a", "tags": ["x"]}])
    assert out == "# top\nitems:\n  - id: a\n    tags:\n    - x\n# example\n"


def test_a_missing_final_newline_does_not_join_lines():
    out = update_list("items:\n- id: a\n  tags: [x]", "items", [{"id": "a", "tags": ["x"]}, {"id": "b", "tags": []}])
    assert yaml.safe_load(out)["items"][1] == {"id": "b", "tags": []}


@pytest.mark.parametrize("text", ["items: [{id: a}]\n", "[1, 2]\n", "other: 1\n", "items: x\n", "a: [\n", "", "items:\n- 1\n- 2\n"])
def test_layouts_it_cannot_edit_are_refused(text):
    assert update_list(text, "items", [{"id": "b"}]) is None


def test_removing_a_key_is_refused():
    new = copy.deepcopy(items())
    del new[0]["tags"]
    assert update_list(TEXT, "items", new) is None
