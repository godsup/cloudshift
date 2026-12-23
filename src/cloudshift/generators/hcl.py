"""A tiny HCL writer: just enough to emit Terraform resources, variables and provider blocks.

Plain Python values become HCL literals. Use `Raw` for expressions such as references
(`stackit_network.a.network_id`) and `Heredoc` for multi-line strings.
"""

from __future__ import annotations

import re
from typing import Any

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
INDENT = "  "


class Raw:
    """A verbatim HCL expression (a reference, a function call, a value with a comment)."""

    def __init__(self, text: str):
        self.text = text


class Heredoc:
    """A multi-line string written as a heredoc, with template sequences escaped."""

    def __init__(self, text: str):
        self.text = text


def escape_template(text: str) -> str:
    """Stop Terraform treating `${` and `%{` in literal text as interpolation."""
    return text.replace("${", "$${").replace("%{", "%%{")


def quote(text: str) -> str:
    s = text.replace("\\", "\\\\").replace('"', '\\"')
    s = s.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return f'"{escape_template(s)}"'


def _key(k: str) -> str:
    return k if _IDENT.match(k) else quote(k)


def _heredoc(h: Heredoc) -> str:
    delimiter = "EOT"
    lines = escape_template(h.text).split("\n")
    if lines and lines[-1] == "":
        lines.pop()                     # the heredoc's own final newline stands in for it
    while delimiter in lines:
        delimiter += "_"
    # Plain <<, not <<-: the "-" form would strip the text's own common indentation.
    return f"<<{delimiter}\n" + "\n".join(lines) + f"\n{delimiter}"


def render_value(value: Any, level: int = 0) -> str:
    if isinstance(value, Raw):
        return value.text
    if isinstance(value, Heredoc):
        return _heredoc(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return quote(value)
    if isinstance(value, (list, tuple)):
        items = [render_value(v, level + 1) for v in value]
        inline = "[" + ", ".join(items) + "]"
        if len(inline) <= 80 and "\n" not in inline:
            return inline
        pad = INDENT * (level + 1)
        return "[\n" + "".join(f"{pad}{i},\n" for i in items) + INDENT * level + "]"
    if isinstance(value, dict):
        if not value:
            return "{}"
        return "{\n" + render_attrs(value, level + 1) + INDENT * level + "}"
    raise TypeError(f"cannot render {type(value).__name__} as HCL")


def render_attrs(body: dict[str, Any], level: int = 1) -> str:
    """One `key = value` line per attribute; runs of single-line values get aligned `=` signs."""
    pad = INDENT * level
    items = [(_key(k), render_value(v, level)) for k, v in body.items() if v is not None]
    out: list[str] = []
    i = 0
    while i < len(items):
        j = i
        while j < len(items) and "\n" not in items[j][1]:
            j += 1
        if j == i:                       # a multi-line value stands on its own
            key, text = items[i]
            out.append(f"{pad}{key} = {text}\n")
            i += 1
            continue
        width = max(len(key) for key, _ in items[i:j])
        out.extend(f"{pad}{key:<{width}} = {text}\n" for key, text in items[i:j])
        i = j
    return "".join(out)


def block(kind: str, labels: list[str], body: dict[str, Any], comment: str | None = None) -> str:
    head = " ".join([kind, *(quote(label) for label in labels)])
    text = f"{head} {{\n{render_attrs(body)}}}\n"
    if comment:
        text = "".join(f"# {line}\n" if line else "#\n" for line in comment.splitlines()) + text
    return text


def resource(rtype: str, label: str, body: dict[str, Any], comment: str | None = None) -> str:
    return block("resource", [rtype, label], body, comment)


def comment_block(text: str) -> str:
    return "".join(f"# {line}\n" if line else "#\n" for line in text.splitlines())
