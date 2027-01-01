"""Language front ends: turn source code into a flat list of calls with literal arguments."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from functools import cache
from typing import Any

import tree_sitter_c
import tree_sitter_go
import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_python
from tree_sitter import Language, Node, Parser

MAX_DEPTH = 2000


class Lang(StrEnum):
    PYTHON = "python"
    JAVA = "java"
    GO = "go"
    C = "c"
    JAVASCRIPT = "javascript"


EXTENSIONS: dict[str, Lang] = {
    ".py": Lang.PYTHON,
    ".pyw": Lang.PYTHON,
    ".java": Lang.JAVA,
    ".go": Lang.GO,
    ".c": Lang.C,
    ".h": Lang.C,
    ".js": Lang.JAVASCRIPT,
    ".mjs": Lang.JAVASCRIPT,
    ".cjs": Lang.JAVASCRIPT,
    ".jsx": Lang.JAVASCRIPT,
}

_GRAMMARS: dict[Lang, Any] = {
    Lang.PYTHON: tree_sitter_python,
    Lang.JAVA: tree_sitter_java,
    Lang.GO: tree_sitter_go,
    Lang.C: tree_sitter_c,
    Lang.JAVASCRIPT: tree_sitter_javascript,
}

_CALL_TYPES: dict[Lang, set[str]] = {
    Lang.PYTHON: {"call"},
    Lang.JAVA: {"method_invocation", "object_creation_expression"},
    Lang.GO: {"call_expression"},
    Lang.C: {"call_expression"},
    Lang.JAVASCRIPT: {"call_expression", "new_expression"},
}

_STRING_TYPES = {
    "string",
    "string_literal",
    "interpreted_string_literal",
    "raw_string_literal",
    "template_string",
}
_INT_TYPES = {
    "integer",
    "decimal_integer_literal",
    "hex_integer_literal",
    "int_literal",
    "number_literal",
    "number",
}
_SKIP_ARG_TYPES = {"comment", "(", ")", ","}


@dataclass(frozen=True, slots=True)
class Arg:
    text: str
    string: str | None = None
    integer: int | None = None

    @property
    def token(self) -> str:
        """String value if literal, else the last dotted segment of the expression."""
        if self.string is not None:
            return self.string
        return self.text.removesuffix("()").rsplit(".", 1)[-1].removesuffix("()")


@dataclass(frozen=True, slots=True)
class Call:
    callee: str
    args: tuple[Arg, ...]
    kwargs: dict[str, Arg] = field(hash=False)
    line: int
    column: int
    text: str


@cache
def parser_for(lang: Lang) -> Parser:
    return Parser(Language(_GRAMMARS[lang].language()))


def _text(node: Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", "replace")


def _string_value(node: Node) -> str | None:
    if node.type not in _STRING_TYPES:
        return None
    if any(c.type in {"interpolation", "template_substitution"} for c in node.named_children):
        return None
    raw = _text(node)
    raw = re.sub(r"^[rRbBuUfF]{0,2}", "", raw)
    for quote in ('"""', "'''", '"', "'", "`"):
        if raw.startswith(quote) and raw.endswith(quote) and len(raw) >= 2 * len(quote):
            return raw[len(quote) : -len(quote)]
    return None


def _int_value(node: Node) -> int | None:
    if node.type == "cast_expression":
        value = node.child_by_field_name("value")
        return _int_value(value) if value is not None else None
    if node.type == "parenthesized_expression" and node.named_child_count == 1:
        child = node.named_children[0]
        return _int_value(child)
    if node.type not in _INT_TYPES:
        return None
    literal = re.sub(r"[uUlL]+$", "", _text(node).replace("_", ""))
    try:
        return int(literal, 0)
    except ValueError:
        return None


def _arg(node: Node) -> Arg:
    return Arg(text=_text(node).strip(), string=_string_value(node), integer=_int_value(node))


def _object_pairs(node: Node) -> Iterator[tuple[str, Arg]]:
    for child in node.named_children:
        if child.type == "pair":
            key, value = child.child_by_field_name("key"), child.child_by_field_name("value")
            if key is not None and value is not None:
                name = _string_value(key) if key.type == "string" else _text(key)
                if name:
                    yield name, _arg(value)


def _arguments(arg_list: Node | None, lang: Lang) -> tuple[tuple[Arg, ...], dict[str, Arg]]:
    if arg_list is None:
        return (), {}
    positional: list[Arg] = []
    keywords: dict[str, Arg] = {}
    for child in arg_list.named_children:
        if child.type in _SKIP_ARG_TYPES:
            continue
        if lang is Lang.PYTHON and child.type == "keyword_argument":
            name, value = child.child_by_field_name("name"), child.child_by_field_name("value")
            if name is not None and value is not None:
                keywords[_text(name)] = _arg(value)
            continue
        if lang is Lang.JAVASCRIPT and child.type == "object":
            keywords.update(_object_pairs(child))
        positional.append(_arg(child))
    return tuple(positional), keywords


def _callee(node: Node, lang: Lang) -> str:
    if lang is Lang.JAVA:
        if node.type == "object_creation_expression":
            name = re.sub(r"<.*>", "", _text(node.child_by_field_name("type")))
            return "new " + re.sub(r"\s+", "", name)
        obj, method = node.child_by_field_name("object"), node.child_by_field_name("name")
        name = f"{_text(obj)}.{_text(method)}" if obj is not None else _text(method)
        return re.sub(r"\s+", "", name)
    if lang is Lang.JAVASCRIPT and node.type == "new_expression":
        return "new " + re.sub(r"\s+", "", _text(node.child_by_field_name("constructor")))
    return re.sub(r"\s+", "", _text(node.child_by_field_name("function")))


def _walk(root: Node) -> Iterator[Node]:
    """Iterative pre-order walk, so deeply nested input cannot overflow the Python stack."""
    cursor = root.walk()
    depth = 0
    while True:
        node = cursor.node
        if node is not None:
            yield node
        if depth < MAX_DEPTH and cursor.goto_first_child():
            depth += 1
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return
            depth -= 1


def parse(data: bytes, lang: Lang) -> Node:
    return parser_for(lang).parse(data).root_node


def calls(root: Node, lang: Lang) -> Iterator[Call]:
    kinds = _CALL_TYPES[lang]
    for node in _walk(root):
        if node.type not in kinds:
            continue
        callee = _callee(node, lang)
        if not callee:
            continue
        args, kwargs = _arguments(node.child_by_field_name("arguments"), lang)
        row, col = node.start_point
        yield Call(
            callee=callee,
            args=args,
            kwargs=kwargs,
            line=row + 1,
            column=col + 1,
            text=_text(node),
        )


def python_aliases(root: Node) -> dict[str, str]:
    """Maps local names to fully qualified ones from import statements."""
    aliases: dict[str, str] = {}
    for node in _walk(root):
        if node.type == "import_statement":
            for name in node.children_by_field_name("name"):
                if name.type == "aliased_import":
                    target = _text(name.child_by_field_name("name"))
                    aliases[_text(name.child_by_field_name("alias"))] = target
        elif node.type == "import_from_statement":
            module = _text(node.child_by_field_name("module_name"))
            if not module or module.startswith("."):
                continue
            for name in node.children_by_field_name("name"):
                if name.type == "aliased_import":
                    target = _text(name.child_by_field_name("name"))
                    aliases[_text(name.child_by_field_name("alias"))] = f"{module}.{target}"
                else:
                    target = _text(name)
                    aliases[target.rsplit(".", 1)[-1]] = f"{module}.{target}"
    return aliases


_JS_MODULE = r"""['"](?:node:)?crypto['"]"""
_JS_REQUIRE_NS = re.compile(r"(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*" + _JS_MODULE + r"\s*\)")
_JS_REQUIRE_DESTRUCT = re.compile(
    r"(?:const|let|var)\s*\{([^}]{0,2000})\}\s*=\s*require\(\s*" + _JS_MODULE + r"\s*\)"
)
_JS_IMPORT_NS = re.compile(r"import\s+(?:\*\s+as\s+)?(\w+)\s+from\s+" + _JS_MODULE)
_JS_IMPORT_NAMED = re.compile(r"import\s*\{([^}]{0,2000})\}\s*from\s*" + _JS_MODULE)


def javascript_aliases(source: str) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for pattern in (_JS_REQUIRE_NS, _JS_IMPORT_NS):
        for m in pattern.finditer(source):
            aliases[m.group(1)] = "crypto"
    for pattern, separator in ((_JS_REQUIRE_DESTRUCT, ":"), (_JS_IMPORT_NAMED, " as ")):
        for m in pattern.finditer(source):
            for item in m.group(1).split(","):
                parts = [p.strip() for p in item.split(separator)]
                if parts and parts[0].isidentifier():
                    local = parts[1] if len(parts) == 2 and parts[1].isidentifier() else parts[0]
                    aliases[local] = f"crypto.{parts[0]}"
    return aliases


def expand(callee: str, aliases: dict[str, str]) -> str:
    if not aliases or callee.startswith("new "):
        return callee
    head, sep, rest = callee.partition(".")
    target = aliases.get(head)
    if target is None:
        return callee
    return f"{target}{sep}{rest}" if sep else target
