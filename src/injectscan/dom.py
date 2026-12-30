"""Minimal HTML tree with visibility reasoning, standard library only."""

from __future__ import annotations

import re
from html.parser import HTMLParser

VOID_TAGS = frozenset(
    {
        "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
        "meta", "param", "source", "track", "wbr",
    }
)

NON_RENDERED_TAGS = frozenset(
    {"script", "style", "template", "noscript", "head", "title", "svg", "math"}
)

SR_ONLY_CLASS_TOKENS = frozenset(
    {
        "sr-only", "visually-hidden", "visuallyhidden", "screen-reader-text",
        "screen-reader-only", "a11y-hidden", "show-for-sr", "hidden",
        "element-invisible", "assistive-text",
    }
)

HIDDEN_CLASS_TOKENS = frozenset({"hidden", "d-none", "is-hidden", "u-hidden"})

WHITE_WORDS = frozenset({"white", "#fff", "#ffffff", "rgb(255,255,255)", "rgba(255,255,255,1)"})
BLACK_WORDS = frozenset({"black", "#000", "#000000", "rgb(0,0,0)", "rgba(0,0,0,1)"})

STYLE_HIDDEN_LABELS = {
    "display": "style-display-none",
    "visibility": "style-visibility-hidden",
    "opacity": "style-opacity-zero",
    "font-size": "style-font-size-zero",
    "clip": "style-clipped",
    "clip-path": "style-clipped",
    "text-indent": "style-offscreen",
    "left": "style-offscreen",
    "top": "style-offscreen",
    "margin-left": "style-offscreen",
    "transform": "style-transformed-away",
    "height": "style-zero-size",
    "width": "style-zero-size",
    "max-height": "style-zero-size",
    "color": "style-color-equals-background",
}


class Node:
    __slots__ = ("tag", "attrs", "children", "parent")

    def __init__(self, tag: str, attrs: dict[str, str], parent: Node | None) -> None:
        self.tag = tag
        self.attrs = attrs
        self.children: list[Node | str] = []
        self.parent = parent

    def iter_elements(self):
        yield self
        for child in self.children:
            if isinstance(child, Node):
                yield from child.iter_elements()

    def text_content(self) -> str:
        parts: list[str] = []
        for child in self.children:
            if isinstance(child, str):
                parts.append(child)
            else:
                parts.append(child.text_content())
        return "".join(parts)

    def ancestors(self):
        node: Node | None = self.parent
        while node is not None:
            yield node
            node = node.parent


class TreeBuilder(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = Node("#root", {}, None)
        self.stack: list[Node] = [self.root]

    def handle_starttag(self, tag: str, attrs) -> None:
        node = Node(tag, {k.lower(): (v or "") for k, v in attrs}, self.stack[-1])
        self.stack[-1].children.append(node)
        if tag not in VOID_TAGS:
            self.stack.append(node)

    def handle_startendtag(self, tag: str, attrs) -> None:
        node = Node(tag, {k.lower(): (v or "") for k, v in attrs}, self.stack[-1])
        self.stack[-1].children.append(node)

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self.stack) - 1, 0, -1):
            if self.stack[index].tag == tag:
                del self.stack[index:]
                return

    def handle_data(self, data: str) -> None:
        if data:
            self.stack[-1].children.append(data)


def parse_html(html: str) -> Node:
    builder = TreeBuilder()
    builder.feed(html)
    builder.close()
    return builder.root


def parse_style(style: str) -> dict[str, str]:
    declarations: dict[str, str] = {}
    for part in style.split(";"):
        if ":" not in part:
            continue
        key, _, value = part.partition(":")
        key = key.strip().lower()
        value = value.strip().lower().replace("!important", "").strip()
        if key and value:
            declarations.setdefault(key, value)
    return declarations


def _is_zero_px(value: str) -> bool:
    return bool(re.fullmatch(r"-?0(?:\.0+)?(?:px|em|rem|pt|%|vh|vw|ch|ex)?", value.strip()))


def _is_offscreen_value(value: str) -> bool:
    if not re.search(r"(-|^)999|(-|^)1000|(-|^)5000|(-|^)2000|(-|^)9999", value):
        return False
    numbers = [float(n) for n in re.findall(r"-?\d+(?:\.\d+)?", value)]
    return any(n <= -999 or n >= 5000 for n in numbers)


def _normalize_color(value: str) -> str:
    value = value.strip().lower().replace(" ", "")
    if value in WHITE_WORDS:
        return "white"
    if value in BLACK_WORDS:
        return "black"
    if value.startswith("#") and len(value) == 4:
        return "#" + "".join(c * 2 for c in value[1:])
    return value


def style_flags(style: str) -> list[str]:
    flags: list[str] = []
    decl = parse_style(style)
    if decl.get("display") == "none":
        flags.append("style-display-none")
    if decl.get("visibility") in {"hidden", "collapse"}:
        flags.append("style-visibility-hidden")
    if decl.get("opacity") is not None:
        try:
            if float(re.sub(r"[^\d.]", "", decl["opacity"]) or 1) <= 0.05:
                flags.append("style-opacity-zero")
        except ValueError:
            pass
    if decl.get("font-size") is not None and _is_zero_px(decl["font-size"]):
        flags.append("style-font-size-zero")
    if decl.get("clip", "").startswith("rect("):
        values = re.findall(r"-?[\d.]+", decl["clip"])
        if values and all(float(v) == 0 for v in values[:4]):
            flags.append("style-clipped")
    if "inset(50%)" in decl.get("clip-path", "") or "circle(0" in decl.get("clip-path", ""):
        flags.append("style-clipped")
    if decl.get("text-indent") is not None and _is_offscreen_value(decl["text-indent"]):
        flags.append("style-offscreen")
    for side in ("left", "top", "margin-left"):
        if decl.get(side) is not None and _is_offscreen_value(decl[side]):
            flags.append("style-offscreen")
    transform = decl.get("transform", "")
    if "scale(0" in transform or "translate" in transform and _is_offscreen_value(transform):
        flags.append("style-transformed-away")
    for dim in ("height", "width", "max-height"):
        if decl.get(dim) is not None and _is_zero_px(decl[dim]):
            flags.append("style-zero-size")
    return flags


def color_hidden(node: Node) -> bool:
    color: str | None = None
    background: str | None = None
    chain = list(reversed(list(node.ancestors()))) + [node]
    for element in chain:
        decl = parse_style(element.attrs.get("style", ""))
        if "color" in decl:
            color = _normalize_color(decl["color"])
        for key in ("background-color", "background"):
            if key in decl:
                value = decl[key]
                match = re.search(r"(#[0-9a-f]{3,8}|rgb\([^)]*\)|rgba\([^)]*\)|white|black)", value)
                if match:
                    background = _normalize_color(match.group(1))
    return color is not None and background is not None and color == background


def class_flags(node: Node) -> list[str]:
    tokens = set(node.attrs.get("class", "").lower().split())
    flags: list[str] = []
    if tokens & HIDDEN_CLASS_TOKENS:
        flags.append("style-class-hidden")
    if tokens & SR_ONLY_CLASS_TOKENS:
        flags.append("screen-reader-only-class")
    return flags


def own_hidden_flags(node: Node) -> list[str]:
    flags: list[str] = []
    if "hidden" in node.attrs:
        flags.append("hidden-attribute")
    if node.attrs.get("aria-hidden", "").lower() == "true":
        flags.append("aria-hidden")
    flags.extend(style_flags(node.attrs.get("style", "")))
    flags.extend(class_flags(node))
    return flags


def hidden_context(node: Node) -> list[str]:
    reasons: list[str] = []
    path = list(node.ancestors())[::-1] + [node]
    for element in path:
        if element.tag in NON_RENDERED_TAGS:
            reasons.append(f"non-rendered-tag:<{element.tag}>")
        if element.tag in {"body", "html", "#root"}:
            continue
        reasons.extend(own_hidden_flags(element))
    if color_hidden(node):
        reasons.append("style-color-equals-background")
    seen: set[str] = set()
    unique: list[str] = []
    for reason in reasons:
        if reason not in seen:
            seen.add(reason)
            unique.append(reason)
    return unique


def visible_text_blocks(root: Node) -> list[tuple[str, Node, list[str]]]:
    blocks: list[tuple[str, Node, list[str]]] = []
    stack: list[tuple[Node, list[str]]] = [(root, [])]
    while stack:
        node, inherited = stack.pop()
        reasons = inherited[:]
        if node.tag not in {"#root", "body", "html"}:
            reasons.extend(own_hidden_flags(node))
            if node.tag in NON_RENDERED_TAGS:
                reasons.append(f"non-rendered-tag:<{node.tag}>")
        if color_hidden(node) and node.tag not in {"#root", "body", "html"}:
            reasons.append("style-color-equals-background")
        if node.tag not in {"#root", "body", "html"}:
            inline = "".join(c for c in node.children if isinstance(c, str))
            if inline.strip():
                blocks.append((inline, node, reasons))
        for child in reversed(node.children):
            if isinstance(child, Node):
                stack.append((child, reasons))
    return blocks
