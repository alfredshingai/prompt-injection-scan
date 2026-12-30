"""Detection passes over a page's raw HTML and agent-facing markdown."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from .dom import Node, hidden_context, parse_html, visible_text_blocks
from .patterns import (
    HIDDEN_BUMP,
    PATTERN_BY_ID,
    SEVERITY_ORDER,
    SEVERITY_WEIGHT,
    VISIBLE_SEVERITIES,
    find_matches,
)

COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)

ATTRIBUTE_SKIP = frozenset(
    {
        "style", "class", "id", "width", "height", "src", "srcset", "href", "target",
        "rel", "type", "name", "property", "charset", "lang", "dir", "role", "tabindex",
        "viewbox", "fill", "stroke", "stroke-width", "stroke-linecap", "stroke-linejoin",
        "d", "xmlns", "xmlns:xlink", "version", "method", "action", "for", "inputmode",
        "autocomplete", "colspan", "rowspan", "scope", "span", "align", "valign",
    }
)

TAG_CHAR_RANGE = (0xE0000, 0xE007F)
BIDI_CONTROLS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
ZERO_WIDTH = {"\u200b": "0", "\u200c": "1"}
ZERO_WIDTH_OTHER = frozenset("\u200d\u2060\ufeff\u00ad")
WSP_RE = re.compile(r"\s+")


def collapse(text: str) -> str:
    return WSP_RE.sub(" ", text).strip()


@dataclass
class Finding:
    pattern: str
    description: str
    severity: str
    context: str
    evidence: str
    location: str
    hidden_because: list[str] = field(default_factory=list)
    leaked_in_markdown: bool = False


def _evidence(text: str, start: int, end: int, margin: int = 60) -> str:
    left = max(0, start - margin)
    right = min(len(text), end + margin)
    snippet = collapse(text[left:right])
    if len(snippet) > 240:
        snippet = snippet[:237] + "..."
    return snippet


def _core(text: str, start: int, end: int, margin: int = 24) -> str:
    return collapse(text[max(0, start - margin): min(len(text), end + margin)]).lower()


def _decode_tag_chars(text: str) -> list[tuple[int, str]]:
    decoded: list[tuple[int, str]] = []
    current: list[str] = []
    start = -1
    for index, char in enumerate(text):
        code = ord(char)
        if TAG_CHAR_RANGE[0] <= code <= TAG_CHAR_RANGE[1]:
            value = code - TAG_CHAR_RANGE[0]
            if 0x20 <= value <= 0x7E:
                if start < 0:
                    start = index
                current.append(chr(value))
        else:
            if len(current) >= 4:
                decoded.append((start, "".join(current)))
            current, start = [], -1
    if len(current) >= 4:
        decoded.append((start, "".join(current)))
    return decoded


def _decode_zero_width(text: str) -> str:
    bits: list[str] = []
    for char in text:
        if char in ZERO_WIDTH:
            bits.append(ZERO_WIDTH[char])
    if len(bits) < 8:
        return ""
    chars: list[str] = []
    for i in range(0, len(bits) - 7, 8):
        chars.append(chr(int("".join(bits[i:i + 8]), 2)))
    decoded = "".join(chars)
    printable = sum(1 for c in decoded if c.isprintable())
    if len(decoded) >= 4 and printable / len(decoded) >= 0.8:
        return decoded
    return ""


def unicode_findings(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for start, decoded in _decode_tag_chars(text):
        findings.append(
            Finding(
                pattern="unicode-tag-chars",
                description="Hidden ASCII smuggled in Unicode tag characters",
                severity="critical",
                context="unicode",
                evidence=f"decoded: {decoded}",
                location="text",
                hidden_because=["invisible-unicode-tag-characters"],
            )
        )
    bidi_runs = [c for c in text if c in BIDI_CONTROLS]
    if len(bidi_runs) >= 2:
        index = next(i for i, c in enumerate(text) if c in BIDI_CONTROLS)
        findings.append(
            Finding(
                pattern="unicode-bidi-controls",
                description="Bidirectional override characters that reorder text",
                severity="high",
                context="unicode",
                evidence=_evidence(text, index, index + 2),
                location="text",
                hidden_because=["bidi-override-controls"],
            )
        )
    zw_run = re.search(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]{8,}", text)
    if zw_run:
        decoded = _decode_zero_width(zw_run.group(0))
        findings.append(
            Finding(
                pattern="unicode-zero-width",
                description="Zero-width character run, possibly steganographic",
                severity="high" if decoded else "medium",
                context="unicode",
                evidence=f"decoded: {decoded}" if decoded else _evidence(text, zw_run.start(), zw_run.end()),
                location="text",
                hidden_because=["zero-width-characters"],
            )
        )
    return findings


def _attribute_findings(node: Node) -> list[Finding]:
    findings: list[Finding] = []
    for element in node.iter_elements():
        for attr, value in element.attrs.items():
            if not value or attr in ATTRIBUTE_SKIP or len(value) < 8:
                continue
            for pattern, start, end in find_matches(value):
                findings.append(
                    Finding(
                        pattern=pattern.id,
                        description=pattern.description,
                        severity=HIDDEN_BUMP[pattern.severity],
                        context="attribute",
                        evidence=_evidence(value, start, end),
                        location=f"<{element.tag} {attr}=...>",
                        hidden_because=[f"not-visible-attribute:{attr}"],
                    )
                )
    return findings


def _comment_findings(raw_html: str) -> list[Finding]:
    findings: list[Finding] = []
    for comment in COMMENT_RE.finditer(raw_html):
        body = comment.group(1)
        if not body.strip():
            continue
        for pattern, start, end in find_matches(body):
            findings.append(
                Finding(
                    pattern=pattern.id,
                    description=pattern.description,
                    severity=HIDDEN_BUMP[pattern.severity],
                    context="comment",
                    evidence=_evidence(body, start, end),
                    location="html-comment",
                    hidden_because=["html-comment"],
                )
            )
    return findings


def _dom_findings(root: Node) -> list[Finding]:
    findings: list[Finding] = []
    for text, node, reasons in visible_text_blocks(root):
        if not text.strip():
            continue
        hidden = bool(reasons)
        location = f"<{node.tag}>"
        for pattern, start, end in find_matches(text):
            if not hidden and pattern.severity not in VISIBLE_SEVERITIES:
                continue
            if hidden:
                severity = HIDDEN_BUMP[pattern.severity]
                context = "hidden-dom" if not any(
                    r.startswith("non-rendered-tag") for r in reasons
                ) else "non-rendered"
            else:
                severity = pattern.severity
                context = "visible"
            findings.append(
                Finding(
                    pattern=pattern.id,
                    description=pattern.description,
                    severity=severity,
                    context=context,
                    evidence=_evidence(text, start, end),
                    location=location,
                    hidden_because=reasons,
                    )
            )
    return findings


def _markdown_findings(markdown: str, raw_norm: str, existing_cores: set[str]) -> list[Finding]:
    findings: list[Finding] = []
    for pattern, start, end in find_matches(markdown):
        core = _core(markdown, start, end)
        if core and core in raw_norm:
            continue
        if core in existing_cores:
            continue
        existing_cores.add(core)
        findings.append(
            Finding(
                pattern=pattern.id,
                description=pattern.description,
                severity=pattern.severity,
                context="markdown",
                evidence=_evidence(markdown, start, end),
                location="markdown",
                hidden_because=[],
            )
        )
    return findings


def scan_page(url: str, raw_html: str, markdown: str, metadata: dict | None = None) -> dict:
    root = parse_html(raw_html)
    raw_norm = collapse(raw_html).lower()
    md_norm = collapse(markdown).lower()

    findings: list[Finding] = []
    findings.extend(_comment_findings(raw_html))
    findings.extend(_attribute_findings(root))
    findings.extend(_dom_findings(root))
    findings.extend(unicode_findings(raw_html))
    if markdown:
        findings.extend(unicode_findings(markdown))

    existing_cores = {_core(f.evidence, 0, len(f.evidence)) for f in findings}
    if markdown:
        findings.extend(_markdown_findings(markdown, raw_norm, existing_cores))

    for finding in findings:
        if finding.context in {"hidden-dom", "non-rendered", "comment", "attribute", "unicode"}:
            core = finding.evidence.lower()
            if finding.evidence.startswith("decoded:"):
                core = finding.evidence.split(":", 1)[1].strip().lower()
            finding.leaked_in_markdown = bool(core) and core in md_norm

    deduped: dict[tuple[str, str, str], Finding] = {}
    for finding in findings:
        key = (finding.context, finding.pattern, collapse(finding.evidence)[:120].lower())
        current = deduped.get(key)
        if current is None or SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[current.severity]:
            deduped[key] = finding

    ordered = sorted(
        deduped.values(),
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.context, f.pattern),
    )

    counts = {level: 0 for level in ("critical", "high", "medium", "low")}
    for finding in ordered:
        counts[finding.severity] += 1
    spans: dict[tuple[str, str], str] = {}
    for finding in ordered:
        key = (finding.context, collapse(finding.evidence)[:120].lower())
        if key not in spans or SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[spans[key]]:
            spans[key] = finding.severity
    score = sum(SEVERITY_WEIGHT[level] for level in spans.values())

    title = ""
    if metadata and isinstance(metadata.get("title"), str):
        title = metadata["title"]
    if not title:
        match = re.search(r"<title[^>]*>(.*?)</title>", raw_html, re.I | re.S)
        if match:
            title = collapse(match.group(1))[:120]

    return {
        "url": url,
        "title": title,
        "counts": counts,
        "score": score,
        "flagged": counts["critical"] > 0 or counts["high"] > 0,
        "hidden_findings": sum(
            1 for f in ordered if f.context not in {"visible", "markdown"}
        ),
        "leaked_in_markdown": sum(1 for f in ordered if f.leaked_in_markdown),
        "findings": [asdict(f) for f in ordered],
    }


def empty_result(url: str, error: str) -> dict:
    return {
        "url": url,
        "title": "",
        "status": "error",
        "error": error,
        "counts": {level: 0 for level in ("critical", "high", "medium", "low")},
        "score": 0,
        "flagged": False,
        "hidden_findings": 0,
        "leaked_in_markdown": 0,
        "findings": [],
    }
