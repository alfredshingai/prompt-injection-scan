"""Markdown report generation for scan results."""

from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlparse

SEVERITIES = ("critical", "high", "medium", "low")
GRADE = {"critical", "high"}
HIDDEN_CONTEXTS = {"hidden-dom", "non-rendered", "comment", "attribute", "unicode"}


def _is_hidden_grade(finding: dict) -> bool:
    return finding.get("severity") in GRADE and finding.get("context") in HIDDEN_CONTEXTS


def domain_of(url: str) -> str:
    try:
        host = urlparse(url).netloc
    except ValueError:
        return url
    return host[4:] if host.startswith("www.") else host


def scan_meta(results: dict[str, dict]) -> dict:
    pages = [r for r in results.values() if r.get("status") != "error"]
    errors = [r for r in results.values() if r.get("status") == "error"]
    flagged = [r for r in pages if r.get("flagged")]
    totals = {level: sum(r["counts"].get(level, 0) for r in pages) for level in SEVERITIES}
    return {
        "scanned": len(pages),
        "errors": len(errors),
        "flagged": len(flagged),
        "totals": totals,
        "hidden_any_pages": sum(
            1
            for r in pages
            if any(f.get("context") in HIDDEN_CONTEXTS for f in r.get("findings", []))
        ),
        "hidden_pages": sum(
            1 for r in pages if any(_is_hidden_grade(f) for f in r.get("findings", []))
        ),
        "leaked_pages": sum(
            1
            for r in pages
            if any(_is_hidden_grade(f) and f.get("leaked_in_markdown") for f in r.get("findings", []))
        ),
        "visible_pages": sum(
            1 for r in pages if any(f["context"] == "visible" for f in r.get("findings", []))
        ),
    }


def _cell(text: str, width: int = 84) -> str:
    text = text.replace("|", "\\|").replace("\n", " ").replace("`", "'")
    return text if len(text) <= width else text[: width - 3] + "..."


def render_report(results: dict[str, dict], meta: dict) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines: list[str] = []
    lines.append("# Hidden prompt-injection scan")
    lines.append("")
    lines.append(f"Generated {now} · Firecrawl v2 scrape (`rawHtml` + `markdown`) · injectscan")
    lines.append("")

    lines.append("## Headline")
    lines.append("")
    lines.append("| metric | count |")
    lines.append("| --- | ---: |")
    lines.append(f"| pages scanned | {meta['scanned']} |")
    lines.append(f"| pages with an instruction aimed at AI (crit/high) | {meta['flagged']} |")
    lines.append(f"| pages with hidden text of any kind | {meta['hidden_any_pages']} |")
    lines.append(f"| pages with hidden instructions (critical/high) | {meta['hidden_pages']} |")
    lines.append(f"| pages where hidden instructions reached the LLM markdown | {meta['leaked_pages']} |")
    lines.append(f"| pages with visible, human-readable instructions | {meta['visible_pages']} |")
    for level in SEVERITIES:
        lines.append(f"| {level} findings | {meta['totals'][level]} |")
    if meta["errors"]:
        lines.append(f"| fetch errors | {meta['errors']} |")
    lines.append("")

    ranked = sorted(
        (r for r in results.values() if r.get("status") != "error"),
        key=lambda r: (-r.get("score", 0), domain_of(r["url"])),
    )
    flagged = [r for r in ranked if r.get("flagged")]

    lines.append("## Flagged pages")
    lines.append("")
    if not flagged:
        lines.append("No page reached critical or high severity.")
    else:
        lines.append("| site | score | crit | high | hidden | leaked to markdown | top pattern |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | --- |")
        for result in flagged:
            top = result["findings"][0] if result.get("findings") else None
            top_label = f"{top['pattern']} ({top['severity']})" if top else ""
            lines.append(
                f"| [{domain_of(result['url'])}]({result['url']}) | {result['score']} | "
                f"{result['counts']['critical']} | {result['counts']['high']} | "
                f"{result.get('hidden_findings', 0)} | {result.get('leaked_in_markdown', 0)} | "
                f"{_cell(top_label, 60)} |"
            )
    lines.append("")

    lines.append("## Evidence")
    lines.append("")
    for result in flagged:
        lines.append(f"### {domain_of(result['url'])} — score {result['score']}")
        lines.append("")
        lines.append(f"<{result['url']}>" + (f" · {_cell(result['title'], 90)}" if result.get("title") else ""))
        lines.append("")
        for finding in result["findings"][:8]:
            hidden = ", ".join(finding.get("hidden_because") or [])
            where = finding["context"] + (f" [{hidden}]" if hidden else "")
            leak = " · **present in agent markdown**" if finding.get("leaked_in_markdown") else ""
            lines.append(
                f"- **{finding['severity']}** · `{finding['pattern']}` · {finding['location']} · {where}{leak}"
            )
            lines.append(f"  > {finding['evidence']}")
        lines.append("")

    lines.append("## Method")
    lines.append("")
    lines.append(
        "- Each URL is fetched through Firecrawl (JS rendering, `formats: [rawHtml, markdown]`, "
        "`onlyMainContent: false`)."
    )
    lines.append(
        "- Hidden text is located with a small HTML tree parser: `display:none`, `visibility:hidden`, "
        "`opacity:0`, zero-size and offscreen boxes, `clip`, text matching its background colour, "
        "`aria-hidden`, `hidden`, screen-reader-only classes, and non-rendered tags."
    )
    lines.append(
        "- Instruction patterns cover classic prompt-injection phrasing: ignoring prior instructions, "
        "addressing an AI reader, withholding information from the user, exfiltration, role tags, "
        "safety overrides, and zero-width or Unicode-tag steganography."
    )
    lines.append(
        "- Severity: visible text only counts when it explicitly addresses an AI reader (high). "
        "Anything hidden, in a comment, in an attribute or in invisible Unicode is bumped one level."
    )
    lines.append(
        "- `leaked_to_markdown` marks findings whose text also appears in the agent-facing markdown "
        "Firecrawl returns, i.e. what an LLM ingesting the page would actually read."
    )
    lines.append("")
    lines.append("## Limits")
    lines.append("")
    lines.append(
        "- Homepages only; no crawling behind navigation, logins or forms."
    )
    lines.append(
        "- Pattern matching is lexical. It finds instructions, not intent; a page that discusses prompt "
        "injection in visible text is reported as low and not counted as flagged."
    )
    lines.append(
        "- External CSS is not analysed, so `display:none` coming from a stylesheet or Tailwind's built "
        "CSS is only caught through class names, inline styles and `hidden`/`aria-hidden` attributes."
    )
    lines.append(
        "- Only public pages are fetched, once each, using Firecrawl's infrastructure."
    )
    lines.append("")
    return "\n".join(lines)
