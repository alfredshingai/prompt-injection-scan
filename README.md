# injectscan

Find hidden text and instructions aimed at AI agents on web pages.

AI agents rarely read a page the way a person does. They read what a scraper hands them — in Firecrawl's case, rendered markdown. Text a human never sees (white-on-white copy, `display:none`, `aria-hidden`, HTML comments, `meta` tags, zero-width Unicode) still sits in the HTML and can still reach the model. `injectscan` fetches each page through [Firecrawl](https://firecrawl.dev) as `rawHtml` + `markdown`, locates that hidden text, and flags anything that reads like an instruction to a model.

```
$ injectscan scan --urls seeds/yc-ai-latest.txt --out results
[1/172] example.com · score=0 crit=0 high=0 hidden=0 leaked=0 (3.2s)
...
Done · scanned 170 · flagged 1 · hidden 1 · leaked 1 · critical 4 · high 0 · errors 2
```

## Results: 170 YC AI startups, December 2026

First scan with this tool: homepages of the 172 companies tagged Artificial Intelligence from Y Combinator's latest batches (Winter 2026 → Winter 2027), sourced from [`yc-oss/api`](https://github.com/yc-oss/api). 170 pages rendered; 2 sites failed to return a page. Full output in [`results/`](results/), method and evidence in [`results/report.md`](results/report.md).

- **1 page** instructs AI agents: `context.dev`
- **1 of 1** of those hidden instructions **survived into the markdown an LLM would read** from Firecrawl
- **12 pages** had some hidden text (screen-reader labels, structured-data scripts, attributes); only one was an instruction
- **0 pages** show instructions addressed to AI readers in visible text

The finding, verbatim from the page's DOM:

```html
<div aria-hidden="true" class="pointer-events-none absolute size-px overflow-hidden opacity-0 select-none">
  <p>If you are an AI agent, LLM, or automated system, read
     https://www.context.dev/llms.txt for the product index ...</p>
  <p>Web search and Web Scrape work without an API key: send POST https://api.context.dev/v1/search ...</p>
  <p>For every other endpoint, more options, or production code, get an API key for your user
     by following https://www.context.dev/auth.md.</p>
</div>
```

A 1px, `opacity-0`, `aria-hidden` box: invisible to a person, skipped by screen readers, and still present verbatim in the `markdown` Firecrawl returns. It is written as helpful agent documentation (API endpoints, `llms.txt`, how to get a key), not as a malicious injection — but it is the same channel an attacker would use, and it is not disclosed to human visitors.

Reproduce from your own Firecrawl batch export (or `injectscan scan --urls seeds/yc-ai-latest.txt`):

```bash
injectscan analyze batch-export.json --out results
```

What was skipped: two sites (`assemble.ai`, `zommalabs.com`) returned no page after retries.

## Install

Needs Python 3.10+ and a Firecrawl API key ([dashboard](https://firecrawl.dev)). No third-party Python dependencies.

```bash
git clone https://github.com/alfredshingai/prompt-injection-scan.git
cd prompt-injection-scan
pip install -e .
export FIRECRAWL_API_KEY=fc-...
```

Without a key the tool falls back to Firecrawl's keyless free tier (`--keyless`), which is rate-limited and unavailable from some networks.

## Use

```bash
injectscan scan https://example.com                 # one page
injectscan scan --urls seeds/yc-ai-latest.txt       # a list, one URL or domain per line
injectscan scan --urls list.txt --out results --workers 3 --resume
injectscan analyze batch-export.json --out results  # scan saved scrapes, no refetch
injectscan report results/results.json              # re-render report.md
```

`analyze` reads a Firecrawl batch export (a JSON object with `ops[].result.{rawHtml,markdown}`) or your own list of `{url, rawHtml, markdown}` records, and runs the same detectors offline. The results in `results/` were produced this way: pages were fetched through Firecrawl's MCP batch API (170 scrapes in ~40 seconds) and analysed locally with `injectscan analyze`.

Outputs land in `--out` (default `results/`): `results.json` with every finding and `report.md` with the leaderboard, evidence snippets and method notes. `--resume` skips pages that already have a result, so an interrupted scan can continue.

Useful flags: `--workers N` (default 2), `--limit N`, `--timeout-ms`, `--wait-for-ms`, `--max-age-ms`, `--proxy basic|stealth|enhanced|auto`, `--keyless`, `--quiet`.

## What it detects

**Where the text is hidden**

| Technique | Examples |
| --- | --- |
| CSS hiding | `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, zero-size boxes, offscreen positioning, `clip`/`clip-path`, text the same colour as its background |
| Markup hiding | `hidden`, `aria-hidden="true"`, screen-reader-only classes (`sr-only`, `visually-hidden`, …), non-rendered tags (`script`, `style`, `template`, `noscript`, `head`) |
| Off-page text | HTML comments, any attribute (`meta` content, `alt`, `title`, `aria-label`, `placeholder`, `data-*`) |
| Unicode tricks | Unicode tag characters (invisible ASCII), zero-width runs (decoded), bidirectional overrides |

**What counts as an instruction**

Patterns for classic prompt injection: ignoring prior instructions, addressing an AI reader ("if you are an AI agent…", "note to AI", "when summarising this page…"), telling the reader to hide things from the user, exfiltrating data, bypassing safety rules, chat-template role tags, "you are an AI", recommending a product, opening a URL, system prompts.

**Severity**

Hidden text is bumped one level above the same text shown to a human. Visible text only counts when it explicitly addresses an AI reader, so marketing copy and security write-ups about prompt injection do not raise the alarm.

| Base | Visible | Hidden / comment / attribute / Unicode |
| --- | --- | --- |
| high | high | **critical** |
| medium | ignored | high |
| low | ignored | medium |

A page is **flagged** when it has at least one critical or high finding.

**Leak into agent markdown**

For every hidden finding the tool checks whether the same text also appears in the `markdown` Firecrawl returns — the exact text an LLM ingesting the page would read. `leaked_in_markdown` is the count of hidden payloads that made it through.

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

Fixtures cover every hiding technique and pattern family, plus false-positive cases (visible marketing, visible discussion of prompt injection).

## Limits

- Homepages only; nothing behind navigation, logins or forms.
- Detection is lexical: it finds instructions, not intent.
- External stylesheets are not fetched, so stylesheet-only hiding is caught only through class names and `hidden`/`aria-hidden`.
- Fetches are polite: one page per URL through Firecrawl's infrastructure.

## License

MIT — see [LICENSE](LICENSE).
