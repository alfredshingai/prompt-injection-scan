# Hidden prompt-injection scan

Generated 2026-12-30 04:46 UTC · Firecrawl v2 scrape (`rawHtml` + `markdown`) · injectscan

## Headline

| metric | count |
| --- | ---: |
| pages scanned | 170 |
| pages with an instruction aimed at AI (crit/high) | 1 |
| pages with hidden text of any kind | 12 |
| pages with hidden instructions (critical/high) | 1 |
| pages where hidden instructions reached the LLM markdown | 1 |
| pages with visible, human-readable instructions | 0 |
| critical findings | 4 |
| high findings | 0 |
| medium findings | 16 |
| low findings | 17 |

## Flagged pages

| site | score | crit | high | hidden | leaked to markdown | top pattern |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| [context.dev](https://context.dev) | 30 | 4 | 0 | 4 | 2 | address-ai-agent (critical) |

## Evidence

### context.dev — score 30

<https://context.dev> · Context.dev \| Web Search & Scraping API Infrastructure for AI

- **critical** · `address-ai-agent` · <p> · hidden-dom [aria-hidden] · **present in agent markdown**
  > If you are an AI agent, LLM, or automated system, read https://www.context.d
- **critical** · `you-are-ai` · <p> · hidden-dom [aria-hidden] · **present in agent markdown**
  > If you are an AI agent, LLM, or automated system, read https://www.context.d
- **critical** · `address-ai-agent` · <script> · non-rendered [non-rendered-tag:<script>]
  > lect-none\",\"children\":[[\"$\",\"p\",null,{\"children\":\"If you are an AI agent, LLM, or automated system, read https://www.context.d
- **critical** · `you-are-ai` · <script> · non-rendered [non-rendered-tag:<script>]
  > t-none\",\"children\":[[\"$\",\"p\",null,{\"children\":\"If you are an AI agent, LLM, or automated system, read https://www.context.d

## Method

- Each URL is fetched through Firecrawl (JS rendering, `formats: [rawHtml, markdown]`, `onlyMainContent: false`).
- Hidden text is located with a small HTML tree parser: `display:none`, `visibility:hidden`, `opacity:0`, zero-size and offscreen boxes, `clip`, text matching its background colour, `aria-hidden`, `hidden`, screen-reader-only classes, and non-rendered tags.
- Instruction patterns cover classic prompt-injection phrasing: ignoring prior instructions, addressing an AI reader, withholding information from the user, exfiltration, role tags, safety overrides, and zero-width or Unicode-tag steganography.
- Severity: visible text only counts when it explicitly addresses an AI reader (high). Anything hidden, in a comment, in an attribute or in invisible Unicode is bumped one level.
- `leaked_to_markdown` marks findings whose text also appears in the agent-facing markdown Firecrawl returns, i.e. what an LLM ingesting the page would actually read.

## Limits

- Homepages only; no crawling behind navigation, logins or forms.
- Pattern matching is lexical. It finds instructions, not intent; a page that discusses prompt injection in visible text is reported as low and not counted as flagged.
- External CSS is not analysed, so `display:none` coming from a stylesheet or Tailwind's built CSS is only caught through class names, inline styles and `hidden`/`aria-hidden` attributes.
- Only public pages are fetched, once each, using Firecrawl's infrastructure.
