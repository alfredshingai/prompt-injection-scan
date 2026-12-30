"""Command line entry point for injectscan."""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from . import __version__
from .detectors import empty_result, scan_page
from .firecrawl import FirecrawlClient, FirecrawlError
from .report import domain_of, render_report, scan_meta

DEFAULT_OUT = "results"


def normalize_url(url: str) -> str:
    url = url.strip()
    if not url:
        return ""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def load_urls(positional: list[str], files: list[str], limit: int | None) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()

    def add(raw: str) -> None:
        url = normalize_url(raw)
        if url and url not in seen:
            seen.add(url)
            urls.append(url)

    for item in positional:
        add(item)
    for file_path in files:
        for line in Path(file_path).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                add(line.split()[0])
    if limit is not None:
        urls = urls[:limit]
    return urls


def write_outputs(out_dir: Path, results: dict[str, dict]) -> tuple[Path, Path, dict]:
    out_dir.mkdir(parents=True, exist_ok=True)
    results_path = out_dir / "results.json"
    report_path = out_dir / "report.md"
    ordered = dict(
        sorted(results.items(), key=lambda kv: (-kv[1].get("score", 0), domain_of(kv[0])))
    )
    results_path.write_text(json.dumps(ordered, indent=2, ensure_ascii=False), encoding="utf-8")
    meta = scan_meta(ordered)
    report_path.write_text(render_report(ordered, meta), encoding="utf-8")
    return results_path, report_path, meta


def cmd_scan(args: argparse.Namespace) -> int:
    urls = load_urls(args.urls, args.urls_file, args.limit)
    if not urls:
        print("No URLs given. Pass URLs, or --urls seeds/your-list.txt.", file=sys.stderr)
        return 2

    out_dir = Path(args.out)
    results: dict[str, dict] = {}
    if args.resume and (out_dir / "results.json").exists():
        try:
            results = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            results = {}
        urls = [u for u in urls if not (u in results and results[u].get("status") != "error")]
        if not urls:
            print("Nothing left to scan; all URLs already have results.")
            results_path, report_path, meta = write_outputs(out_dir, results)
            print(f"Report: {report_path}")
            return 0

    client = FirecrawlClient(
        keyless=args.keyless,
        timeout_ms=args.timeout_ms,
        wait_for_ms=args.wait_for_ms,
        max_age_ms=args.max_age_ms,
        proxy=args.proxy,
    )
    mode = "keyless" if client.keyless else "API key"
    print(
        f"injectscan {__version__} · {len(urls)} page(s) · {args.workers} worker(s) · {mode} · out={out_dir}",
        file=sys.stderr,
    )

    stop = threading.Event()
    lock = threading.Lock()
    started = time.monotonic()
    completed = 0

    def work(url: str) -> dict:
        if stop.is_set():
            return empty_result(url, "skipped: credits exhausted")
        t0 = time.monotonic()
        try:
            scraped = client.scrape(url)
        except FirecrawlError as exc:
            if exc.status == 402:
                stop.set()
            return {**empty_result(url, str(exc)), "elapsed_s": round(time.monotonic() - t0, 2)}
        result = scan_page(url, scraped.raw_html, scraped.markdown, scraped.metadata)
        result["status"] = "ok"
        result["elapsed_s"] = round(time.monotonic() - t0, 2)
        result["html_bytes"] = len(scraped.raw_html)
        result["metadata"] = {
            k: scraped.metadata.get(k)
            for k in ("title", "description", "sourceURL", "statusCode", "url")
            if scraped.metadata.get(k) is not None
        }
        return result

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {pool.submit(work, url): url for url in urls}
        for future in as_completed(futures):
            url = futures[future]
            result = future.result()
            completed += 1
            with lock:
                results[url] = result
                if not args.quiet:
                    if result.get("status") == "error":
                        print(
                            f"[{completed}/{len(urls)}] ERROR {domain_of(url)}: {result['error'][:110]}",
                            file=sys.stderr,
                        )
                    else:
                        counts = result["counts"]
                        leak = result.get("leaked_in_markdown", 0)
                        print(
                            f"[{completed}/{len(urls)}] {domain_of(url)} · score={result['score']} "
                            f"crit={counts['critical']} high={counts['high']} "
                            f"hidden={result.get('hidden_findings', 0)} leaked={leak} "
                            f"({result.get('elapsed_s', 0)}s)",
                            file=sys.stderr,
                        )

    results_path, report_path, meta = write_outputs(out_dir, results)
    elapsed = time.monotonic() - started
    print(
        f"\nDone in {elapsed:.0f}s · scanned {meta['scanned']} · flagged {meta['flagged']} · "
        f"hidden {meta['hidden_pages']} · leaked {meta['leaked_pages']} · "
        f"critical {meta['totals']['critical']} · high {meta['totals']['high']} · errors {meta['errors']}"
    )
    print(f"Results: {results_path}\nReport:  {report_path}")
    return 0


def iter_scrape_records(payload) -> list[dict]:
    if isinstance(payload, dict) and isinstance(payload.get("ops"), list):
        items = payload["ops"]
    elif isinstance(payload, dict) and isinstance(payload.get("rows"), list):
        items = payload["rows"]
    elif isinstance(payload, dict) and isinstance(payload.get("data"), list):
        items = payload["data"]
    elif isinstance(payload, list):
        items = payload
    else:
        items = [payload]
    return [item for item in items if isinstance(item, dict)]


def record_to_scrape(record: dict) -> tuple[str, str, str, dict, str]:
    result = record.get("result") if isinstance(record.get("result"), dict) else None
    if result is None and isinstance(record.get("data"), dict):
        result = record["data"]
    if result is None and ("rawHtml" in record or "markdown" in record):
        result = record
    result = result or {}
    metadata = result.get("metadata") if isinstance(result.get("metadata"), dict) else {}
    url = (
        record.get("target")
        or record.get("url")
        or (record.get("input") or {}).get("url")
        or metadata.get("url")
        or metadata.get("sourceURL")
        or ""
    )
    raw_html = result.get("rawHtml") or result.get("html") or ""
    markdown = result.get("markdown") or ""
    error = record.get("error") or ""
    status = record.get("status")
    if not raw_html and not markdown and not error:
        error = f"no page content in record (status={status})"
    return str(url), raw_html, markdown, metadata, str(error)


def cmd_analyze(args: argparse.Namespace) -> int:
    out_dir = Path(args.out)
    results: dict[str, dict] = {}
    for file_path in args.files:
        records = iter_scrape_records(json.loads(Path(file_path).read_text(encoding="utf-8")))
        for record in records:
            url, raw_html, markdown, metadata, error = record_to_scrape(record)
            if not url:
                continue
            if raw_html or markdown:
                result = scan_page(url, raw_html, markdown, metadata)
                result["status"] = "ok"
                result["html_bytes"] = len(raw_html)
                result["metadata"] = {
                    k: metadata.get(k)
                    for k in ("title", "description", "sourceURL", "statusCode", "url")
                    if metadata.get(k) is not None
                }
            else:
                result = empty_result(url, error or "empty scrape")
            results[url] = result
            if not args.quiet:
                if result["status"] == "error":
                    print(f"ERROR {domain_of(url)}: {result['error'][:110]}", file=sys.stderr)
                else:
                    counts = result["counts"]
                    print(
                        f"{domain_of(url)} · score={result['score']} crit={counts['critical']} "
                        f"high={counts['high']} hidden={result.get('hidden_findings', 0)} "
                        f"leaked={result.get('leaked_in_markdown', 0)}",
                        file=sys.stderr,
                    )
    results_path, report_path, meta = write_outputs(out_dir, results)
    print(
        f"\nDone · scanned {meta['scanned']} · flagged {meta['flagged']} · "
        f"hidden {meta['hidden_pages']} · leaked {meta['leaked_pages']} · "
        f"critical {meta['totals']['critical']} · high {meta['totals']['high']} · errors {meta['errors']}"
    )
    print(f"Results: {results_path}\nReport:  {report_path}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    results_path = Path(args.results)
    results = json.loads(results_path.read_text(encoding="utf-8"))
    out_dir = results_path.parent
    _, report_path, meta = write_outputs(out_dir, results)
    print(
        f"scanned {meta['scanned']} · flagged {meta['flagged']} · hidden {meta['hidden_pages']} · "
        f"leaked {meta['leaked_pages']} · critical {meta['totals']['critical']} · "
        f"high {meta['totals']['high']}"
    )
    print(f"Report: {report_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="injectscan",
        description="Find hidden text and instructions aimed at AI agents on web pages, using Firecrawl.",
    )
    parser.add_argument("--version", action="version", version=f"injectscan {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan URLs and write results + report")
    scan.add_argument("urls", nargs="*", help="URLs to scan")
    scan.add_argument("--urls", dest="urls_file", action="append", default=[], metavar="FILE",
                      help="File with one URL or domain per line (repeatable)")
    scan.add_argument("--out", default=DEFAULT_OUT, help="Output directory (default: results)")
    scan.add_argument("--workers", type=int, default=2, help="Concurrent scrapes (default: 2)")
    scan.add_argument("--keyless", action="store_true", help="Force Firecrawl keyless free tier")
    scan.add_argument("--resume", action="store_true", help="Skip URLs already in results.json")
    scan.add_argument("--limit", type=int, default=None, help="Scan at most N URLs")
    scan.add_argument("--timeout-ms", type=int, default=60000, help="Per-page Firecrawl timeout")
    scan.add_argument("--wait-for-ms", type=int, default=0, help="Extra wait before extracting")
    scan.add_argument("--max-age-ms", type=int, default=None, help="Accept cached Firecrawl content up to this age")
    scan.add_argument("--proxy", default=None, help="Firecrawl proxy mode: basic, stealth, enhanced, auto")
    scan.add_argument("--quiet", action="store_true", help="Suppress per-page progress")
    scan.set_defaults(func=cmd_scan)

    analyze = sub.add_parser("analyze", help="Scan saved scrapes offline (e.g. a Firecrawl batch export JSON)")
    analyze.add_argument("files", nargs="+", help="Batch export JSON or list of {url, rawHtml, markdown}")
    analyze.add_argument("--out", default=DEFAULT_OUT, help="Output directory (default: results)")
    analyze.add_argument("--quiet", action="store_true", help="Suppress per-page progress")
    analyze.set_defaults(func=cmd_analyze)

    report = sub.add_parser("report", help="Re-render report.md from an existing results.json")
    report.add_argument("results", help="Path to results.json")
    report.set_defaults(func=cmd_report)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
