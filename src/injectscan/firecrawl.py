"""Firecrawl scrape client with API-key and keyless modes, retries and backoff."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

DEFAULT_API_URL = "https://api.firecrawl.dev"
RETRY_STATUS = {408, 409, 425, 429, 500, 502, 503, 504}
MAX_ATTEMPTS = 5


class FirecrawlError(RuntimeError):
    def __init__(self, message: str, status: int | None = None, retryable: bool = False):
        super().__init__(message)
        self.status = status
        self.retryable = retryable


@dataclass
class ScrapeResponse:
    raw_html: str
    markdown: str
    metadata: dict


class FirecrawlClient:
    def __init__(
        self,
        api_key: str | None = None,
        api_url: str | None = None,
        *,
        keyless: bool = False,
        timeout_ms: int = 60000,
        wait_for_ms: int = 0,
        max_age_ms: int | None = None,
        proxy: str | None = None,
        user_agent: str = "injectscan/0.1",
    ) -> None:
        self.api_key = api_key or os.environ.get("FIRECRAWL_API_KEY")
        self.api_url = (api_url or os.environ.get("FIRECRAWL_API_URL") or DEFAULT_API_URL).rstrip("/")
        self.keyless = keyless or not self.api_key
        self.timeout_ms = timeout_ms
        self.wait_for_ms = wait_for_ms
        self.max_age_ms = max_age_ms
        self.proxy = proxy
        self.user_agent = user_agent

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "User-Agent": self.user_agent,
        }
        if not self.keyless:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _post(self, path: str, payload: dict) -> dict:
        request = urllib.request.Request(
            f"{self.api_url}{path}",
            data=json.dumps(payload).encode(),
            headers=self._headers(),
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=(self.timeout_ms / 1000) + 30) as response:
            body = response.read().decode("utf-8", "replace")
        try:
            return json.loads(body)
        except json.JSONDecodeError as exc:
            raise FirecrawlError(f"Non-JSON response from Firecrawl: {body[:200]}") from exc

    def scrape(self, url: str) -> ScrapeResponse:
        payload: dict = {
            "url": url,
            "formats": ["rawHtml", "markdown"],
            "onlyMainContent": False,
            "waitFor": self.wait_for_ms,
            "timeout": self.timeout_ms,
        }
        if self.max_age_ms is not None:
            payload["maxAge"] = self.max_age_ms
        if self.proxy:
            payload["proxy"] = self.proxy

        last_error: FirecrawlError | None = None
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                data = self._post("/v2/scrape", payload)
                if not data.get("success", True):
                    message = str(data.get("error") or "Firecrawl returned success=false")
                    status = data.get("statusCode") or data.get("status")
                    raise FirecrawlError(message, status=int(status) if isinstance(status, int) else None)
                body = data.get("data") or data
                return ScrapeResponse(
                    raw_html=body.get("rawHtml") or body.get("html") or "",
                    markdown=body.get("markdown") or "",
                    metadata=body.get("metadata") or {},
                )
            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", "replace")[:400]
                try:
                    parsed = json.loads(body)
                    message = str(parsed.get("error") or parsed.get("message") or body)
                except json.JSONDecodeError:
                    message = body or exc.reason
                retryable = exc.code in RETRY_STATUS
                last_error = FirecrawlError(
                    f"HTTP {exc.code}: {message}", status=exc.code, retryable=retryable
                )
                if exc.code == 402:
                    raise FirecrawlError(
                        f"Firecrawl credits exhausted or payment required: {message}",
                        status=402,
                    ) from exc
                if not retryable:
                    raise last_error from exc
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                delay = float(retry_after) if retry_after and retry_after.replace(".", "", 1).isdigit() else 2.0 ** attempt
                if attempt < MAX_ATTEMPTS:
                    time.sleep(min(delay, 60.0))
            except urllib.error.URLError as exc:
                last_error = FirecrawlError(f"Network error: {exc.reason}", retryable=True)
                if attempt < MAX_ATTEMPTS:
                    time.sleep(2.0 ** attempt)
            except TimeoutError as exc:
                last_error = FirecrawlError("Request timed out", retryable=True)
                if attempt < MAX_ATTEMPTS:
                    time.sleep(2.0 ** attempt)
        raise last_error or FirecrawlError("Unknown Firecrawl failure")
