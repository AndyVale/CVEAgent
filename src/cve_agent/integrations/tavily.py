from __future__ import annotations

import logging
import time

import httpx

from cve_agent.integrations.http import HttpClientSession, retry_after_seconds
from cve_agent.core.config import Settings
from cve_agent.core.sources import SearchResult


logger = logging.getLogger("cve_agent.adapters")


_ACCOUNT_ERRORS = {
    401: "Tavily rejected TAVILY_API_KEY (HTTP 401)",
    432: "Tavily plan usage limit reached (HTTP 432)",
    433: "Tavily pay-as-you-go limit reached (HTTP 433)",
}


def _retry_delay(attempt: int, response: httpx.Response | None) -> float:
    delay = min(60.0, 0.2 * 2 ** min(attempt, 9))
    if response is None:
        return delay
    seconds = retry_after_seconds(response)
    if seconds is not None:
        return max(delay, seconds)
    return max(5.0, delay) if response.status_code == 429 else delay


class TavilySearchProvider:
    """Search adapter for Tavily's authenticated REST API."""

    def __init__(self, settings: Settings, http_client: httpx.Client | None = None):
        self.settings = settings
        self._account_error: str | None = None
        self._retry_after = 0.0
        self.http = HttpClientSession(settings.web_timeout, http_client)

    def close(self) -> None:
        self.http.close()

    def search(self, query: str) -> list[SearchResult]:
        if not self.settings.tavily_api_key:
            raise RuntimeError("TAVILY_API_KEY is not configured; set it in the environment to enable web search")
        if self._account_error:
            raise RuntimeError(self._account_error)
        remaining = self._retry_after - time.monotonic()
        if remaining > 0:
            raise RuntimeError(f"Tavily cooldown active; retry in {remaining:.1f} seconds")
        payload = {
            "query": query,
            "search_depth": self.settings.tavily_search_depth,
            "max_results": self.settings.tavily_max_results,
            "include_answer": False,
            "include_raw_content": False,
        }
        headers = {"Authorization": f"Bearer {self.settings.tavily_api_key}", "Content-Type": "application/json"}
        for attempt in range(self.settings.web_retry_count + 1):
            try:
                logger.info(
                    "Tavily search attempt=%d/%d query_chars=%d depth=%s max_results=%d",
                    attempt + 1,
                    self.settings.web_retry_count + 1,
                    len(query),
                    self.settings.tavily_search_depth,
                    self.settings.tavily_max_results,
                )
                response = self.http.get().post(f"{self.settings.tavily_base_url.rstrip('/')}/search", json=payload, headers=headers)
                response.raise_for_status()
                data = response.json()
                results = [SearchResult(item.get("title", ""), item["url"], item.get("content", "")) for item in data.get("results", []) if item.get("url")]
                logger.info("Tavily search finished results=%d", len(results))
                return results
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError, httpx.HTTPStatusError) as exc:
                failed = exc.response if isinstance(exc, httpx.HTTPStatusError) else None
                status = failed.status_code if failed is not None else None
                retryable = status is None or status in {408, 425, 429, 434, 500, 502, 503, 504}
                delay = _retry_delay(attempt, failed) if retryable else 0.0
                retrying = retryable and attempt < self.settings.web_retry_count and delay <= 60
                logger.warning(
                    "Tavily search failed attempt=%d/%d retrying=%s error_type=%s status=%s retry_delay_seconds=%.1f",
                    attempt + 1, self.settings.web_retry_count + 1, retrying, type(exc).__name__, status, delay,
                )
                if status in _ACCOUNT_ERRORS:
                    self._account_error = _ACCOUNT_ERRORS[status]
                    raise RuntimeError(self._account_error) from exc
                if not retrying:
                    if retryable and failed is not None and (status == 429 or "Retry-After" in failed.headers):
                        self._retry_after = time.monotonic() + delay
                    raise
                time.sleep(delay)
        raise RuntimeError("Tavily search failed")
