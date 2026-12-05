from __future__ import annotations

from typing import Callable
import hashlib
import logging
import time

import httpx
import trafilatura

from cve_agent.core.config import Settings
from cve_agent.core.retrieval import FetchFailure
from cve_agent.core.sources import Document, SearchResult
from cve_agent.integrations.http import HttpClientSession, retry_after_seconds
from cve_agent.integrations.content import _ensure_usable_document_content, _is_text_content_type
from cve_agent.integrations.web_policy import PublicWebUrlError, PublicWebUrlPolicy
from cve_agent.runtime.diagnostics import safe_url


logger = logging.getLogger("cve_agent.adapters")



class WebClient:
    """Uncached web retrieval with bounded downloads and public-URL validation."""

    def __init__(
        self,
        settings: Settings,
        searcher: Callable[[str], list[SearchResult]] | None = None,
        http_client: httpx.Client | None = None,
        url_policy: PublicWebUrlPolicy | None = None,
    ):
        self.settings = settings
        self.searcher = searcher
        self.http = HttpClientSession(
            settings.web_timeout, http_client, trust_env=False, keepalive=False,
        )
        self.url_policy = url_policy or PublicWebUrlPolicy()

    def close(self) -> None:
        self.http.close()

    def search(self, query: str) -> list[SearchResult]:
        if self.searcher is None:
            raise RuntimeError("no web search provider configured")
        return self.searcher(query)

    def fetch(self, url: str) -> Document:
        try:
            return self._fetch(url)
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            failed_url = exc.request.extensions.get("source_url", url)
            category = "rate_limited" if status == 429 else "server_error" if status >= 500 else "access_denied" if status in {401, 403} else "request_error"
            scope = "origin" if status == 429 or status >= 500 else "url"
            raise FetchFailure(category, f"HTTP {status} retrieving source", url=failed_url, http_status=status, scope=scope) from exc
        except httpx.RequestError as exc:
            try:
                failed_url = exc.request.extensions.get("source_url", url)
            except RuntimeError:
                failed_url = url
            category = "timeout" if isinstance(exc, httpx.TimeoutException) else "network_error"
            raise FetchFailure(category, f"source retrieval failed ({type(exc).__name__})", url=failed_url, scope="origin") from exc

    def _fetch(self, url: str) -> Document:
        for attempt in range(self.settings.web_retry_count + 1):
            try:
                logger.info("fetch attempt=%d/%d url=%s", attempt + 1, self.settings.web_retry_count + 1, safe_url(url))
                raw_bytes, response_url, redirect_chain, content_type, encoding = self._download(url)
                logger.info("fetch response final_url=%s content_type=%s bytes=%d", safe_url(response_url), content_type or "unknown", len(raw_bytes))
                raw_response = raw_bytes.decode(encoding or "utf-8", errors="replace")
                break
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                retryable = status == 408 or status == 425 or status == 429 or status >= 500
                logger.warning("fetch HTTP failure status=%d retryable=%s url=%s", status, retryable, safe_url(url))
                if not retryable or attempt >= self.settings.web_retry_count:
                    raise
                if status == 429:
                    delay = max(min(60, 5 * 2 ** min(attempt, 4)), retry_after_seconds(exc.response) or 0)
                    if delay > 60:
                        logger.warning("fetch rate limited: retry delay %.1fs exceeds 60s; ending fetch", delay)
                        raise
                    logger.info("fetch rate limited: waiting %.1fs before retry", delay)
                    time.sleep(delay)
                else:
                    time.sleep(0.2 * (2**attempt))
            except httpx.RequestError as exc:
                logger.warning("fetch network failure type=%s url=%s", type(exc).__name__, safe_url(url))
                if attempt >= self.settings.web_retry_count:
                    raise
                time.sleep(0.2 * (2**attempt))
        _ensure_usable_document_content(raw_response, url=response_url)
        extraction_url = safe_url(response_url)
        extracted = trafilatura.extract(
            raw_response,
            url=extraction_url,
            include_comments=False,
            include_tables=True,
        )
        extraction_method = "trafilatura" if extracted and extracted.strip() else "raw_fallback"
        extracted_content = extracted if extraction_method == "trafilatura" else raw_response
        content = extracted_content[: self.settings.max_document_chars]
        _ensure_usable_document_content(content, url=response_url)
        logger.info(
            "fetch extracted url=%s input_chars=%d output_chars=%d extraction_method=%s",
            safe_url(url),
            len(raw_response),
            len(content),
            extraction_method,
        )
        metadata = trafilatura.extract_metadata(raw_response, default_url=extraction_url) if raw_response else None
        title = (metadata.title or "") if metadata else ""
        document = Document(
            url=response_url,
            title=title,
            content=content,
            metadata={
                "truncated": len(extracted_content) > len(content),
                "download_bytes": len(raw_bytes),
                "content_type": content_type,
                "extraction_method": extraction_method,
                "extraction_input_chars": len(raw_response),
                "extraction_output_chars": len(content),
            },
            document_id=hashlib.sha256(url.encode()).hexdigest()[:16],
            requested_url=url,
            redirect_chain=redirect_chain,
        )
        return document

    def _download(self, url: str) -> tuple[bytes, str, tuple[str, ...], str, str | None]:
        current_url = url
        redirect_chain: list[str] = []
        for _ in range(11):
            address = self.url_policy.resolve_public_address(current_url)
            logical_url = httpx.URL(current_url)
            pinned_url = logical_url.copy_with(host=address)
            with self.http.get().stream(
                "GET",
                pinned_url,
                headers={"Host": logical_url.netloc.decode("ascii")},
                extensions={"sni_hostname": logical_url.host, "source_url": str(logical_url)},
                follow_redirects=False,
            ) as response:
                response_url = str(logical_url)
                if response.has_redirect_location:
                    redirect_chain.append(response_url)
                    current_url = str(logical_url.join(response.headers["location"]))
                    continue
                response.raise_for_status()
                content_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                if content_type and not _is_text_content_type(content_type):
                    raise FetchFailure("unsupported_content", f"unsupported content type: {content_type}", url=response_url)
                chunks: list[bytes] = []
                size = 0
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > self.settings.max_download_bytes:
                        raise FetchFailure("download_limit", f"response exceeds max_download_bytes={self.settings.max_download_bytes}", url=response_url)
                    chunks.append(chunk)
                return (
                    b"".join(chunks),
                    response_url,
                    tuple((*redirect_chain, response_url)),
                    content_type,
                    response.encoding,
                )
        raise PublicWebUrlError("public-web fetch exceeded 10 redirects")
