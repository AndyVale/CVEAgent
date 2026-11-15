from __future__ import annotations

import re

from cve_agent.core.retrieval import FetchFailure


class UnusableDocumentError(FetchFailure):
    """Raised when retrieval succeeds but yields no usable page content."""

    def __init__(self, message: str, *, category: str = "application_shell", url: str = ""):
        super().__init__(category, message, url=url)


_JAVASCRIPT_SHELL_TEXTS = frozenset({
    "javascript is required to view this site",
    "please enable javascript to continue",
    "please enable javascript to view this site",
    "please enable javascript to view this website",
    "you need to enable javascript to run this app",
})


def _ensure_usable_document_content(content: str, *, url: str = "") -> None:
    normalized = " ".join(content.split()).casefold().strip(" .!?")
    if normalized in _JAVASCRIPT_SHELL_TEXTS:
        raise UnusableDocumentError(
            "retrieved page contains only a JavaScript placeholder; choose another source", url=url
        )


    # Require challenge-page wording, not a keyword anywhere in a technical article.
    visible = " ".join(re.sub(r"<[^>]+>", " ", content).split()).casefold()
    challenge = (
        visible.startswith("please hold validating human interface")
        or visible.startswith("just a moment") and any(token in content.casefold() for token in ("cf-chl-", "challenge-platform", "verify you are human"))
        or len(visible) < 2000 and visible.startswith(("verify you are human", "checking your browser", "attention required! | cloudflare"))
    )
    if challenge:
        raise UnusableDocumentError("retrieved page is a bot challenge; choose another source", category="bot_challenge", url=url)
    if "<html" in content.casefold():
        text = re.sub(r"<(script|style|head)\b[^>]*>.*?</\1\s*>", " ", content, flags=re.I | re.S)
        text = " ".join(re.sub(r"<[^>]+>", " ", text).split())
        shell_root = re.search(r'<app-root\b[^>]*>\s*</app-root>|<div\b[^>]*id=["\'](?:root|app)["\'][^>]*>\s*</div>', content, re.I)
        if (not text or shell_root and len(text) < 80) and re.search(r"<script\b", content, re.I):
            raise UnusableDocumentError("retrieved page is an empty application shell; choose another source", url=url)


def _is_text_content_type(content_type: str) -> bool:
    return content_type.startswith("text/") or content_type in {
        "application/json",
        "application/xml",
        "application/xhtml+xml",
        "application/rss+xml",
    }
