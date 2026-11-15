"""Provider-neutral retrieval failures exposed to the research workflow."""
from __future__ import annotations


class FetchFailure(ValueError):
    def __init__(self, category: str, message: str, *, url: str = "", http_status: int | None = None, scope: str = "url"):
        super().__init__(message)
        self.category = category
        self.url = url
        self.http_status = http_status
        self.scope = scope
