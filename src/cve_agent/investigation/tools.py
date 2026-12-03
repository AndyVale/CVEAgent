from __future__ import annotations

from dataclasses import asdict
from typing import Any
import json
from urllib.parse import urlsplit

from cve_agent.core.retrieval import FetchFailure

from cve_agent.core.config import Settings
from cve_agent.core.investigation import InvestigationState
from cve_agent.core.ports import WebSource
from cve_agent.core.sources import Document
from cve_agent.core.urls import canonical_cve_id, extract_cve_ids, normalize_url
from cve_agent.investigation.evidence import (
    EvidenceResolutionError,
    build_passages,
    resolve_passage,
    selection_details,
    store_passage_evidence,
)
from cve_agent.investigation.session import ResearchSession
from cve_agent.runtime.diagnostics import redact_secrets


class ResearchToolExecutor:
    """Execute bounded web and evidence tools for one CVE research session."""

    def __init__(self, settings: Settings, web_source: WebSource):
        self.settings = settings
        self.web_source = web_source

    def execute(self, name: str, arguments: dict[str, Any], state: InvestigationState, session: ResearchSession) -> dict[str, Any]:
        if name == "fetch":
            failure = self._excluded(str(arguments.get("url", "")), session)
            if failure and self._existing_document(str(arguments.get("url", "")), session.documents) is None:
                return {"error": "this URL was already attempted or its origin is excluded for this investigation", "failure": failure, "suppressed": True, "instruction": failure["guidance"]}
        key = (name, json.dumps(arguments, sort_keys=True))
        if name == "record_evidence" and arguments.get("document_id") not in session.documents:
            return self._record_evidence(arguments, state, session.documents)
        if key in session.seen_calls:
            if name != "fetch":
                return {"error": "duplicate tool call"}
            if self._existing_document(str(arguments.get("url", "")), session.documents) is None:
                return {"error": "this URL was already attempted"}
        session.seen_calls.add(key)

        if name == "search":
            return self._search(arguments, session)
        if name == "fetch":
            return self._fetch(arguments, state, session)
        if name == "record_evidence":
            return self._record_evidence(arguments, state, session.documents)
        return {"error": f"unknown tool: {name}"}

    @staticmethod
    def tool_event(name: str, arguments: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
        event: dict[str, Any] = {"tool": name, "status": "error" if "error" in result else "success"}
        if "error" in result:
            event["error"] = str(result["error"])[:500]
        if name == "fetch":
            event.update({
                "url": arguments.get("url", ""),
                "document_id": result.get("document_id"),
                "reused": result.get("reused") is True,
            })
        elif name == "search":
            event.update({
                "query": arguments.get("query", ""),
                "result_count": len(result.get("results", [])),
                "available_results_omitted": result.get("available_results_omitted", 0),
            })
        elif name == "record_evidence":
            event.update(selection_details(arguments, result))
        elif name == "finish_investigation":
            event.update({
                "information_status": result.get("information_status"),
                "finding_count": result.get("finding_count", 0),
                "discarded_findings": result.get("discarded_findings", 0),
                "discarded_by_reason": result.get("discarded_by_reason", {}),
                "promoted_evidence": result.get("promoted_evidence", 0),
                "evidence_issues": result.get("evidence_issues", []),
            })
        if "failure" in result:
            event["failure"] = result["failure"]
            event["suppressed"] = result.get("suppressed", False)
        if "excluded_results_omitted" in result:
            event["excluded_results_omitted"] = result["excluded_results_omitted"]
        return event

    @staticmethod
    def _origin(url: str) -> str:
        parsed = urlsplit(url)
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        return f"{parsed.scheme.lower()}://{parsed.hostname}:{port}"

    def _excluded(self, url: str, session: ResearchSession) -> dict[str, Any] | None:
        try:
            return session.excluded_sources.get(("url", normalize_url(url))) or session.excluded_sources.get(("origin", self._origin(url)))
        except ValueError:
            return None

    def _exclude_failure(self, exc: Exception, url: str, session: ResearchSession) -> dict[str, Any]:
        category = exc.category if isinstance(exc, FetchFailure) else "retrieval_error"
        scope = exc.scope if isinstance(exc, FetchFailure) else "url"
        failed_url = (exc.url or url) if isinstance(exc, FetchFailure) else url
        status = exc.http_status if isinstance(exc, FetchFailure) else None
        guidance = (
            "This origin is unavailable for the remainder of this CVE investigation. Choose another origin."
            if scope == "origin" else
            "Discard this response and do not fetch this URL again. A corrected URL or another source may be used."
        )
        failure = {"category": category, "http_status": status, "scope": scope, "url": failed_url, "guidance": guidance}
        try:
            target = self._origin(failed_url) if scope == "origin" else normalize_url(failed_url)
            session.excluded_sources[(scope, target)] = failure
            # Preserve the requested alias when a redirect leads to a failed destination.
            session.excluded_sources[("url", normalize_url(url))] = failure
        except ValueError:
            pass
        return failure

    def _search(self, arguments: dict[str, Any], session: ResearchSession) -> dict[str, Any]:
        if session.searches >= self.settings.max_search_calls:
            return {"error": "search limit reached"}
        query = arguments["query"]
        session.searches += 1
        try:
            results = self.web_source.search(query)
        except Exception as exc:
            return {"error": self._tool_error("search", exc)}
        eligible_results = [item for item in results if self._excluded(item.url, session) is None]
        excluded = len(results) - len(eligible_results)
        novel_results = [
            item for item in eligible_results
            if self._existing_document(item.url, session.documents) is None
        ]
        omitted = len(eligible_results) - len(novel_results)
        result: dict[str, Any] = {"results": [asdict(item) for item in novel_results[:10]]}
        if excluded:
            result["excluded_results_omitted"] = excluded
            result["instruction"] = "Unavailable sources were omitted. Choose another source; consult source_exclusions in context."
        if omitted:
            result["available_results_omitted"] = omitted
            result["instruction"] = result.get("instruction", "") + (
                " Search results whose requested or resolved URLs are already available were omitted. "
                "Use available_documents to redisplay one intentionally."
            )
        return result

    def _fetch(self, arguments: dict[str, Any], state: InvestigationState, session: ResearchSession) -> dict[str, Any]:
        url = arguments["url"]
        document = self._existing_document(url, session.documents)
        if document is not None:
            document_id = document.document_id or document.url
            if document_id in session.redisplayed_documents:
                return {
                    "error": "document already redisplayed; another fetch would return the same stored passages",
                    "document_id": document_id,
                    "url": document.url,
                    "reused": True,
                    "instruction": "Use recorded evidence, choose another source, or finish the investigation.",
                }
            session.redisplayed_documents.add(document_id)
            existing = self._document_result(document, state, reused=True)
            existing["instruction"] = (
                "This URL is already available, so these are the same stored passages. "
                "Record every useful passage not already in recorded_evidence before another tool call; "
                "use another source when you need new information."
            )
            return existing
        if session.fetches >= self.settings.max_fetch_calls:
            return {"error": "fetch limit reached"}
        session.fetches += 1
        try:
            document = self.web_source.fetch(url)
        except Exception as exc:
            failure = self._exclude_failure(exc, url, session)
            return {"error": self._tool_error("fetch", exc), "url": url, "failure": failure, "instruction": failure["guidance"]}
        session.documents[document.document_id or url] = document
        if document.url not in state.visited_urls:
            state.visited_urls.append(document.url)
        result = self._document_result(document, state, reused=False)
        result["instruction"] = (
            "Before another tool call, record every distinct, substantive passage that could support a finding. "
            "A generic page introduction, navigation, or description of a vulnerability list is not evidence. "
            "If no passage is useful, continue without recording it."
        )
        return result

    def _record_evidence(
        self,
        arguments: dict[str, Any],
        state: InvestigationState,
        documents: dict[str, Document],
    ) -> dict[str, Any]:
        document = documents.get(arguments.get("document_id", ""))
        if document is None:
            available_ids = list(documents)
            return {
                "error": "document not found",
                "instruction": (
                    "Use one of the available document IDs."
                    if available_ids
                    else "Fetch a search result before recording evidence."
                ),
                "available_document_ids": available_ids,
            }
        passages = build_passages(
            document.document_id or document.url,
            document.content,
            max_chars=self.settings.max_preview_chars,
        )
        selector = arguments.get("passage_id", "")
        is_batch = isinstance(selector, list)
        ids = selector if is_batch else [str(selector).strip()]
        if is_batch and (not ids or any(not isinstance(item, str) or not item.strip() for item in ids)):
            return {"error": "A passage ID list must contain nonempty strings."}
        try:
            selected = [
                resolve_passage(passages, passage_id=item, quote_anchor=str(arguments.get("quote_anchor", "")).strip())
                for item in ids
            ]
        except EvidenceResolutionError as exc:
            return {"error": str(exc), "available_passage_ids": [item.passage_id for item in passages]}

        evidence_ids = []
        previous_count = len(state.evidence)
        for passage in dict.fromkeys(selected):
            record, _ = store_passage_evidence(
                state, document, passage, verification="passage_id" if selector else "fuzzy_anchor",
            )
            evidence_ids.append(record.evidence_id)
        result = {
            "recorded": len(state.evidence) > previous_count,
            "evidence_count": len(state.evidence),
        }
        if is_batch:
            result["evidence_ids"] = evidence_ids
        else:
            result["evidence_id"] = evidence_ids[0]
        if not result["recorded"]:
            result["instruction"] = "This evidence is already recorded; continue without recording it again."
        return result

    @staticmethod
    def _existing_document(url: str, documents: dict[str, Document]) -> Document | None:
        normalized = normalize_url(url)
        for document in documents.values():
            known_urls = (document.url, document.requested_url or document.url)
            if normalized in {normalize_url(item) for item in known_urls}:
                return document
        return None

    def _document_result(self, document: Document, state: InvestigationState, *, reused: bool) -> dict[str, Any]:
        passages = build_passages(
            document.document_id or document.url,
            document.content,
            max_chars=self.settings.max_preview_chars,
        )
        result = {
            "document_id": document.document_id or document.url,
            "url": document.url,
            "title": document.title,
            "passages": [asdict(item) for item in passages],
            "truncated": len(document.content) > self.settings.max_preview_chars,
            "reused": reused,
        }

        target = canonical_cve_id(state.provenance.target_cve_id)
        mentioned = extract_cve_ids(document.title) | extract_cve_ids(document.content)
        if (target and mentioned - {target}) or len(mentioned) > 1:
            result["attribution_guidance"] = (
                "This source mentions other CVEs. Identify the entry or chain stage that supports "
                "each claim about the target. Record adjoining passages when a heading or "
                "continuation establishes attribution."
            )
        return result

    def _tool_error(self, operation: str, exc: Exception) -> str:
        detail = redact_secrets(exc, self.settings.api_key, self.settings.tavily_api_key)
        return f"{operation} failed ({type(exc).__name__}): {detail}. Continue with another source or finish with available evidence."
