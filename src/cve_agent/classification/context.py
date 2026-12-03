from __future__ import annotations

from dataclasses import asdict
from typing import Any
import json

from cve_agent.core.investigation import MAX_INVESTIGATION_FINDINGS, InvestigationState
from cve_agent.core.sources import CVERecord, EvidenceRecord
from cve_agent.core.urls import canonical_cve_id, extract_cve_ids
from cve_agent.runtime.budget import TokenBudget
from cve_agent.runtime.tokens import estimate_tokens


def profile_evidence(state: InvestigationState) -> list[EvidenceRecord]:
    evidence_ids = {evidence_id for finding in state.findings for evidence_id in finding.evidence_ids}
    # A budget-limited synthesis may cover only part of the collected evidence.
    if evidence_ids and any(
        event.action == "finish_investigation" and event.details.get("fallback_reason") == "research_budget_close"
        for event in state.provenance.events
    ):
        evidence_ids.update(item.evidence_id for item in _fallback_evidence(state.evidence))
    selected = [item for item in state.evidence if item.evidence_id in evidence_ids]
    if selected:
        return selected
    return _fallback_evidence(state.evidence)


def _fallback_evidence(evidence: list[EvidenceRecord]) -> list[EvidenceRecord]:
    """Preserve bounded raw evidence when research stops before producing findings."""
    if len(evidence) <= MAX_INVESTIGATION_FINDINGS:
        return list(evidence)
    nvd = next((item for item in evidence if item.source_type == "nvd_description"), None)
    remaining = [item for item in evidence if item is not nvd]
    selected = remaining[-(MAX_INVESTIGATION_FINDINGS - int(nvd is not None)):]
    return ([nvd] if nvd else []) + selected


def _annotate_attribution(
    cve: CVERecord, state: InvestigationState, records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Annotate selected quotes without promoting adjacent text to citable evidence."""
    by_id = {item["evidence_id"]: item for item in records}
    target = canonical_cve_id(cve.cve_id)
    ambiguous_ids = {item["evidence_id"] for item in records if extract_cve_ids(item["quote"]) - {target}}
    for source in state.provenance.sources:
        if not source.association.other_cve_ids:
            continue
        for position, passage in enumerate(source.passages):
            if passage.passage_id not in by_id:
                continue
            ambiguous_ids.add(passage.passage_id)
            # Adjacent text helps identify a section that starts or ends outside the quote.
            context = {}
            if position:
                context["preceding_text"] = source.passages[position - 1].text[-240:]
            if position + 1 < len(source.passages):
                context["following_text"] = source.passages[position + 1].text[:240]
            if context:
                by_id[passage.passage_id]["section_context"] = context

    if ambiguous_ids:
        return {
            "check_evidence_ids": sorted(ambiguous_ids),
            "instruction": (
                "These sources also mention other CVEs. Use section context only to identify "
                "the subject. Cite a fact only when the quoted words support it for the target "
                "CVE. Check the responsible stage for chain outcomes and retain stated conditions."
            ),
        }
    return {}


def _source_review(state: InvestigationState, selected: list[EvidenceRecord]) -> dict[str, Any]:
    """Describe discovery paths when selected quotes include a search-only source."""
    selected_ids = {item.evidence_id for item in selected}
    by_source: dict[str, list[str]] = {}
    for trace in state.provenance.evidence:
        if trace.evidence_id in selected_ids:
            by_source.setdefault(trace.source_id, []).append(trace.evidence_id)
    candidates = {c.candidate_id: c for c in state.provenance.candidates}
    sources = []
    has_search_only = False
    for source in state.provenance.sources:
        if source.source_id not in by_source:
            continue
        origins = [candidates[i] for i in source.candidate_ids if i in candidates]
        kinds = sorted({c.kind for c in origins})
        has_search_only |= "web_search" in kinds and "nvd_reference" not in kinds
        sources.append({
            "evidence_ids": by_source[source.source_id], "title": source.title,
            "discovery": kinds, "reference_tags": sorted({tag for c in origins for tag in c.tags}),
        })
    if not has_search_only:
        return {}
    return {
        "sources": sources,
        "instruction": (
            "Review each proposed consequence against its cited passage, independently of the research "
            "summary. Identify the action this CVE enables, the specific resource affected, and any "
            "conditions required. Assign a downstream capability only if the passage connects this flaw "
            "to that effect in the affected product, through a first-hand observation, an advisory, or "
            "a report identifying the underlying observation. An incident outcome involving multiple "
            "flaws, a list of possible follow-on actions, and a statement about vulnerabilities of this "
            "class do not establish that connection. Select the narrower set of capabilities actually "
            "established. Include conditional effects when their conditions and connection are documented. "
            "A discovery path or title is not proof of authority. Honor publisher corrections to CVE IDs."
        ),
    }


def classification_messages(
    cve: CVERecord,
    state: InvestigationState,
    taxonomy_input: dict[str, Any],
    system_prompt: str,
    response_format: dict[str, Any],
    budget: TokenBudget,
) -> tuple[list[dict[str, str]], list[EvidenceRecord]]:
    """Prefer enriched context when the initial request fits the existing limits."""
    original_evidence = profile_evidence(state)
    selected = original_evidence
    payload = {
        **({"nvd_cwe_context": cve.metadata["nvd_cwe_context"]} if "nvd_cwe_context" in cve.metadata else {}),
        "vulnerability_profile": {
            "cve_id": cve.cve_id,
            "information_status": state.research_information_status,
            "findings": [asdict(item) for item in state.findings],
        },
        "evidence": [asdict(item) for item in selected],
        **taxonomy_input,
    }
    original = json.dumps(payload, ensure_ascii=False)
    nvd = next((item for item in state.evidence if item.source_type == "nvd_description"), None)
    if nvd is not None and nvd not in selected:
        selected = [nvd, *selected]
        payload["evidence"].insert(0, asdict(nvd))
        payload["evidence_note"] = (
            "Check the original CVE description for independently supported properties "
            "that the findings may have omitted."
        )
    attribution = _annotate_attribution(cve, state, payload["evidence"])
    if attribution:
        payload["attribution"] = attribution
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": original},
    ]
    review = _source_review(state, selected)
    if not (review or attribution or "evidence_note" in payload):
        return messages, selected

    remaining = budget.plan.expanded_budget - budget.total_tokens
    input_allowance = min(budget.settings.max_input_tokens_per_request, remaining - budget.settings.max_tokens)
    if review:
        payload["source_review"] = review
        messages[1]["content"] = json.dumps(payload, ensure_ascii=False)
        if estimate_tokens({"messages": messages, "response_format": response_format}) <= input_allowance:
            return messages, selected
        del payload["source_review"]

    messages[1]["content"] = json.dumps(payload, ensure_ascii=False)
    if estimate_tokens({"messages": messages, "response_format": response_format}) > input_allowance:
        messages[1]["content"] = original
        return messages, original_evidence
    return messages, selected
