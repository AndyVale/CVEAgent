from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from cve_agent.core.investigation import MAX_INVESTIGATION_FINDINGS, InvestigationAspect


def tool(name: str, description: str, parameters: dict[str, Any]) -> dict[str, Any]:
    return {"type": "function", "function": {"name": name, "description": description, "parameters": parameters, "strict": True}}


_ASPECT_SCHEMA = {"type": "string", "enum": [aspect.value for aspect in InvestigationAspect]}


_PASSAGE_SELECTOR = {
    "anyOf": [
        {"type": "string"},
        {"type": "array", "items": {"type": "string", "minLength": 1}, "minItems": 1},
    ]
}


_FINDING_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "aspect": _ASPECT_SCHEMA,
        "statement": {"type": "string", "minLength": 1},
        "evidence_ids": {"type": "array", "items": {"type": "string", "minLength": 1}, "minItems": 1},
    },
    "required": ["aspect", "statement", "evidence_ids"],
}


FINISH_TOOL = tool(
    "finish_investigation",
    "Submit source-grounded findings. Seek further evidence if it could clarify a mechanism, capability, prerequisite or conflict. Finish when further sources would repeat known facts. Preserve distinct attacker actions and boundary failures as separate root_cause or exploitation_mechanism findings, including an unauthenticated attacker acting as a trusted service. Generic code execution alone does not establish how the defect works. For each supported capability, identify the affected resource or boundary and stated conditions. Omit unsupported topics. Cited fetched passages can be promoted at finish.",
    {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "findings": {"type": "array", "items": _FINDING_SCHEMA, "maxItems": MAX_INVESTIGATION_FINDINGS},
            "summary": {"type": "string", "minLength": 1},
        },
        "required": ["findings", "summary"],
    },
)


AGENT_TOOLS = [
    tool(
        "search",
        "Find relevant supporting web sources using a targeted query. Results whose requested or resolved URLs are already in available_documents are omitted. Results are leads only and must be fetched before they can support a finding.",
        {"type": "object", "additionalProperties": False, "properties": {"query": {"type": "string"}}, "required": ["query"]},
    ),
    tool(
        "fetch",
        "Retrieve a source and inspect its bounded numbered passages. One repeat fetch per requested or resolved URL in available_documents is permitted to redisplay the same stored passages, but is unlikely to add information; further repeats return an error. Use another source for new evidence. Immediately record every useful substantive passage before another tool call; discard sources containing only boilerplate or no useful vulnerability information.",
        {"type": "object", "additionalProperties": False, "properties": {"url": {"type": "string"}}, "required": ["url"]},
    ),
    tool(
        "record_evidence",
        "Immediately after a successful fetch, preserve every distinct, substantive passage that could support a final finding before using another tool or finishing. Use only a fetched document and do not record nvd-description or an evidence ID already in recorded_evidence. Pass a single ID or a list of IDs from this document in passage_id. Use an empty quote_anchor for IDs.",
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {"document_id": {"type": "string"}, "passage_id": _PASSAGE_SELECTOR, "quote_anchor": {"type": "string"}},
            "required": ["document_id", "passage_id", "quote_anchor"],
        },
    ),
    FINISH_TOOL,
]


def research_tools(document_ids: Iterable[str]) -> list[dict[str, Any]]:
    """Expose evidence recording only for documents available in the current session."""
    available_ids = tuple(dict.fromkeys(document_ids))
    selected: list[dict[str, Any]] = []
    for configured_tool in AGENT_TOOLS:
        function = configured_tool["function"]
        if function["name"] != "record_evidence":
            selected.append(configured_tool)
        elif available_ids:
            selected.append(_record_evidence_tool(available_ids))
    return selected


def _record_evidence_tool(document_ids: tuple[str, ...]) -> dict[str, Any]:
    return tool(
        "record_evidence",
        "Immediately after a successful fetch, preserve every distinct, substantive passage from an available fetched document that could support a final finding in one call with a list of passage IDs. Do not record nvd-description or an evidence ID already in recorded_evidence.",
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "document_id": {"type": "string", "enum": list(document_ids)},
                "passage_id": _PASSAGE_SELECTOR,
                "quote_anchor": {"type": "string"},
            },
            "required": ["document_id", "passage_id", "quote_anchor"],
        },
    )
