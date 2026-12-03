from dataclasses import replace
import json

import pytest

from cve_agent.classification.budget import create_hybrid_budget_plan
from cve_agent.classification.context import classification_messages
from cve_agent.classification.hybrid import HybridTaxonomyScanner
from cve_agent.core.investigation import InvestigationAspect, InvestigationFinding, InvestigationState
from cve_agent.core.provenance import EvidenceTrace, ProvenanceEvent, SourceAssociation, SourceCandidate, SourceTrace
from cve_agent.core.sources import CVERecord, EvidenceRecord, Passage
from cve_agent.runtime.budget import BudgetPlan, TokenBudget
from cve_agent.runtime.tokens import estimate_tokens
from tests.support.agent import settings
from tests.support.routing import RoutingChat, configured, hierarchy, state as routing_state


def test_bulletin_context_identifies_subject_without_expanding_citable_evidence(tmp_path):
    cve = CVERecord("CVE-2099-1111", "The service exposes a restricted item.")
    source = SourceTrace(
        "source:web:doc", "doc", "Release bulletin", "https://example.test", "https://example.test",
        (), (), SourceAssociation("direct", cve.cve_id, ("content",), ("CVE-2099-2222",)),
        (Passage("doc:p1", "A" * 300 + cve.cve_id), Passage("doc:p2", "An item is exposed."),
         Passage("doc:p3", "CVE-2099-2222: " + "B" * 300)),
    )
    state = InvestigationState(
        findings=[InvestigationFinding(InvestigationAspect.IMPACT, "Item exposure.", ("doc:p2",))],
        evidence=[EvidenceRecord("nvd-description", "nvd", cve.description, "nvd_description"),
                  EvidenceRecord("doc:p2", source.resolved_url, source.passages[1].text, "web")],
    )
    state.provenance.sources.append(source)
    budget = TokenBudget(BudgetPlan(10000, 10000, 1000, 9000), settings(tmp_path))
    messages, evidence = classification_messages(cve, state, {}, "classify", {}, budget)
    payload = json.loads(messages[1]["content"])

    assert payload["attribution"]["check_evidence_ids"] == ["doc:p2"]
    assert [item.evidence_id for item in evidence] == ["nvd-description", "doc:p2"]
    assert [item["evidence_id"] for item in payload["evidence"]] == [item.evidence_id for item in evidence]
    assert payload["evidence"][1]["quote"] == source.passages[1].text
    assert payload["evidence"][1]["section_context"] == {
        "preceding_text": source.passages[0].text[-240:],
        "following_text": source.passages[2].text[:240],
    }
    assert "evidence_note" in payload


@pytest.mark.parametrize("limit", ["request", "remaining"])
def test_optional_context_cannot_displace_finding_linked_evidence(tmp_path, limit):
    cve = CVERecord("CVE-2099-1234", "Summary. " * 1200)
    web = EvidenceRecord("doc:p1", "web", "A distinct independently supported fact.", "web")
    state = InvestigationState(
        findings=[InvestigationFinding(InvestigationAspect.IMPACT, "A fact.", (web.evidence_id,))],
        evidence=[EvidenceRecord("nvd-description", "nvd", cve.description, "nvd_description"), web],
    )
    config = replace(settings(tmp_path), max_input_tokens_per_request=400 if limit == "request" else 10000)
    budget = TokenBudget(BudgetPlan(10000, 10000, 1000, 9000), config)
    if limit == "remaining":
        budget.total_tokens = 9600
    messages, evidence = classification_messages(cve, state, {}, "classify", {}, budget)
    assert evidence == [web]
    payload = json.loads(messages[1]["content"])
    assert [item["evidence_id"] for item in payload["evidence"]] == [web.evidence_id]
    assert "evidence_note" not in payload
    request = {"messages": messages, "response_format": {}}
    assert estimate_tokens(request) < 400
    assert budget.admit("classification", request) > 0


def test_quote_with_foreign_cve_without_provenance_remains_attributed(tmp_path):
    cve = CVERecord("CVE-2099-1234", "Short report.")
    quote = "The later outage was attributed to cve-2099-5678."
    state = InvestigationState(evidence=[EvidenceRecord("e", "web", quote, "web")])
    budget = TokenBudget(BudgetPlan(10000, 10000, 1000, 9000), settings(tmp_path))
    messages, evidence = classification_messages(cve, state, {}, "classify", {}, budget)
    payload = json.loads(messages[1]["content"])
    assert payload["attribution"]["check_evidence_ids"] == ["e"]
    assert "section_context" not in payload["evidence"][0]
    assert len(evidence) == 1


def test_direct_and_routed_decisions_can_cite_the_restored_description(tmp_path):
    cve = CVERecord("CVE-2099-1111", "An independent consequence affects this component.")
    investigation = routing_state()
    nvd = EvidenceRecord("nvd-description", "nvd", cve.description, "nvd_description")
    investigation.evidence.append(nvd)
    responses = RoutingChat({"ROOT": ("supported", 0.9)}, binary_supported={"LEAF"})
    seen = []

    def chat(context, budget, stage, **request):
        payload = json.loads(request["messages"][1]["content"])
        seen.append([item["evidence_id"] for item in payload["evidence"]])
        response = responses(context, budget, stage, **request)
        message = response.choices[0].message
        decoded = json.loads(message.content)
        for label in decoded.get("decisions", decoded.get("supported", [])):
            for association in label["evidence"]:
                association["evidence_id"] = nvd.evidence_id
        message.content = json.dumps(decoded)
        return response

    config = configured(tmp_path)
    taxonomy = hierarchy()
    budget = TokenBudget(create_hybrid_budget_plan(taxonomy, config), config)
    outcome = HybridTaxonomyScanner(config, chat).scan(cve, taxonomy, investigation, budget, lambda: None)
    assert outcome.complete
    assert seen == [["nvd-description", "e-1"], ["nvd-description", "e-1"]]
    assert [item.label for item in outcome.candidates] == ["ROOT", "LEAF"]
    assert all(item.evidence[0].quote == cve.description for item in outcome.candidates)


def test_budget_closing_findings_keep_the_original_fallback_quotes(tmp_path):
    state = routing_state()
    additional = EvidenceRecord("advisory:p3", "web", "A separate condition is documented.", "web")
    state.evidence.append(additional)
    state.provenance.events.append(ProvenanceEvent(
        "event-2", "finish_investigation", "success", {"fallback_reason": "research_budget_close"},
    ))
    budget = TokenBudget(BudgetPlan(10000, 10000, 1000, 9000), settings(tmp_path))
    messages, evidence = classification_messages(CVERecord("VULN-1", ""), state, {}, "classify", {}, budget)
    payload = json.loads(messages[1]["content"])
    assert payload["vulnerability_profile"]["findings"]
    assert evidence == state.evidence
    assert payload["evidence"][-1]["quote"] == additional.quote


@pytest.mark.parametrize("linked_reference", [False, True])
def test_search_source_review_uses_recorded_paths_without_changing_citations(tmp_path, linked_reference):
    cve = CVERecord("CVE-2099-1111", "A defect was reported.")
    state = InvestigationState(evidence=[EvidenceRecord("doc:p1", "https://example.test", "Documented effect.", "web")])
    ledger = state.provenance
    url = state.evidence[0].url
    ledger.candidates.append(SourceCandidate("s1", "web_search", url))
    if linked_reference:
        ledger.candidates.append(SourceCandidate("r1", "nvd_reference", url, tags=("Vendor Advisory",)))
    ledger.sources.append(SourceTrace(
        "source:web:doc", "doc", "Technical bulletin", url, url, (), tuple(c.candidate_id for c in ledger.candidates),
        SourceAssociation("direct", cve.cve_id),
    ))
    ledger.evidence.append(EvidenceTrace("doc:p1", "source:web:doc", "doc:p1", "passage_id"))
    config = settings(tmp_path)
    budget = TokenBudget(BudgetPlan(10000, 10000, 0, 10000), config)
    messages, selected = classification_messages(cve, state, {}, "classify", {}, budget)
    payload = json.loads(messages[1]["content"])
    assert selected == state.evidence
    assert payload["evidence"][0]["quote"] == "Documented effect."
    if linked_reference:
        assert "source_review" not in payload
        return
    assert payload["source_review"]["sources"] == [{
        "evidence_ids": ["doc:p1"], "title": "Technical bulletin", "discovery": ["web_search"], "reference_tags": [],
    }]
    budget.total_tokens = 10000 - config.max_tokens - estimate_tokens({"messages": messages, "response_format": {}}) + 1
    messages, selected = classification_messages(cve, state, {}, "classify", {}, budget)
    assert "source_review" not in json.loads(messages[1]["content"])
    assert selected == state.evidence
