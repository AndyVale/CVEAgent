from dataclasses import replace
import json
import time

import pytest

from cve_agent.core.investigation import InvestigationState
from cve_agent.core.sources import CVERecord, Document, EvidenceRecord
from cve_agent.investigation.runner import ResearchRunner
from cve_agent.runtime.budget import BudgetPlan, TokenBudget
from tests.support.agent import FixtureWeb, Message, ToolCall, finish_arguments, response, settings


@pytest.mark.parametrize("large_page", [False, True])
def test_budget_close_keeps_verified_findings_for_classification(tmp_path, large_page):
    configured = replace(settings(tmp_path), max_preview_chars=20_000)
    budget = TokenBudget(BudgetPlan(25_000, 28_000, 5_000, 20_000), configured)
    cve = CVERecord("CVE-2099-11111", "A malformed document causes the reader process to stop.")
    state = InvestigationState(evidence=[EvidenceRecord("nvd-description", "nvd", cve.description, "nvd_description")])

    class Web(FixtureWeb):
        def fetch(self, url):
            return Document(url, "Advisory", cve.description * (350 if large_page else 1), document_id="advisory")

    def chat(context, budget, stage, **request):
        assert stage == "investigation"
        budget.admit(stage, request)
        if request["tool_choice"] == "auto":
            assert not state.tool_history
            budget.total_tokens = budget.plan.investigation_limit - 2600
            return response(Message([ToolCall("fetch", "fetch", {"url": "https://fixture.test/advisory"})]))
        assert [x["function"]["name"] for x in request["tools"]] == ["finish_investigation"]
        assert request["tool_choice"]["function"]["name"] == "finish_investigation"
        data = json.loads(request["messages"][1]["content"])
        assert data["cve_id"] == cve.cve_id
        assert data["recorded_evidence"][0]["quote"] == cve.description
        assert ("latest_source" in data) == (not large_page)
        args = finish_arguments("nvd-description", mechanism_supported=False)
        args["findings"].append({"aspect": "impact", "statement": "The reader stops.", "evidence_ids": ["advisory:p1"]})
        return response(Message([ToolCall("finish", "finish_investigation", args)]))

    outcome = ResearchRunner(configured, Web(), chat).run(cve, state, budget, time.monotonic(), lambda: None)
    assert not outcome.complete
    assert outcome.stop_reason == "token_budget"
    assert outcome.turns == 2
    assert outcome.findings[0].evidence_ids == ("nvd-description",)
    assert outcome.promoted_evidence == (0 if large_page else 1)
    assert outcome.discarded_findings == (1 if large_page else 0)
    assert state.provenance.events[-1].details["fallback_reason"] == "research_budget_close"


@pytest.mark.parametrize("remaining", [0, 2600])
def test_unusable_closing_turn_preserves_partial_outcome_and_reserve(tmp_path, remaining):
    configured = settings(tmp_path)
    budget = TokenBudget(BudgetPlan(25_000, 28_000, 5_000, 20_000), configured)
    cve = CVERecord("CVE-2099-22222", "The affected reader stops.")
    state = InvestigationState(evidence=[EvidenceRecord("nvd-description", "nvd", cve.description, "nvd_description")])
    requests = []

    def chat(context, budget, stage, **request):
        assert stage == "investigation"
        budget.admit(stage, request)
        requests.append(request)
        if len(requests) == 1:
            budget.total_tokens = budget.plan.investigation_limit - remaining
            return response(Message([ToolCall("search", "search", {"query": "reader vendor advisory"})]))
        assert len(requests) == 2
        # A provider ignoring the restricted tool choice cannot trigger another search.
        return response(Message([ToolCall("invalid", "search", {"query": "unrequested"})]))

    outcome = ResearchRunner(configured, FixtureWeb(), chat).run(cve, state, budget, time.monotonic(), lambda: None)
    assert outcome.stop_reason == "token_budget"
    assert not outcome.complete and not outcome.findings
    assert len(requests) == (1 if remaining == 0 else 2)
    assert len(state.tool_history) == 1
