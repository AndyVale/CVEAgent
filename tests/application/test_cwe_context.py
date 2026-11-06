import json
from dataclasses import replace

from cve_agent.application.cwe_context import build_cwe_context
from cve_agent.core.sources import CVERecord
from cve_agent.core.investigation import InvestigationState
from cve_agent.investigation.context import _ResearchContextSerializer
from cve_agent.runtime.tokens import estimate_tokens


def test_deterministic_context_provenance_and_research_budget():
    cve = CVERecord('CVE-2024-1234', '', metadata={'nvd_cwe_ids': ['CWE-79']})
    definition = {'status': 'resolved', 'name': 'Example name', 'description': 'Example definition.', 'definition_source': 'https://cwe-api.mitre.org/api/v1/cwe/weakness/79'}
    context = build_cwe_context(cve, lambda _: definition)
    assert context == build_cwe_context(cve, lambda _: definition)
    assert context['text'].splitlines()[1] == 'CWE-79 — Name: Example name Description: Example definition.'
    assert 'not independently verified findings' in context['text']
    assert 'alone do not establish' in context['text']
    assert context['association_source'] == 'https://nvd.nist.gov/vuln/detail/CVE-2024-1234'
    assert context['entries'][0]['definition_source'] == definition['definition_source']
    state = InvestigationState()
    def render(record):
        return _ResearchContextSerializer(record).render(state, {}, [], turn=1, searches=0, fetches=0, max_turns=2, max_searches=2, max_fetches=2)
    enriched = replace(cve, metadata={**cve.metadata, 'nvd_cwe_context': context})
    assert json.loads(render(enriched))['cve']['metadata']['nvd_cwe_context'] == context
    assert estimate_tokens(render(enriched)) > estimate_tokens(render(cve))
    assert state.evidence == []


def test_missing_and_unresolved_assignments():
    empty = build_cwe_context(CVERecord('CVE-2024-1234', ''), lambda _: (_ for _ in ()).throw(AssertionError()))
    assert empty['entries'] == []
    assert 'no valid CWE assignments' in empty['text']
    cve = CVERecord('CVE-2024-1234', '', metadata={'nvd_cwe_ids': ['CWE-999999']})
    context = build_cwe_context(cve, lambda _: {'status': 'unresolved'})
    assert 'CWE-999999 — Definition unavailable (unresolved).' in context['text']
    assert 'Name:' not in context['text']
