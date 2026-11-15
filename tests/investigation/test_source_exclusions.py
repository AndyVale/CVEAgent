from types import SimpleNamespace
from dataclasses import replace
import json

import pytest

from cve_agent.core.investigation import InvestigationState
from cve_agent.core.retrieval import FetchFailure
from cve_agent.core.sources import CVERecord, Document, SearchResult
from cve_agent.investigation.context import _ResearchContextSerializer, build_research_context
from cve_agent.investigation.session import ResearchSession
from cve_agent.investigation.tools import ResearchToolExecutor
from tests.support.agent import settings


@pytest.mark.parametrize('category,status,scope', [
    ('bot_challenge', None, 'url'), ('application_shell', None, 'url'),
    ('request_error', 404, 'url'), ('access_denied', 403, 'url'),
    ('server_error', 503, 'origin'), ('rate_limited', 429, 'origin'),
    ('timeout', None, 'origin'), ('network_error', None, 'origin'),
])
def test_exclusions_filter_search_and_suppress_fetch_without_quota(tmp_path, category, status, scope):
    calls = []
    def fetch(url):
        calls.append(url)
        raise FetchFailure(category, 'unusable response', url='https://blocked.test/report', http_status=status, scope=scope)
    web = SimpleNamespace(fetch=fetch, search=lambda _: [
        SearchResult('bad', 'https://blocked.test/report'),
        SearchResult('same origin', 'https://blocked.test/alternative'),
        SearchResult('good', 'https://other.test/report'),
    ])
    executor = ResearchToolExecutor(replace(settings(tmp_path), max_fetch_calls=8), web)
    state, session = InvestigationState(), ResearchSession()
    result = executor.execute('fetch', {'url': 'https://alias.test/start'}, state, session)
    assert result['failure']['http_status'] == status
    assert 'passages' not in result and not session.documents and not state.evidence
    state.tool_history.append(executor.tool_event('fetch', {'url': 'https://alias.test/start'}, result))
    for url in ['https://alias.test/start', 'https://blocked.test/report']:
        assert executor.execute('fetch', {'url': url}, state, session)['suppressed']
    search = executor.execute('search', {'query': 'advisory'}, state, session)
    assert search['excluded_results_omitted'] == (2 if scope == 'origin' else 1)
    assert len(calls) == 1 and session.fetches == 1
    assert not executor._excluded('https://blocked.test:8443/report', session)
    assert not executor._excluded('http://blocked.test/report', session)
    assert not executor._excluded('https://blocked.test/report', ResearchSession())
    if scope == 'origin':
        assert executor.execute('fetch', {'url': 'https://blocked.test/new'}, state, session)['suppressed']
        assert len(calls) == 1 and session.fetches == 1
    else:
        executor.execute('fetch', {'url': 'https://blocked.test/corrected'}, state, session)
        assert len(calls) == 2 and session.fetches == 2
    kwargs = dict(turn=1, searches=1, fetches=1, max_turns=10, max_searches=5, max_fetches=8)
    rendered = json.loads(_ResearchContextSerializer(CVERecord('CVE-2024-1234', '')).render(state, {}, [], **kwargs))
    assert rendered['source_exclusions'] == [result['failure']]
    assert build_research_context(CVERecord('CVE-2024-1234', ''), state, {}, **kwargs)['source_exclusions'] == [result['failure']]


def test_origin_exclusion_does_not_discard_already_available_document(tmp_path):
    executor = ResearchToolExecutor(settings(tmp_path), SimpleNamespace(fetch=lambda _: pytest.fail('no network')))
    session, state = ResearchSession(), InvestigationState()
    session.documents['doc'] = Document('https://fixture.test/good', content='Previously retrieved evidence.', document_id='doc')
    executor._exclude_failure(FetchFailure('server_error', 'unavailable', url='https://fixture.test/down', scope='origin'), 'https://fixture.test/down', session)
    result = executor.execute('fetch', {'url': 'https://fixture.test/good'}, state, session)
    assert result['reused'] and result['passages']
    assert session.fetches == 0
