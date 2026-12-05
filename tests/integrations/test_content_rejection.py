import json
from dataclasses import asdict, replace
from types import SimpleNamespace

import httpx
import pytest

from cve_agent.cache.disk import JsonDiskCache
from cve_agent.cache.web import CachedWebClient
from cve_agent.core.retrieval import FetchFailure
from cve_agent.core.sources import Document
from cve_agent.integrations.content import _ensure_usable_document_content
from cve_agent.integrations.web import WebClient
from tests.support.agent import settings, public_url_policy


@pytest.mark.parametrize('content,category', [
    ('Please hold\nValidating human interface.\nInitializing validation...', 'bot_challenge'),
    ('<html><head><title>Just a moment...</title></head><body><script src="/cdn-cgi/challenge-platform/x"></script></body></html>', 'bot_challenge'),
    ('Verify you are human to continue', 'bot_challenge'),
    ('<html><head><title>Documentation</title></head><body><app-root></app-root><script src="main.js"></script></body></html>', 'application_shell'),
    ('Please enable JavaScript to continue.', 'application_shell'),
])
def test_rejects_challenge_and_application_shell(content, category):
    with pytest.raises(FetchFailure) as error:
        _ensure_usable_document_content(content)
    assert error.value.category == category


def test_legitimate_challenge_article_is_usable():
    _ensure_usable_document_content('<html><body><h1>Analyzing bot challenges</h1><p>This technical article explains CAPTCHA handling and Cloudflare challenge-platform internals with vulnerability details.</p></body></html>')


def test_cached_challenge_never_refetched_or_exposed(tmp_path):
    cache = JsonDiskCache(tmp_path / 'cache')
    url = 'https://fixture.test/report'
    cache.write(cache.path('fetch', url), json.dumps(asdict(Document(url, content='Please hold\nValidating human interface.'))))
    client = CachedWebClient(SimpleNamespace(fetch=lambda _: pytest.fail('must not refetch')), cache, public_url_policy())
    with pytest.raises(FetchFailure, match='bot challenge'):
        client.fetch(url)
    assert not cache.path('fetch', url).exists()


def test_challenge_response_is_not_cached(tmp_path):
    cache = JsonDiskCache(tmp_path / 'cache')
    url = 'https://fixture.test/report'
    http = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, text='Please hold\nValidating human interface.')))
    web = WebClient(replace(settings(tmp_path), web_retry_count=2), http_client=http, url_policy=public_url_policy())
    client = CachedWebClient(web, cache, public_url_policy())
    try:
        with pytest.raises(FetchFailure):client.fetch(url)
        assert not cache.path('fetch', url).exists()
    finally: web.close()


@pytest.mark.parametrize('status,category,scope,attempts', [
    (400, 'request_error', 'url', 1), (401, 'access_denied', 'url', 1),
    (403, 'access_denied', 'url', 1), (404, 'request_error', 'url', 1),
    (405, 'request_error', 'url', 1), (410, 'request_error', 'url', 1),
    (422, 'request_error', 'url', 1), (429, 'rate_limited', 'origin', 3),
    (500, 'server_error', 'origin', 3), (503, 'server_error', 'origin', 3),
])
def test_http_failure_categories_and_logical_redirect_url(tmp_path, monkeypatch, status, category, scope, attempts):
    calls = []
    def respond(request):
        calls.append(request.headers['host'])
        if request.headers['host'] == 'first.test':
            return httpx.Response(302, headers={'location': 'https://second.test/report'})
        return httpx.Response(status)
    monkeypatch.setattr('cve_agent.integrations.web.time.sleep', lambda _: None)
    web = WebClient(replace(settings(tmp_path), web_retry_count=2), http_client=httpx.Client(transport=httpx.MockTransport(respond)), url_policy=public_url_policy())
    try:
        with pytest.raises(FetchFailure) as error:web.fetch('https://first.test/start')
        failure = error.value
        assert (failure.category, failure.http_status, failure.scope) == (category, status, scope)
        assert failure.url == 'https://second.test/report'
        assert calls.count('second.test') == attempts
    finally:web.close()


@pytest.mark.parametrize('exception,category', [(httpx.ReadTimeout, 'timeout'), (httpx.ConnectError, 'network_error')])
def test_network_failure_after_bounded_retries(tmp_path, monkeypatch, exception, category):
    calls = []
    def respond(request):
        calls.append(request)
        raise exception('unavailable', request=request)
    monkeypatch.setattr('cve_agent.integrations.web.time.sleep', lambda _: None)
    web = WebClient(replace(settings(tmp_path), web_retry_count=2), http_client=httpx.Client(transport=httpx.MockTransport(respond)), url_policy=public_url_policy())
    try:
        with pytest.raises(FetchFailure) as error:web.fetch('https://fixture.test/report')
        assert error.value.category == category
        assert error.value.scope == 'origin'
        assert len(calls) == 3
    finally:web.close()


def test_short_advisory_with_analytics_is_not_an_application_shell():
    _ensure_usable_document_content('<html><body><div></div><p>CVE-2024-1234 permits SQL injection.</p><script src="analytics.js"></script></body></html>')


def test_pdf_rejection_remains_url_scoped(tmp_path):
    web = WebClient(settings(tmp_path), http_client=httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, headers={'content-type': 'application/pdf'}, content=b'%PDF-1.7'))), url_policy=public_url_policy())
    try:
        with pytest.raises(FetchFailure) as error:
            web.fetch('https://fixture.test/report.pdf')
        assert error.value.category == 'unsupported_content'
        assert error.value.scope == 'url'
        assert error.value.url == 'https://fixture.test/report.pdf'
    finally:
        web.close()


@pytest.mark.parametrize('header, waits', [
    (None, [5, 10, 20, 40, 60]),
    ('invalid', [5, 10, 20, 40, 60]),
    ('15', [15, 15, 20, 40, 60]),
    ('Thu, 01 Jan 1970 00:00:15 GMT', [15, 15, 20, 40, 60]),
    ('120', []),
])
def test_rate_limited_fetch_waits_between_attempts(tmp_path, monkeypatch, header, waits):
    calls, sleeps = [], []
    def respond(request):
        calls.append(request)
        return httpx.Response(429, headers={'Retry-After': header} if header else {})

    monkeypatch.setattr('cve_agent.integrations.web.time.sleep', sleeps.append)
    monkeypatch.setattr('cve_agent.integrations.http.time.time', lambda: 0)
    with httpx.Client(transport=httpx.MockTransport(respond)) as http:
        web = WebClient(replace(settings(tmp_path), web_retry_count=5),
                        http_client=http, url_policy=public_url_policy())
        with pytest.raises(FetchFailure) as error:
            web.fetch('https://fixture.test/report')
    assert error.value.category == 'rate_limited'
    assert sleeps == waits
    assert len(calls) == len(waits) + 1
