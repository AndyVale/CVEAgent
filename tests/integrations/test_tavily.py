from dataclasses import replace

import pytest
import httpx

from cve_agent.core.sources import SearchResult
from cve_agent.integrations.tavily import TavilySearchProvider
from tests.support.agent import settings


def test_tavily_search_provider_maps_results(tmp_path):
    configured = settings(tmp_path).__class__(**{**settings(tmp_path).__dict__, "tavily_api_key": "fixture-key"})
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"results": [{"title": "Advisory", "url": "https://fixture.test/advisory", "content": "memory corruption"}]}))
    results = TavilySearchProvider(configured, http_client=httpx.Client(transport=transport)).search("VULN-1")
    assert results == [SearchResult("Advisory", "https://fixture.test/advisory", "memory corruption")]


@pytest.mark.parametrize("status", [400, 401, 403, 422, 432, 433])
def test_permanent_search_errors_do_not_retry(tmp_path, caplog, status):
    calls = []

    def respond(request):
        calls.append(request)
        return httpx.Response(status)

    config = replace(settings(tmp_path), tavily_api_key="fixture-key", web_retry_count=5)
    with httpx.Client(transport=httpx.MockTransport(respond)) as http:
        provider = TavilySearchProvider(config, http)
        for query in ["first", "second"]:
            with pytest.raises((httpx.HTTPStatusError, RuntimeError)):
                provider.search(query)
    assert len(calls) == (1 if status in {401, 432, 433} else 2)
    assert f"status={status}" in caplog.text


@pytest.mark.parametrize("status", [429, 434, 503])
def test_transient_search_errors_allow_five_retries(tmp_path, monkeypatch, status):
    delays = []
    monkeypatch.setattr("cve_agent.integrations.tavily.time.sleep", delays.append)

    def respond(request):
        if len(delays) == 5:
            return httpx.Response(200, json={"results": []})
        return httpx.Response(status, headers={"Retry-After": "7"})

    config = replace(settings(tmp_path), tavily_api_key="fixture-key", web_retry_count=5)
    with httpx.Client(transport=httpx.MockTransport(respond)) as http:
        assert TavilySearchProvider(config, http).search("test") == []
    assert delays == [7] * 5


def test_long_retry_after_applies_to_following_search(tmp_path):
    calls = []

    def respond(request):
        calls.append(request)
        return httpx.Response(429, headers={"Retry-After": "180"})

    config = replace(settings(tmp_path), tavily_api_key="fixture-key", web_retry_count=5)
    with httpx.Client(transport=httpx.MockTransport(respond)) as http:
        provider = TavilySearchProvider(config, http)
        with pytest.raises(httpx.HTTPStatusError):
            provider.search("first")
        with pytest.raises(RuntimeError, match="cooldown"):
            provider.search("second")
    assert len(calls) == 1
