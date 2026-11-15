from io import BytesIO
import urllib.error

import pytest

from cve_agent.core.config import load_settings
from cve_agent.integrations.nvd import NVDClient
import cve_agent.integrations.nvd as adapters


def test_nvd_client_normalizes_and_verifies_response_identifier(monkeypatch):
    requested_urls = []

    def request_json(url, *_args, **_kwargs):
        requested_urls.append(url)
        return {"vulnerabilities": [{"cve": {"id": "CVE-2024-12345", "descriptions": []}}]}

    monkeypatch.setattr(adapters, "_request_json", request_json)
    record = NVDClient(load_settings("config.example.toml")).get_cve("cve-2024-12345")

    assert record.cve_id == "CVE-2024-12345"
    assert "CVE-2024-12345" in requested_urls[0]


def test_nvd_client_rejects_mismatched_response_identifier(monkeypatch):
    monkeypatch.setattr(
        adapters,
        "_request_json",
        lambda *_args, **_kwargs: {
            "vulnerabilities": [{"cve": {"id": "CVE-2024-9999", "descriptions": []}}]
        },
    )

    with pytest.raises(LookupError, match="returned CVE-2024-9999"):
        NVDClient(load_settings("config.example.toml")).get_cve("CVE-2024-12345")


@pytest.mark.parametrize("status", [400, 401, 403, 404, 422])
def test_nvd_permanent_http_error_is_not_retried(monkeypatch, status):
    attempts = []

    def fail(_request, *, timeout):
        attempts.append(timeout)
        raise urllib.error.HTTPError("https://nvd.test", status, "permanent", {}, None)

    monkeypatch.setattr(adapters.urllib.request, "urlopen", fail)
    monkeypatch.setattr(adapters.time, "sleep", lambda _seconds: pytest.fail("unexpected retry"))

    with pytest.raises(urllib.error.HTTPError) as error:
        adapters._request_json("https://nvd.test", timeout=5, retries=2)

    assert error.value.code == status
    assert attempts == [5]


@pytest.mark.parametrize("status", [408, 425, 429, 500, 503])
def test_nvd_transient_http_error_is_retried(monkeypatch, status):
    attempts = []
    sleeps = []

    def respond(_request, *, timeout):
        attempts.append(timeout)
        if len(attempts) == 1:
            raise urllib.error.HTTPError("https://nvd.test", status, "transient", {}, None)
        return BytesIO(b'{"vulnerabilities": []}')

    monkeypatch.setattr(adapters.urllib.request, "urlopen", respond)
    monkeypatch.setattr(adapters.time, "sleep", sleeps.append)

    assert adapters._request_json("https://nvd.test", timeout=5, retries=2) == {"vulnerabilities": []}
    assert attempts == [5, 5]
    assert sleeps == ([30.0] if status == 429 else [0.2])


def test_nvd_network_timeout_exhausts_bounded_retries(monkeypatch):
    attempts = []
    sleeps = []

    def timeout(_request, *, timeout):
        attempts.append(timeout)
        raise TimeoutError("network timeout")

    monkeypatch.setattr(adapters.urllib.request, "urlopen", timeout)
    monkeypatch.setattr(adapters.time, "sleep", sleeps.append)

    with pytest.raises(TimeoutError):
        adapters._request_json("https://nvd.test", timeout=5, retries=2)

    assert attempts == [5, 5, 5]
    assert sleeps == [0.2, 0.4]


def test_nvd_cwe_normalization_deduplication_and_placeholders(monkeypatch):
    values = [' cwe-079 ', 'CWE-79', 'CWE-120', 'NVD-CWE-noinfo', 'NVD-CWE-Other', 'CWE-0', 'CWE--1', 'CWE-79 extra', None]
    monkeypatch.setattr(adapters, '_request_json', lambda *args, **kwargs: {'vulnerabilities': [{'cve': {
        'id': 'CVE-2024-12345', 'weaknesses': [
            {'description': [{'value': value} for value in values]},
            {'description': [{'value': 'CWE-120'}]}, None, {'description': None},
        ],
    }}]})
    record = NVDClient(load_settings('config.example.toml')).get_cve('CVE-2024-12345')
    assert record.metadata['nvd_cwe_ids'] == ['CWE-79', 'CWE-120']


@pytest.fixture
def fake_clock(monkeypatch):
    class Clock:
        now = 100.0
        sleeps = []

        def sleep(self, seconds):
            self.sleeps.append(seconds)
            self.now += seconds
    clock = Clock()
    monkeypatch.setattr(adapters.time, 'monotonic', lambda: clock.now)
    monkeypatch.setattr(adapters.time, 'sleep', clock.sleep)
    monkeypatch.setattr(adapters.time, 'time', lambda: 0)
    monkeypatch.setattr(adapters, '_nvd_request_gate', adapters._NVDRequestGate())
    return clock


def test_nvd_paces_retries_and_separate_clients(monkeypatch, fake_clock):
    starts = []
    def respond(request, **kwargs):
        starts.append(fake_clock.now)
        if len(starts) == 1:
            raise urllib.error.HTTPError(request.full_url, 503, 'busy', {}, None)
        return BytesIO(b'{"vulnerabilities":[{"cve":{"id":"CVE-2024-12345"}}]}')
    monkeypatch.setattr(adapters.urllib.request, 'urlopen', respond)
    settings = load_settings('config.example.toml')
    NVDClient(settings).get_cve('CVE-2024-12345')
    NVDClient(settings).get_cve('CVE-2024-12345')
    assert starts == pytest.approx([100, 106.1, 112.2])


def test_throttle_cooldown_survives_exhausted_retries(monkeypatch, fake_clock):
    starts = []
    def respond(request, **kwargs):
        starts.append(fake_clock.now)
        if len(starts) == 1:
            raise urllib.error.HTTPError(request.full_url, 429, 'throttled', {}, None)
        return BytesIO(b'{}')
    monkeypatch.setattr(adapters.urllib.request, 'urlopen', respond)
    gate = adapters._nvd_request_gate
    with pytest.raises(urllib.error.HTTPError):
        adapters._request_json('https://nvd.test', 5, 0, request_gate=gate)
    adapters._request_json('https://nvd.test/next-cve', 5, 0, request_gate=gate)
    assert starts == [100, 130]


@pytest.mark.parametrize('header,expected', [('45', 45), ('Thu, 01 Jan 1970 00:00:50 GMT', 50), ('invalid', 30), ('-1', 30)])
def test_retry_after_seconds_dates_and_invalid_headers(monkeypatch, fake_clock, header, expected):
    count = 0
    def respond(request, **kwargs):
        nonlocal count
        count += 1
        if count == 1:
            raise urllib.error.HTTPError(request.full_url, 429, 'throttled', {'Retry-After': header}, None)
        return BytesIO(b'{}')
    monkeypatch.setattr(adapters.urllib.request, 'urlopen', respond)
    assert adapters._request_json('https://nvd.test', 5, 1) == {}
    assert fake_clock.sleeps == [expected]


def test_long_server_cooldown_fails_without_early_retry_or_long_sleep(monkeypatch, fake_clock):
    attempts = []
    def respond(request, **kwargs):
        attempts.append(fake_clock.now)
        raise urllib.error.HTTPError(request.full_url, 503, 'busy', {'Retry-After': '120'}, None)
    monkeypatch.setattr(adapters.urllib.request, 'urlopen', respond)
    gate = adapters._nvd_request_gate
    with pytest.raises(urllib.error.HTTPError):
        adapters._request_json('https://nvd.test', 5, 2, request_gate=gate)
    with pytest.raises(TimeoutError, match='cooldown active'):
        adapters._request_json('https://nvd.test/next-cve', 5, 2, request_gate=gate)
    assert attempts == [100]
    assert fake_clock.sleeps == []
    fake_clock.now += 120
    gate.wait()


def test_cwe_failure_logs_identify_catalogue(monkeypatch, caplog):
    def fail(request, **kwargs):
        raise urllib.error.HTTPError(request.full_url, 503, 'busy', {}, None)
    monkeypatch.setattr(adapters.urllib.request, 'urlopen', fail)
    with pytest.raises(urllib.error.HTTPError):
        adapters._request_json('https://cwe.test', 5, 0, service='CWE catalogue')
    assert 'CWE catalogue request failed' in caplog.text
