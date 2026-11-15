import urllib.error
import pytest
from cve_agent.core.config import load_settings
from cve_agent.integrations.cwe import CWECatalogue
import cve_agent.integrations.cwe as adapter


def test_catalogue_validation_and_reuse(monkeypatch):
    calls = []
    def retrieve(*args, **kwargs):
        calls.append(args)
        return {'Weaknesses': [{'ID': '79', 'Name': ' Example\nname ', 'Description': ' Definition\n text. '}]}
    monkeypatch.setattr(adapter, '_request_json', retrieve)
    catalogue = CWECatalogue(load_settings('config.example.toml'))
    result = catalogue.resolve('CWE-79')
    assert result['name'] == 'Example name'
    assert result['description'] == 'Definition text.'
    assert result['status'] == 'resolved'
    assert catalogue.resolve('CWE-79') == result
    assert len(calls) == 1
    assert catalogue.resolve('CWE-80')['status'] == 'unresolved'


@pytest.mark.parametrize('payload', [{}, {'Weaknesses': []}, {'Weaknesses': [{'ID': '79', 'Name': 'name'}]}, None])
def test_catalogue_missing_definition(monkeypatch, payload):
    monkeypatch.setattr(adapter, '_request_json', lambda *args, **kwargs: payload)
    result = CWECatalogue(load_settings('config.example.toml')).resolve('CWE-79')
    assert result['status'] != 'resolved'
    assert 'name' not in result and 'description' not in result


@pytest.mark.parametrize('error,status', [(TimeoutError(), 'retrieval_failed'), (ValueError(), 'retrieval_failed'), (urllib.error.HTTPError('', 404, '', {}, None), 'unresolved'), (urllib.error.HTTPError('', 503, '', {}, None), 'retrieval_failed')])
def test_catalogue_retrieval_failures(monkeypatch, error, status):
    def fail(*args, **kwargs):
        raise error
    monkeypatch.setattr(adapter, '_request_json', fail)
    result = CWECatalogue(load_settings('config.example.toml')).resolve('CWE-79')
    assert result['status'] == status
    assert 'description' not in result
