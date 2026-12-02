from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import pytest

from cve_agent.classification.schemas import classification_response_format, hierarchy_routing_response_format
from cve_agent.core.config import load_settings
from cve_agent.investigation.schemas import research_tools
from cve_agent.runtime.budget import BudgetPlan, TokenBudget
from cve_agent.runtime.compatibility import prepare_request
from cve_agent.runtime.model import BudgetedModelCall
from cve_agent.runtime.tokens import estimate_tokens


ENDPOINT = 'https://api.anthropic.com/v1/'


@pytest.mark.parametrize('response_format', [classification_response_format(), hierarchy_routing_response_format(allowed_ids=['ROOT'])])
def test_anthropic_response_schemas_preserve_structure_and_describe_removed_constraints(response_format):
    original = deepcopy(response_format)
    result = prepare_request(ENDPOINT, {'response_format': response_format})['response_format']
    schema = result['json_schema']['schema']
    item_key = 'supported' if 'supported' in schema['properties'] else 'decisions'
    item = schema['properties'][item_key]['items']
    confidence = item['properties']['confidence']
    assert confidence['type'] == 'number'
    assert 'minimum' not in confidence and 'maximum' not in confidence
    assert 'minimum=0' in confidence['description'] and 'maximum=1' in confidence['description']
    assert item['required'] == original['json_schema']['schema']['properties'][item_key]['items']['required']
    assert item['additionalProperties'] is False
    assert result['json_schema']['strict'] is True
    if item_key == 'decisions':
        assert item['properties']['label']['enum'] == ['ROOT']
    else:
        assert item['properties']['evidence']['minItems'] == 1
    assert response_format == original


def test_nested_tool_schema_constraints_and_keyword_named_properties():
    tools = research_tools(['document-1'])
    original = deepcopy(tools)
    result = prepare_request(ENDPOINT, {'tools': tools})['tools']
    finish = next(tool['function']['parameters'] for tool in result if tool['function']['name'] == 'finish_investigation')
    assert 'maxItems' not in finish['properties']['findings']
    assert 'maxItems=10' in finish['properties']['findings']['description']
    assert finish['properties']['findings']['items']['properties']['evidence_ids']['minItems'] == 1
    assert tools == original
    response = {'type': 'json_schema', 'json_schema': {'schema': {
        'type': 'object', 'properties': {'minimum': {'type': 'number', 'minimum': 0, 'description': 'Keep this description.'}},
    }}}
    adapted = prepare_request(ENDPOINT, {'response_format': response})['response_format']['json_schema']['schema']
    assert adapted['properties']['minimum']['description'].startswith('Keep this description.')
    assert 'minimum' not in adapted['properties']['minimum']


@pytest.mark.parametrize('endpoint', ['https://api.openai.com/v1', 'https://openrouter.ai/api/v1', 'https://generativelanguage.googleapis.com/v1beta/openai/', 'https://api.anthropic.com.example.test/v1'])
def test_other_endpoints_are_not_transformed(endpoint):
    request = {'response_format': classification_response_format(), 'tools': research_tools([]), 'messages': []}
    assert prepare_request(endpoint, request) is request


def test_transformed_request_used_for_admission_sending_and_usage(monkeypatch):
    settings = replace(load_settings('config.example.toml'), endpoint=ENDPOINT, temperature=None, top_p=None)
    original = {'messages': [], 'response_format': classification_response_format()}
    requests, admitted, recorded = [], [], []
    budget = TokenBudget(BudgetPlan(10000, 11500, 1000, 9000), settings)
    admit, record = budget.admit, budget.record
    def capture_admit(stage, request):
        admitted.append(deepcopy(request))
        return admit(stage, request)
    def capture_record(response, request):
        recorded.append(deepcopy(request))
        record(response, request)
    monkeypatch.setattr(budget, 'admit', capture_admit)
    monkeypatch.setattr(budget, 'record', capture_record)
    response = SimpleNamespace(choices=[SimpleNamespace(finish_reason='stop')], usage=SimpleNamespace(model_dump=lambda: {'prompt_tokens': 20, 'completion_tokens': 4, 'total_tokens': 24}))
    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=lambda **request: requests.append(request) or response)))
    BudgetedModelCall(settings, client)('fixture', budget, 'classification', **original)
    expected = prepare_request(ENDPOINT, original)
    assert admitted == recorded == [expected]
    assert requests[0]['response_format'] == expected['response_format']
    assert 'temperature' not in requests[0] and 'top_p' not in requests[0]
    assert estimate_tokens(expected) != estimate_tokens(original)
    assert 'minimum' in original['response_format']['json_schema']['schema']['properties']['supported']['items']['properties']['confidence']
