"""Exercise classification validators after the Anthropic wire-schema translation."""
from dataclasses import replace
from types import SimpleNamespace
import json

import pytest

from cve_agent.classification.exhaustive import ExhaustiveTaxonomyScanner
from cve_agent.classification.hybrid import HybridTaxonomyScanner, RoutingResponseError
from cve_agent.classification.responses import ClassificationResponseError
from cve_agent.classification.taxonomy import TaxonomyChunk, build_taxonomy_tree
from cve_agent.core.config import load_settings
from cve_agent.core.investigation import InvestigationState
from cve_agent.core.sources import CVERecord, EvidenceRecord
from cve_agent.core.taxonomy import Taxonomy, TaxonomyLabel
from cve_agent.runtime.budget import BudgetPlan, TokenBudget
from cve_agent.runtime.model import BudgetedModelCall


@pytest.mark.parametrize('routing', [False, True])
@pytest.mark.parametrize('invalid', [None, 'confidence', 'empty_explanation', 'unknown_evidence', 'missing_evidence'])
def test_scanners_validate_provider_responses_after_schema_translation(routing, invalid):
    settings = replace(load_settings('config.example.toml'), endpoint='https://api.anthropic.com/v1/', temperature=None, top_p=None, llm_min_request_interval=0)
    taxonomy = Taxonomy((TaxonomyLabel('ROOT', 'Root', 'Fixture definition.'),))
    state = InvestigationState(evidence=[EvidenceRecord('e-1', 'https://fixture.test', 'Fixture evidence.', 'web')])
    record = {'label': 'ROOT', 'confidence': 0.8, 'evidence': [{'evidence_id': 'e-1', 'explanation': 'Direct support.'}]}
    if routing:
        record.update(decision='supported', explanation='Direct support.')
    if invalid == 'confidence':record['confidence'] = 1.5
    if invalid == 'empty_explanation':record['evidence'][0]['explanation'] = ' '
    if invalid == 'unknown_evidence':record['evidence'][0]['evidence_id'] = 'invented'
    if invalid == 'missing_evidence':record['evidence'] = []
    calls = []
    def create(**request):
        calls.append(request)
        schema = request['response_format']['json_schema']['schema']
        key = 'decisions' if routing else 'supported'
        confidence = schema['properties'][key]['items']['properties']['confidence']
        assert 'minimum' not in confidence and 'maximum' not in confidence
        assert 'minimum=0' in confidence['description']
        payload = {'level_id': 1, 'decisions': [record]} if routing else {'chunk_id': 1, 'supported': [record]}
        return SimpleNamespace(choices=[SimpleNamespace(finish_reason='stop', message=SimpleNamespace(content=json.dumps(payload)))], usage=SimpleNamespace(model_dump=lambda: {'prompt_tokens': 20, 'completion_tokens': 5, 'total_tokens': 25}))
    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    chat = BudgetedModelCall(settings, client)
    budget = TokenBudget(BudgetPlan(20000, 23000, 5000, 15000), settings)
    cve = CVERecord('CVE-2024-1234', '')
    def classify():
        if routing:
            return HybridTaxonomyScanner(settings, chat)._route_chunk(cve, taxonomy, build_taxonomy_tree(taxonomy), 1, taxonomy.labels, state, budget)
        chunk = TaxonomyChunk(1, taxonomy.labels)
        return ExhaustiveTaxonomyScanner(chat, (chunk,))._classify_chunk(cve, chunk, state, budget)
    if invalid:
        with pytest.raises(RoutingResponseError if routing else ClassificationResponseError):
            classify()
        assert len(calls) == 2  # One bounded correction, then fail closed.
    else:
        assert len(classify()) == 1
        assert len(calls) == 1
