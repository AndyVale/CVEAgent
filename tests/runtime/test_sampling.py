from dataclasses import replace
from types import SimpleNamespace

import pytest

from cve_agent.core.config import load_settings
from cve_agent.runtime.budget import BudgetPlan, TokenBudget
from cve_agent.runtime.model import BudgetedModelCall


@pytest.mark.parametrize('temperature,top_p', [(None, None), (0.0, None), (None, 0.9), (0.0, 1.0)])
def test_sampling_parameters_are_sent_only_when_configured(temperature, top_p):
    settings = replace(load_settings('config.example.toml'), temperature=temperature, top_p=top_p)
    requests = []
    def create(**request):
        requests.append(request)
        return SimpleNamespace(
            choices=[SimpleNamespace(finish_reason='stop')],
            usage=SimpleNamespace(model_dump=lambda: {'prompt_tokens': 20, 'completion_tokens': 4, 'total_tokens': 24}),
        )
    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    budget = TokenBudget(BudgetPlan(10000, 11500, 1000, 9000), settings)
    BudgetedModelCall(settings, client)('fixture', budget, 'investigation', messages=[])
    request = requests[0]
    for key, value in [('temperature', temperature), ('top_p', top_p)]:
        if value is None:
            assert key not in request
        else:
            assert request[key] == value
    assert budget.total_tokens == 24
