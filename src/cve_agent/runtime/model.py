from __future__ import annotations

from typing import Any
import logging
from urllib.parse import urlsplit

from openai import APIStatusError, OpenAI

from cve_agent.core.config import Settings
from cve_agent.runtime.budget import BudgetExceeded, TokenBudget
from cve_agent.runtime.compatibility import prepare_request
from cve_agent.runtime.diagnostics import redact_secrets
from cve_agent.runtime.llm import RequestPacer, call_chat_completion
from cve_agent.runtime.tokens import estimate_tokens


logger = logging.getLogger("cve_agent.agent")


class BudgetedModelCall:
    def __init__(self, settings: Settings, client: OpenAI | None = None):
        self.settings = settings
        self._remaining_keys = iter(settings.fallback_api_keys)
        self.request_pacer = RequestPacer(settings.llm_min_request_interval)
        self.client = client or OpenAI(
            api_key=settings.api_key or "EMPTY",
            base_url=settings.endpoint,
            timeout=settings.llm_timeout,
            max_retries=0,
        )

    def __call__(self, context: str, budget: TokenBudget, stage: str, **request: Any) -> Any:
        request = prepare_request(self.settings.endpoint, request)
        estimated_prompt = estimate_tokens(request)
        used_before = budget.total_tokens
        interaction = budget.reported_interactions + budget.estimated_interactions + 1
        try:
            request_max_tokens = budget.admit(stage, request)
        except BudgetExceeded as exc:
            logger.warning(
                "[%s] LLM request rejected stage=%s interaction=%d estimated_prompt_tokens=%d used_tokens=%d detail=%s",
                context,
                stage,
                interaction,
                estimated_prompt,
                budget.total_tokens,
                str(exc),
            )
            raise
        logger.info(
            "[%s] LLM request started stage=%s interaction=%d estimated_prompt_tokens=%d max_completion_tokens=%d used_tokens=%d",
            context,
            stage,
            interaction,
            estimated_prompt,
            request_max_tokens,
            used_before,
        )
        while True:
            try:
                response = call_chat_completion(
                    self.client,
                    self.settings,
                    logger,
                    context=context,
                    request_pacer=self.request_pacer,
                    model=self.settings.model,
                    **({"temperature": self.settings.temperature} if self.settings.temperature is not None else {}),
                    **({"top_p": self.settings.top_p} if self.settings.top_p is not None else {}),
                    max_tokens=request_max_tokens,
                    **request,
                )
                break
            except APIStatusError as exc:
                # Preserve the SDK exception type for batch retry decisions.
                detail = redact_secrets(exc, self.settings.api_key, *self.settings.fallback_api_keys)
                exc.args = (detail,)
                exc.message = detail
                if not _can_switch_key(exc, self.settings.endpoint):
                    raise
                next_key = next(self._remaining_keys, None)
                if next_key is None:
                    raise
                self.client = self.client.with_options(api_key=next_key)
                logger.warning("[%s] switching LLM credential after HTTP %d", context, exc.status_code)
        prompt_before = budget.prompt_tokens
        completion_before = budget.completion_tokens
        budget.record(response, request)
        finish_reason = getattr(response.choices[0], "finish_reason", None)
        logger.info(
            "[%s] LLM request finished stage=%s interaction=%d prompt_tokens=%d completion_tokens=%d total_tokens=%d cumulative_tokens=%d finish_reason=%s",
            context,
            stage,
            interaction,
            budget.prompt_tokens - prompt_before,
            budget.completion_tokens - completion_before,
            budget.total_tokens - used_before,
            budget.total_tokens,
            finish_reason,
        )
        return response


def _can_switch_key(exc: APIStatusError, endpoint: str) -> bool:
    if exc.status_code in {401, 403, 429}:
        return True
    if urlsplit(endpoint).hostname != "generativelanguage.googleapis.com":
        return False
    # Google's compatibility endpoint can return a list of RPC errors.
    items = exc.body if isinstance(exc.body, list) else [exc.body]
    for item in items:
        if not isinstance(item, dict):
            continue
        error = item.get("error", item)
        if isinstance(error, dict) and any(
            isinstance(detail, dict) and detail.get("reason") == "API_KEY_INVALID"
            for detail in error.get("details") or []
        ):
            return exc.status_code == 400
    return False
