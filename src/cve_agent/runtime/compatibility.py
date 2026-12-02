"""Translate application schemas at the provider boundary, without changing contracts."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit


# Anthropic structured outputs do not enforce these JSON Schema constraints.
# Retain them as descriptions; application response/tool validation remains authoritative.
_UNSUPPORTED_CONSTRAINTS = {
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
    "minLength", "maxLength", "maxItems", "uniqueItems",
}
_SCHEMA_MAPS = {"properties", "$defs", "definitions", "patternProperties", "dependentSchemas"}
_SCHEMA_LISTS = {"anyOf", "allOf", "oneOf", "prefixItems"}
_SCHEMA_VALUES = {"items", "additionalProperties", "contains", "not", "if", "then", "else"}


def _anthropic_schema(schema: Any) -> Any:
    if not isinstance(schema, dict):
        return schema
    result: dict[str, Any] = {}
    constraints = []
    for key, value in schema.items():
        if key in _UNSUPPORTED_CONSTRAINTS or key == "minItems" and value not in (0, 1):
            constraints.append(f"{key}={value}")
        elif key in _SCHEMA_MAPS and isinstance(value, dict):
            # Property names can themselves be JSON Schema keywords.
            result[key] = {name: _anthropic_schema(child) for name, child in value.items()}
        elif key in _SCHEMA_LISTS and isinstance(value, list):
            result[key] = [_anthropic_schema(child) for child in value]
        elif key in _SCHEMA_VALUES:
            result[key] = _anthropic_schema(value)
        else:
            result[key] = value
    if constraints:
        description = str(result.get("description", "")).strip()
        result["description"] = (description + " " if description else "") + "Application validation requirements: " + "; ".join(constraints) + "."
    return result


def prepare_request(endpoint: str, request: dict[str, Any]) -> dict[str, Any]:
    """Adapt direct Anthropic requests; leave other providers' requests unchanged."""
    if urlsplit(endpoint).hostname != "api.anthropic.com":
        return request
    result = dict(request)
    response_format = request.get("response_format")
    if isinstance(response_format, dict) and response_format.get("type") == "json_schema":
        contract = response_format["json_schema"]
        result["response_format"] = {
            **response_format,
            "json_schema": {**contract, "schema": _anthropic_schema(contract["schema"])},
        }
    if "tools" in request:
        result["tools"] = [
            {**tool, "function": {**tool["function"], "parameters": _anthropic_schema(tool["function"]["parameters"])}}
            if tool.get("type") == "function" and "parameters" in tool.get("function", {}) else tool
            for tool in request["tools"]
        ]
    return result
