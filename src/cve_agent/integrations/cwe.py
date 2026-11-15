"""Authoritative CWE catalogue access, independent of the user's taxonomy."""
from __future__ import annotations

import urllib.error

from cve_agent.core.config import Settings
from cve_agent.integrations.nvd import _request_json


class CWECatalogue:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._definitions: dict[str, dict[str, str]] = {}

    def resolve(self, identifier: str) -> dict[str, str]:
        if identifier in self._definitions:
            return dict(self._definitions[identifier])
        url = f"https://cwe-api.mitre.org/api/v1/cwe/weakness/{identifier[4:]}"
        result = {"definition_source": url, "status": "unresolved"}
        try:
            payload = _request_json(url, self.settings.nvd_timeout, self.settings.nvd_retry_count, service="CWE catalogue")
            if not isinstance(payload, dict) or not isinstance(payload.get("Weaknesses"), list):
                raise ValueError("invalid CWE catalogue response")
            for entry in payload["Weaknesses"]:
                if not isinstance(entry, dict):
                    raise ValueError("invalid CWE catalogue entry")
                if str(entry.get("ID")) != identifier[4:]:
                    continue
                name, description = entry.get("Name"), entry.get("Description")
                if isinstance(name, str) and name.strip() and isinstance(description, str) and description.strip():
                    result.update(status="resolved", name=" ".join(name.split()), description=" ".join(description.split()))
                    self._definitions[identifier] = result
                break
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                result["status"] = "retrieval_failed"
        except (OSError, ValueError, KeyError, TypeError):
            result["status"] = "retrieval_failed"
        return dict(result)
