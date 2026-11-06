from __future__ import annotations

from typing import Any
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from cve_agent.core.config import Settings
from cve_agent.core.identifiers import normalize_cve_id
from cve_agent.core.sources import CVERecord, Reference


logger = logging.getLogger("cve_agent.adapters")


def _request_json(url: str, timeout: float, retries: int, headers: dict[str, str] | None = None) -> Any:
    for attempt in range(retries + 1):
        try:
            request = urllib.request.Request(url, headers=headers or {})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.loads(response.read())
        except (TimeoutError, urllib.error.URLError) as exc:
            status = exc.code if isinstance(exc, urllib.error.HTTPError) else None
            retryable = status is None or status in {408, 425, 429} or status >= 500
            retrying = retryable and attempt < retries
            logger.warning(
                "NVD request failed attempt=%d/%d retrying=%s error_type=%s status=%s",
                attempt + 1,
                retries + 1,
                retrying,
                type(exc).__name__,
                status,
            )
            if not retrying:
                raise
            time.sleep(0.2 * (2**attempt))


class NVDClient:
    def __init__(self, settings: Settings):
        self.settings = settings

    def get_cve(self, cve_id: str) -> CVERecord:
        cve_id = normalize_cve_id(cve_id)
        logger.info("[%s] NVD request started", cve_id)
        url = f"{self.settings.nvd_base_url}?{urllib.parse.urlencode({'cveId': cve_id})}"
        payload = _request_json(url, self.settings.nvd_timeout, self.settings.nvd_retry_count)
        vulnerabilities = payload.get("vulnerabilities", [])
        if not vulnerabilities:
            raise LookupError(f"CVE not found: {cve_id}")
        cve = vulnerabilities[0].get("cve", {})
        try:
            returned_cve_id = normalize_cve_id(cve.get("id"))
        except ValueError as exc:
            raise LookupError("NVD returned a response without a valid CVE ID") from exc
        if returned_cve_id != cve_id:
            raise LookupError(f"NVD returned {returned_cve_id} for requested {cve_id}")
        descriptions = cve.get("descriptions", [])
        description = next((x.get("value", "") for x in descriptions if x.get("lang") == "en"), descriptions[0].get("value", "") if descriptions else "")
        references = tuple(Reference(x.get("url", ""), x.get("source"), tuple(x.get("tags", []))) for x in cve.get("references", []) if x.get("url"))
        record = CVERecord(returned_cve_id, description, references, {"published": cve.get("published"), "last_modified": cve.get("lastModified"), "source_identifier": cve.get("sourceIdentifier"), "nvd_cwe_ids": _cwe_ids(cve.get("weaknesses", []))})
        logger.info("[%s] NVD request finished description_chars=%d references=%d", cve_id, len(description), len(references))
        return record


def _cwe_ids(weaknesses: Any) -> list[str]:
    identifiers: set[int] = set()
    for weakness in weaknesses if isinstance(weaknesses, list) else []:
        if not isinstance(weakness, dict):
            continue
        descriptions = weakness.get("description", [])
        for entry in descriptions if isinstance(descriptions, list) else []:
            value = entry.get("value") if isinstance(entry, dict) else None
            match = re.fullmatch(r"CWE-([0-9]+)", value.strip(), re.IGNORECASE) if isinstance(value, str) else None
            if match and int(match[1]) > 0:
                identifiers.add(int(match[1]))
    return [f"CWE-{identifier}" for identifier in sorted(identifiers)]
