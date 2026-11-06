"""Deterministic supporting context; catalogue text is never vulnerability evidence."""
from __future__ import annotations

from typing import Callable
from cve_agent.core.sources import CVERecord


def build_cwe_context(cve: CVERecord, resolve: Callable[[str], dict[str, str]]) -> dict:
    identifiers = cve.metadata.get("nvd_cwe_ids", [])
    entries = [{"id": identifier, **resolve(identifier)} for identifier in identifiers]
    lines = ["The NVD record associates this CVE with the following weaknesses:"] if entries else ["The NVD record contains no valid CWE assignments."]
    for entry in entries:
        if entry["status"] == "resolved":
            lines.append(f'{entry["id"]} — Name: {entry["name"]} Description: {entry["description"]}')
        else:
            lines.append(f'{entry["id"]} — Definition unavailable ({entry["status"]}).')
    lines.append("These are recorded associations, not independently verified findings. Use them as supporting context when investigating the vulnerability. Catalogue definitions alone do not establish that this vulnerability exhibits a weakness. Classify only against the supplied target taxonomy using vulnerability-specific evidence.")
    return {
        "association_source": f"https://nvd.nist.gov/vuln/detail/{cve.cve_id}",
        "kind": "recorded_associations_and_catalogue_definitions",
        "entries": entries,
        "text": "\n".join(lines),
    }
