import json
import logging

from cve_agent.cli.commands import run
from cve_agent.core.results import ClassificationResult, LabelClassification
from cve_agent.core.sources import CVERecord
from cve_agent.core.taxonomy import load_taxonomy
from cve_agent.core.taxonomy import taxonomy_fingerprint


class Source:
    def get_cve(self, cve_id):
        return CVERecord(cve_id, "fixture")


class Web:
    def search(self, query):
        return []

    def fetch(self, url):
        raise AssertionError("not used")


class Classifier:
    def classify(self, cve, taxonomy, state, checkpoint=None):
        return ClassificationResult(cve.cve_id, "not_enough_information")


class PartialClassifier(Classifier):
    def classify(self, cve, taxonomy, state, checkpoint=None):
        return ClassificationResult(cve.cve_id, "partial", operational={"stop_reason": "token_budget"})


class ExpectedClassifier(Classifier):
    def classify(self, cve, taxonomy, state, checkpoint=None):
        return ClassificationResult(cve.cve_id, "classified", [LabelClassification("EXPECTED", 0.9, ())])


class MissingExpectedClassifier(Classifier):
    pass


def test_verbose_keeps_json_on_stdout_and_logs_on_stderr(tmp_path, capsys):
    taxonomy_path = tmp_path / "taxonomy.json"
    taxonomy_path.write_text(json.dumps({"labels": [{"id": "CWE-1", "name": "Example", "description": "fixture"}]}), encoding="utf-8")
    config_path = tmp_path / "config.toml"
    config_path.write_text("[storage]\ndatabase = 'results.sqlite'\n", encoding="utf-8")
    exit_code = run(["--verbose", "--taxonomy", str(taxonomy_path), "--config", str(config_path), "CVE-2024-0001"], cve_source=Source(), web_source=Web(), classifier=Classifier())
    captured = capsys.readouterr()
    assert exit_code == 0
    assert json.loads(captured.out)[0]["cve_id"] == "CVE-2024-0001"
    assert "\033[" not in captured.out
    assert "\033[" not in captured.err
    assert "starting investigation" in captured.err
    assert "effective configuration" in captured.err
    assert "[LLM]" in captured.err
    assert "nvidia/nemotron-3-ultra-550b-a55b:free" in captured.err
    assert "API key" in captured.err
    assert '"api_key"' not in captured.err
    assert "Classification results (JSON)\n=============================" in captured.err


def test_cli_request_interval_overrides_configuration(tmp_path, capsys):
    taxonomy_path = tmp_path / "taxonomy.json"
    taxonomy_path.write_text(json.dumps({"labels": [{"id": "CWE-1", "name": "Example", "description": "fixture"}]}), encoding="utf-8")
    config_path = tmp_path / "config.toml"
    config_path.write_text("[runtime]\nmin_request_interval_seconds = 1\n[storage]\ndatabase = 'results.sqlite'\n", encoding="utf-8")
    exit_code = run(["--verbose", "--llm-min-request-interval", "2.5", "--taxonomy", str(taxonomy_path), "--config", str(config_path), "CVE-2024-0001"], cve_source=Source(), web_source=Web(), classifier=Classifier())
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Min request interval" in captured.err
    assert "2.5s" in captured.err


def test_partial_result_has_nonzero_exit_code(tmp_path, capsys):
    taxonomy_path = tmp_path / "taxonomy.json"
    taxonomy_path.write_text(json.dumps({"labels": [{"id": "CWE-1", "name": "Example", "description": "fixture"}]}), encoding="utf-8")
    config_path = tmp_path / "config.toml"
    config_path.write_text("[storage]\ndatabase = 'results.sqlite'\n", encoding="utf-8")
    exit_code = run(["--taxonomy", str(taxonomy_path), "--config", str(config_path), "CVE-2024-0001"], cve_source=Source(), web_source=Web(), classifier=PartialClassifier())
    capsys.readouterr()
    assert exit_code == 2


def test_verbose_logging_restores_third_party_logger_levels(tmp_path, capsys):
    taxonomy_path = tmp_path / "taxonomy.json"
    taxonomy_path.write_text(json.dumps({"labels": [{"id": "GENERIC", "name": "Example", "description": "fixture"}]}), encoding="utf-8")
    config_path = tmp_path / "config.toml"
    config_path.write_text("[storage]\ndatabase = 'results.sqlite'\n", encoding="utf-8")
    httpx_logger = logging.getLogger("httpx")
    previous = httpx_logger.level
    httpx_logger.setLevel(logging.DEBUG)
    try:
        assert run(["--verbose", "--taxonomy", str(taxonomy_path), "--config", str(config_path), "CVE-2024-0001"], cve_source=Source(), web_source=Web(), classifier=Classifier()) == 0
        assert httpx_logger.level == logging.DEBUG
    finally:
        httpx_logger.setLevel(previous)
    capsys.readouterr()


def test_validate_supplies_cves_and_prints_metrics_in_table_without_breaking_json(tmp_path, capsys):
    taxonomy_path = tmp_path / "taxonomy.json"
    taxonomy_path.write_text(json.dumps({"labels": [{"id": "EXPECTED", "name": "Expected", "description": "fixture"}]}), encoding="utf-8")
    expected_path = tmp_path / "expected.json"
    expected_path.write_text(json.dumps({
        "schema_version": 1,
        "taxonomy_sha256": taxonomy_fingerprint(load_taxonomy(taxonomy_path)),
        "cases": [{"cve_id": "CVE-2020-0001", "labels": ["EXPECTED"]}],
    }), encoding="utf-8")
    config_path = tmp_path / "config.toml"
    config_path.write_text("[storage]\ndatabase = 'results.sqlite'\n", encoding="utf-8")

    exit_code = run([
        "--taxonomy", str(taxonomy_path),
        "--validate", str(expected_path),
        "--config", str(config_path),
    ], cve_source=Source(), web_source=Web(), classifier=ExpectedClassifier())

    captured = capsys.readouterr()
    assert exit_code == 0
    assert json.loads(captured.out)[0]["cve_id"] == "CVE-2020-0001"
    assert "ID            | Labels   | Precision | Recall | F1" in captured.err
    assert "CVE-2020-0001 | EXPECTED | 1.000" in captured.err
    assert "exact matches : 1/1" in captured.err
    assert "micro P/R/F1  : 1.000 / 1.000 / 1.000" in captured.err


def test_verbose_keeps_validation_correctness_out_of_final_log(tmp_path, capsys):
    taxonomy_path = tmp_path / "taxonomy.json"
    taxonomy_path.write_text(json.dumps({"labels": [{"id": "EXPECTED", "name": "Expected", "description": "fixture"}]}), encoding="utf-8")
    expected_path = tmp_path / "expected.json"
    expected_path.write_text(json.dumps({
        "schema_version": 1,
        "taxonomy_sha256": taxonomy_fingerprint(load_taxonomy(taxonomy_path)),
        "cases": [{"cve_id": "CVE-2024-0001", "labels": ["EXPECTED"]}],
    }), encoding="utf-8")
    config_path = tmp_path / "config.toml"
    config_path.write_text("[storage]\ndatabase = 'results.sqlite'\n", encoding="utf-8")

    exit_code = run([
        "--verbose",
        "--taxonomy", str(taxonomy_path),
        "--validate", str(expected_path),
        "--config", str(config_path),
    ], cve_source=Source(), web_source=Web(), classifier=MissingExpectedClassifier())

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "exact matches : 0/1" in captured.err
    assert "COMPLETE" in captured.err
    assert "run completed successful=1 partial=0 failed=0" in captured.err
    assert "exact_matches=" not in captured.err


def test_validate_rejects_benchmark_without_required_metadata_before_running(tmp_path, capsys):
    taxonomy_path = tmp_path / "taxonomy.json"
    taxonomy_path.write_text(
        json.dumps({"labels": [{"id": "EXPECTED", "name": "Expected", "description": "fixture"}]}),
        encoding="utf-8",
    )
    expected_path = tmp_path / "expected.json"
    expected_path.write_text(
        json.dumps({"cases": [{"cve_id": "CVE-2020-0001", "labels": ["EXPECTED"]}]}),
        encoding="utf-8",
    )

    exit_code = run([
        "--taxonomy", str(taxonomy_path), "--validate", str(expected_path),
        "--config", str(tmp_path / "missing-config.toml"),
    ], cve_source=Source(), web_source=Web(), classifier=ExpectedClassifier())

    captured = capsys.readouterr()
    assert exit_code == 3
    assert "evaluation error: expected classifications require schema_version 1" in captured.err
    assert captured.out == ""


def test_invalid_cve_and_unreadable_taxonomy_use_input_exit_code(tmp_path, capsys):
    taxonomy_path = tmp_path / "taxonomy.json"
    taxonomy_path.write_text(
        json.dumps({"labels": [{"id": "GENERIC", "name": "Generic", "description": "fixture"}]}),
        encoding="utf-8",
    )
    config_path = tmp_path / "config.toml"
    config_path.write_text("[storage]\ndatabase = 'results.sqlite'\n", encoding="utf-8")

    assert run([
        "--taxonomy", str(taxonomy_path), "--config", str(config_path), "CVE-1",
    ], cve_source=Source(), web_source=Web(), classifier=Classifier()) == 3
    assert "input error" in capsys.readouterr().err

    assert run([
        "--taxonomy", str(tmp_path / "missing.json"),
        "--config", str(config_path),
        "CVE-2024-0001",
    ], cve_source=Source(), web_source=Web(), classifier=Classifier()) == 3
    assert "taxonomy error" in capsys.readouterr().err


def test_no_cwe_skips_catalogue_and_omits_assignments_from_agent_context(tmp_path, monkeypatch):
    import sqlite3

    class EnrichedSource:
        def get_cve(self, cve_id):
            return CVERecord(cve_id, "fixture", metadata={
                "published": "2024-01-01", "nvd_cwe_ids": ["CWE-79"],
                "nvd_cwe_context": {"text": "previously resolved"},
            })

    class InspectClassifier(Classifier):
        def classify(self, cve, taxonomy, state, checkpoint=None):
            assert cve.metadata == {"published": "2024-01-01"}
            assert all(event["tool"] != "nvd_cwe_context" for event in state.tool_history)
            assert state.evidence[0].quote == "fixture"
            return super().classify(cve, taxonomy, state, checkpoint)

    def unexpected_lookup(*args):
        raise AssertionError("Unexpected CWE catalogue lookup")

    monkeypatch.setattr("cve_agent.integrations.cwe.CWECatalogue.resolve", unexpected_lookup)
    config = tmp_path / "config.toml"
    config.write_text("[storage]\ndatabase = 'results.sqlite'\n")
    taxonomy = tmp_path / "taxonomy.json"
    taxonomy.write_text(json.dumps({"labels": [{"id": "CWE-79", "name": "Example", "description": "fixture"}]}))
    assert run(["--no-cwe", "--config", str(config), "--taxonomy", str(taxonomy), "CVE-2024-0001"],
               cve_source=EnrichedSource(), classifier=InspectClassifier()) == 0
    with sqlite3.connect(tmp_path / "results.sqlite") as db:
        recorded = json.loads(db.execute("SELECT settings_json FROM runs").fetchone()[0])
    assert recorded["use_nvd_cwe"] is False
