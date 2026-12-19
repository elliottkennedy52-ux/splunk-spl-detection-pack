import json
from pathlib import Path

from spl_validator import (
    simulate_spl_match,
    validate_spl_rules,
    validate_splunk_configs,
)


def test_spl_rules_and_configs_valid():
    assert validate_spl_rules() == []
    assert validate_splunk_configs() == []


def test_simulate_ingest_matches_edr_and_nids(tmp_path: Path):
    sample = tmp_path / "alerts.json"
    sample.write_text(
        json.dumps(
            {
                "alerts": [
                    {"rule_id": "EDR-YARA-001", "severity": "CRITICAL"},
                    {"signature_id": 1000001, "src_ip": "10.0.0.5", "dest_ip": "185.220.101.42"},
                ]
            }
        ),
        encoding="utf-8",
    )
    res = simulate_spl_match(sample)
    assert res["events_evaluated"] == 2
    assert res["detections_triggered"] == 2
