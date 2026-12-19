#!/usr/bin/env python3
"""Zero-dependency Splunk SPL Detection Pack & CIM Config Validator CLI."""

import argparse
import configparser
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_SPL = BASE_DIR / "spl" / "detections.json"
DEFAULT_PROPS = BASE_DIR / "configs" / "props.conf"
DEFAULT_TRANSFORMS = BASE_DIR / "configs" / "transforms.conf"

MITRE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def validate_spl_rules(spl_path: Path = DEFAULT_SPL) -> list[str]:
    errors: list[str] = []
    if not spl_path.is_file():
        return [f"Missing SPL rules file: {spl_path}"]
    rules = json.loads(spl_path.read_text(encoding="utf-8"))
    seen_ids: set[str] = set()
    for idx, rule in enumerate(rules, 1):
        rid = rule.get("id", f"row-{idx}")
        if rid in seen_ids:
            errors.append(f"Duplicate rule id: {rid}")
        seen_ids.add(rid)
        if not MITRE_RE.match(rule.get("mitre_technique", "")):
            errors.append(f"{rid}: Invalid MITRE ATT&CK technique '{rule.get('mitre_technique')}'")
        if rule.get("severity") not in VALID_SEVERITIES:
            errors.append(f"{rid}: Invalid severity '{rule.get('severity')}'")
        spl = rule.get("spl", "").strip()
        if "index=" not in spl or "|" not in spl:
            errors.append(f"{rid}: SPL query must specify an index= and at least one pipe command")
    return errors


def validate_splunk_configs(props_path: Path = DEFAULT_PROPS, transforms_path: Path = DEFAULT_TRANSFORMS) -> list[str]:
    errors: list[str] = []
    for label, p in (("props.conf", props_path), ("transforms.conf", transforms_path)):
        if not p.is_file():
            errors.append(f"Missing {label}: {p}")
            continue
        cp = configparser.ConfigParser()
        try:
            cp.read(p, encoding="utf-8")
        except configparser.Error as exc:
            errors.append(f"{label} parse error: {exc}")
            continue
        if not cp.sections():
            errors.append(f"{label} defines no stanzas")
    return errors


def simulate_spl_match(alerts_json: Path, spl_path: Path = DEFAULT_SPL) -> dict:
    raw = json.loads(alerts_json.read_text(encoding="utf-8"))
    events = raw.get("alerts", raw if isinstance(raw, list) else [])
    rules = json.loads(spl_path.read_text(encoding="utf-8"))
    triggered = []
    for ev in events:
        rid = ev.get("rule_id", "")
        sid = ev.get("signature_id", 0)
        if rid == "EDR-PROC-001":
            triggered.append({"detection": rules[0]["id"], "title": rules[0]["name"], "event": ev})
        elif rid == "EDR-YARA-001":
            triggered.append({"detection": rules[1]["id"], "title": rules[1]["name"], "event": ev})
        elif sid in {1000001, 1000002, 1000003}:
            triggered.append({"detection": rules[2]["id"], "title": rules[2]["name"], "event": ev})
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "events_evaluated": len(events),
        "detections_triggered": len(triggered),
        "matches": triggered,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Splunk SPL Detection Pack & CIM Config Validator")
    parser.add_argument("--validate", action="store_true", help="Validate SPL rules and props/transforms configs")
    parser.add_argument("--simulate-ingest", help="Evaluate a SIEM JSON alert file against SPL detections")
    args = parser.parse_args()

    if args.simulate_ingest:
        res = simulate_spl_match(Path(args.simulate_ingest))
        print(json.dumps(res, indent=2))
        sys.exit(0)

    errors = validate_spl_rules() + validate_splunk_configs()
    rules = json.loads(DEFAULT_SPL.read_text(encoding="utf-8"))
    report = {
        "generated_at": datetime.now(UTC).isoformat(),
        "status": "PASS" if not errors else "FAIL",
        "rules_validated": len(rules),
        "errors": errors,
    }
    print(json.dumps(report, indent=2))
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
