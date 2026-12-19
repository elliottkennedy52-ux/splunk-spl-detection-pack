# splunk-spl-detection-pack

MITRE ATT&CK-mapped Splunk SPL detection rules, Common Information Model (CIM) `props.conf` / `transforms.conf` onboarding configurations, and a zero-dependency Python validation & telemetry ingestion CLI.

## Features

* **MITRE ATT&CK SPL Detections (`spl/detections.json`):** Correlation searches covering Linux reverse-shell processes (`T1059.004`), YARA malware triage matches (`T1027`), Suricata C2/phishing HTTP beacons (`T1566.002`), and SSH brute-force spikes (`T1110.001`).
* **CIM Data Onboarding (`configs/props.conf` & `transforms.conf`):** Normalizes JSON telemetry from `linux-edr-agent` and `suricata-nids-lab` into Splunk CIM fields (`src`, `dest`, `urgency`).
* **Zero-Dependency Validator & Simulator (`spl_validator.py`):** Validates SPL syntax, MITRE mappings, and `.conf` stanzas in CI, and evaluates exported SIEM JSON alert files offline.

## Quick Start

    python3 spl_validator.py --validate

## Testing & Linting

    pytest -v
    ruff check .
