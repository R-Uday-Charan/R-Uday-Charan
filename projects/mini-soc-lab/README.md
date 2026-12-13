# Wazuh alert analysis utility

[![CI](https://github.com/R-Uday-Charan/R-Uday-Charan/actions/workflows/mini-soc-lab.yml/badge.svg)](https://github.com/R-Uday-Charan/R-Uday-Charan/actions/workflows/mini-soc-lab.yml)

This directory contains a small, dependency-free Python utility for summarizing Wazuh alert exports, alongside the home-lab documentation.

## What it does

- Reads newline-delimited JSON records from a Wazuh `alerts.json`-style export.
- Validates the alert timestamp, agent identity, rule identifier, rule level, and description.
- Filters by minimum rule level, agent name, or rule ID.
- Produces aggregate counts by severity level, rule ID, and agent.
- Avoids printing raw event logs, agent IP addresses, or arbitrary event fields.

It intentionally does **not** claim to detect attacks, change Wazuh rules, or replace the Wazuh dashboard. Treat it as a lightweight local triage/reporting helper. The code and documentation are covered by the repository's [MIT License](../../LICENSE).

## Requirements

- Python 3.10 or later (CI tested on 3.10, 3.11, and 3.12)
- No third-party Python packages

## Run it

From this directory:

```bash
python wazuh_alerts.py data/wazuh-alerts.sample.jsonl
python wazuh_alerts.py data/wazuh-alerts.sample.jsonl --min-level 5
python wazuh_alerts.py data/wazuh-alerts.sample.jsonl --agent lab-win10 --format json
python wazuh_alerts.py /path/to/alerts.json --rule-id 100001
```

The input is read-only. The utility does not connect to a Wazuh manager or modify alert files. Use an exported copy of alerts, not a live file being written by the manager.

## Data handling

Wazuh alert exports may contain usernames, IP addresses, hostnames, file paths, command lines, and other sensitive details. Keep local exports private and redact them before sharing. The tool only displays aggregate results from the fields it validates. The included sample records are clearly marked synthetic and do not represent observed attacks or real Wazuh alerts.

## Tests

```bash
python -m unittest discover -s tests -v
```

The repository's GitHub Actions workflow runs the unit tests and CLI smoke test on Python 3.10, 3.11, and 3.12 for pushes and pull requests affecting this project.

## Relation to the lab

See the [lab setup and experiment notes](LAB_SETUP.md), [architecture diagram](docs/architecture.md), [alert data format](FORMAT.md), [evidence template](EVIDENCE_TEMPLATE.md), [contribution guide](CONTRIBUTING.md), [changelog](CHANGELOG.md), and [roadmap](ROADMAP.md). The examples are educational and should only be used with systems and data you own or are authorized to assess.
