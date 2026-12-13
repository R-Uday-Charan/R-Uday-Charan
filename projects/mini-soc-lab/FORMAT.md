# Lab alert JSONL format

The repository's small fixture format is for training, triage exercises, and validating data structure. It is **not** a Wazuh export schema. Every fixture record must contain exactly these string fields:

| Field | Meaning |
|---|---|
| timestamp | ISO 8601 timestamp (UTC recommended) |
| agent | Lab endpoint label; use anonymized labels |
| rule_id | Numeric string for a rule identifier |
| level | Numeric string for a severity/level |
| description | Short event description |
| source | Fixture or provenance label |
| disposition | One of `needs_review`, `benign`, `confirmed`, `false_positive` |

The included rows are fictional synthetic examples, not captured security telemetry. Never publish real usernames, public IPs, tokens, hostnames, or personal data in fixtures.
