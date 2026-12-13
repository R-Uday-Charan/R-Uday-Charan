# Alert input format

The utility consumes one JSON object per line in the structure used by Wazuh's JSON alert output. It reads only the following fields:

- `timestamp`: ISO 8601 date/time string
- `agent.id`: non-empty agent identifier
- `agent.name`: non-empty agent name
- `rule.id`: numeric rule identifier (string or integer)
- `rule.level`: integer between 0 and 15
- `rule.description`: non-empty description

Other Wazuh alert fields are ignored. In particular, the utility does not display raw logs, agent IP addresses, or arbitrary event data.

The sample file `data/wazuh-alerts.sample.jsonl` is synthetic fixture data written to exercise the expected structure. Its rule IDs and descriptions are examples, not assertions that those rules exist in a stock Wazuh installation. Do not use the fixture as evidence of actual detections.
