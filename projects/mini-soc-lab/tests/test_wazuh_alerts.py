import contextlib
import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
from wazuh_alerts import (  # noqa: E402
    AlertFormatError,
    filter_alerts,
    iter_alerts,
    load_alerts,
    main,
    parse_alert,
    summarize,
)


FIXTURE = Path(__file__).parents[1] / "data" / "wazuh-alerts.sample.jsonl"


class WazuhAlertTests(unittest.TestCase):
    def test_loads_synthetic_wazuh_alerts(self):
        alerts = load_alerts(FIXTURE)
        self.assertEqual(len(alerts), 3)
        self.assertEqual(alerts[0]["agent_name"], "lab-win10")
        self.assertEqual(alerts[0]["rule_id"], "100001")

    def test_streaming_iterator_yields_records(self):
        records = iter_alerts(FIXTURE)
        self.assertEqual(next(records)["rule_id"], "100001")
        self.assertEqual(next(records)["rule_id"], "100002")

    def test_accepts_utf8_bom(self):
        record = {
            "timestamp": "2026-12-13T10:00:00Z",
            "agent": {"id": "001", "name": "lab-win10"},
            "rule": {"id": "100001", "level": 5, "description": "test"},
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bom.jsonl"
            path.write_text("\ufeff" + json.dumps(record), encoding="utf-8")
            self.assertEqual(len(load_alerts(path)), 1)

    def test_rejects_missing_agent(self):
        record = {
            "timestamp": "2026-12-13T10:00:00Z",
            "rule": {"id": "100001", "level": 5, "description": "test"},
        }
        with self.assertRaisesRegex(AlertFormatError, "agent"):
            parse_alert(record, 4)

    def test_rejects_invalid_level(self):
        record = {
            "timestamp": "2026-12-13T10:00:00Z",
            "agent": {"id": "001", "name": "lab-win10"},
            "rule": {"id": "100001", "level": 16, "description": "test"},
        }
        with self.assertRaisesRegex(AlertFormatError, "between 0 and 15"):
            parse_alert(record)

    def test_rejects_non_integer_level(self):
        record = {
            "timestamp": "2026-12-13T10:00:00Z",
            "agent": {"id": "001", "name": "lab-win10"},
            "rule": {"id": "100001", "level": 5.5, "description": "test"},
        }
        with self.assertRaisesRegex(AlertFormatError, "must be an integer"):
            parse_alert(record)

    def test_filters_by_severity_and_agent(self):
        alerts = load_alerts(FIXTURE)
        selected = list(filter_alerts(alerts, min_level=5, agent="LAB-WIN10"))
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0]["rule_id"], "100001")

    def test_summary_counts(self):
        summary = summarize(iter_alerts(FIXTURE))
        self.assertEqual(summary["total_alerts"], 3)
        self.assertEqual(summary["by_rule_id"]["100002"], 1)

    def test_redacts_agent_names(self):
        summary = summarize(iter_alerts(FIXTURE), redact_agents=True)
        self.assertNotIn("lab-win10", json.dumps(summary))
        self.assertEqual(summary["by_agent"]["agent-01"], 1)

    def test_invalid_json_reports_line_number(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.jsonl"
            valid_record = {
                "timestamp": "2026-12-13T10:00:00Z",
                "agent": {"id": "001", "name": "lab-win10"},
                "rule": {"id": "100001", "level": 5, "description": "synthetic test"},
            }
            path.write_text(
                json.dumps(valid_record) + "\n{bad json\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(AlertFormatError, "line 2"):
                load_alerts(path)

    def test_cli_json_output(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main([str(FIXTURE), "--format", "json"])
        self.assertEqual(code, 0)
        parsed = json.loads(output.getvalue())
        self.assertEqual(parsed["total_alerts"], 3)

    def test_cli_csv_output(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main([str(FIXTURE), "--format", "csv", "--redact-agents"])
        self.assertEqual(code, 0)
        rows = list(csv.reader(io.StringIO(output.getvalue())))
        self.assertEqual(rows[0], ["group", "key", "count"])
        self.assertEqual(rows[1], ["total", "all", "3"])
        self.assertNotIn("lab-win10", output.getvalue())


if __name__ == "__main__":
    unittest.main()
