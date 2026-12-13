import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

MODULE = Path(__file__).parents[1] / "tools" / "validate_alerts.py"
spec = importlib.util.spec_from_file_location("validate_alerts", MODULE)
validator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validator)


class AlertValidationTests(unittest.TestCase):
    def test_valid_record(self):
        record = {
            "timestamp": "2026-12-13T10:00:00Z",
            "agent": "lab-win10",
            "rule_id": "100001",
            "level": "3",
            "description": "Synthetic test event",
            "source": "fixture",
            "disposition": "needs_review",
        }
        self.assertEqual(validator.validate_record(record, 1), [])

    def test_missing_field_and_bad_values(self):
        record = {"timestamp": "not-a-date", "rule_id": "abc", "level": "high",
                  "disposition": "whatever"}
        errors = validator.validate_record(record, 7)
        self.assertTrue(any("missing fields" in e for e in errors))
        self.assertTrue(any("ISO 8601" in e for e in errors))
        self.assertTrue(any("digits only" in e for e in errors))
        self.assertTrue(any("disposition" in e for e in errors))

    def test_jsonl_fixture_passes(self):
        fixture = Path(__file__).parents[1] / "data" / "sample-alerts.jsonl"
        self.assertEqual(validator.validate_file(fixture), [])

    def test_invalid_json_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "bad.jsonl"
            file.write_text("{broken\n", encoding="utf-8")
            self.assertTrue(validator.validate_file(file))


if __name__ == "__main__":
    unittest.main()
