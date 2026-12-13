#!/usr/bin/env python3
"""Validate the small, documented JSONL alert interchange format used in this lab.

This checks structure only. It does not validate Wazuh rule semantics or claim
that sample events are genuine telemetry.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path
from typing import Any

REQUIRED = {"timestamp", "agent", "rule_id", "level", "description", "source", "disposition"}
ALLOWED_DISPOSITIONS = {"needs_review", "benign", "confirmed", "false_positive"}


def validate_record(record: Any, line_number: int) -> list[str]:
    errors: list[str] = []
    if not isinstance(record, dict):
        return [f"line {line_number}: record must be a JSON object"]
    missing = REQUIRED - record.keys()
    extra = record.keys() - REQUIRED
    if missing:
        errors.append(f"line {line_number}: missing fields: {', '.join(sorted(missing))}")
    if extra:
        errors.append(f"line {line_number}: unexpected fields: {', '.join(sorted(extra))}")
    for field in REQUIRED & record.keys():
        if not isinstance(record[field], str) or not record[field].strip():
            errors.append(f"line {line_number}: {field} must be a non-empty string")
    if isinstance(record.get("timestamp"), str):
        try:
            datetime.fromisoformat(record["timestamp"].replace("Z", "+00:00"))
        except ValueError:
            errors.append(f"line {line_number}: timestamp must be ISO 8601")
    if isinstance(record.get("rule_id"), str) and not record["rule_id"].isdigit():
        errors.append(f"line {line_number}: rule_id must contain digits only")
    if isinstance(record.get("level"), str) and not record["level"].isdigit():
        errors.append(f"line {line_number}: level must contain digits only")
    if isinstance(record.get("disposition"), str) and record["disposition"] not in ALLOWED_DISPOSITIONS:
        errors.append(f"line {line_number}: disposition must be one of {', '.join(sorted(ALLOWED_DISPOSITIONS))}")
    return errors


def validate_file(path: Path) -> list[str]:
    errors: list[str] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return [f"cannot read {path}: {exc}"]
    if not lines:
        return [f"{path}: file is empty"]
    for number, raw in enumerate(lines, start=1):
        if not raw.strip():
            errors.append(f"line {number}: blank lines are not allowed in JSONL")
            continue
        try:
            record = json.loads(raw)
        except json.JSONDecodeError as exc:
            errors.append(f"line {number}: invalid JSON ({exc.msg})")
            continue
        errors.extend(validate_record(record, number))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="JSON Lines file to validate")
    args = parser.parse_args()
    errors = validate_file(args.file)
    if errors:
        print("\n".join(errors))
        return 1
    print(f"OK: {args.file} contains structurally valid alert records")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
