#!/usr/bin/env python3
"""Summarize Wazuh alerts exported as newline-delimited JSON.

Only the fields needed for triage summaries are retained. Raw logs, agent IPs,
and arbitrary event data are intentionally not printed by this tool.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable


class AlertFormatError(ValueError):
    """Raised when an input line is not a supported Wazuh alert record."""


def _required_text(value: Any, field: str, line_number: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AlertFormatError(
            f"line {line_number}: '{field}' must be a non-empty string"
        )
    return value.strip()


def _integer(value: Any, field: str, line_number: int) -> int:
    if isinstance(value, bool):
        raise AlertFormatError(f"line {line_number}: '{field}' must be an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    raise AlertFormatError(f"line {line_number}: '{field}' must be an integer")


def parse_alert(record: Any, line_number: int = 1) -> dict[str, Any]:
    """Validate and normalize the small subset of fields used by the summary."""
    if not isinstance(record, dict):
        raise AlertFormatError(f"line {line_number}: alert must be a JSON object")

    timestamp = _required_text(record.get("timestamp"), "timestamp", line_number)
    try:
        datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        raise AlertFormatError(
            f"line {line_number}: 'timestamp' must be ISO 8601"
        ) from None

    agent = record.get("agent")
    if not isinstance(agent, dict):
        raise AlertFormatError(f"line {line_number}: 'agent' must be an object")
    agent_id = _required_text(agent.get("id"), "agent.id", line_number)
    agent_name = _required_text(agent.get("name"), "agent.name", line_number)

    rule = record.get("rule")
    if not isinstance(rule, dict):
        raise AlertFormatError(f"line {line_number}: 'rule' must be an object")
    rule_id = _required_text(str(rule.get("id", "")), "rule.id", line_number)
    if not rule_id.isdigit():
        raise AlertFormatError(f"line {line_number}: 'rule.id' must contain digits")
    level = _integer(rule.get("level"), "rule.level", line_number)
    if not 0 <= level <= 15:
        raise AlertFormatError(f"line {line_number}: 'rule.level' must be between 0 and 15")
    description = _required_text(
        rule.get("description"), "rule.description", line_number
    )

    return {
        "timestamp": timestamp,
        "agent_id": agent_id,
        "agent_name": agent_name,
        "rule_id": rule_id,
        "level": level,
        "description": description,
    }


def load_alerts(path: str | Path) -> list[dict[str, Any]]:
    """Read and validate a Wazuh alerts.json-style JSON Lines file."""
    source = Path(path)
    try:
        lines = source.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise AlertFormatError(f"cannot read '{source}': {exc}") from exc

    alerts: list[dict[str, Any]] = []
    for line_number, raw_line in enumerate(lines, start=1):
        if not raw_line.strip():
            continue
        try:
            record = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            raise AlertFormatError(
                f"line {line_number}: invalid JSON ({exc.msg})"
            ) from None
        alerts.append(parse_alert(record, line_number))
    return alerts


def filter_alerts(
    alerts: Iterable[dict[str, Any]],
    *,
    min_level: int | None = None,
    agent: str | None = None,
    rule_id: str | None = None,
) -> list[dict[str, Any]]:
    """Return alerts matching all supplied filters."""
    selected = []
    for alert in alerts:
        if min_level is not None and alert["level"] < min_level:
            continue
        if agent and alert["agent_name"].casefold() != agent.casefold():
            continue
        if rule_id and alert["rule_id"] != str(rule_id):
            continue
        selected.append(alert)
    return selected


def summarize(alerts: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Build aggregate counts without exposing raw event content."""
    items = list(alerts)
    levels = Counter(str(item["level"]) for item in items)
    rules = Counter(item["rule_id"] for item in items)
    agents = Counter(item["agent_name"] for item in items)
    return {
        "total_alerts": len(items),
        "by_level": dict(sorted(levels.items(), key=lambda pair: int(pair[0]))),
        "by_rule_id": dict(sorted(rules.items())),
        "by_agent": dict(sorted(agents.items(), key=lambda pair: pair[0].casefold())),
    }


def _render_text(summary: dict[str, Any]) -> str:
    lines = [f"Total alerts: {summary['total_alerts']}", "By level:"]
    lines.extend(
        f"  {level}: {count}" for level, count in summary["by_level"].items()
    )
    lines.append("By rule ID:")
    lines.extend(
        f"  {rule_id}: {count}"
        for rule_id, count in summary["by_rule_id"].items()
    )
    lines.append("By agent:")
    lines.extend(
        f"  {agent}: {count}" for agent, count in summary["by_agent"].items()
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Summarize Wazuh alerts from a JSON Lines export."
    )
    parser.add_argument("file", type=Path, help="Path to alerts.json or a JSONL export")
    parser.add_argument("--min-level", type=int, help="Keep alerts at or above this level (0-15)")
    parser.add_argument("--agent", help="Match an agent name (case-insensitive)")
    parser.add_argument("--rule-id", help="Match one rule ID")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)

    if args.min_level is not None and not 0 <= args.min_level <= 15:
        parser.error("--min-level must be between 0 and 15")

    try:
        alerts = load_alerts(args.file)
        alerts = filter_alerts(
            alerts,
            min_level=args.min_level,
            agent=args.agent,
            rule_id=args.rule_id,
        )
    except AlertFormatError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    result = summarize(alerts)
    if args.format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(_render_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
