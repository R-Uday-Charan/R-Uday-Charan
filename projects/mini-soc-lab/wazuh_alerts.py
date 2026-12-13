#!/usr/bin/env python3
"""Summarize Wazuh alerts exported as newline-delimited JSON.

The tool reads exported alert records and prints aggregate counts only. It
never prints raw log payloads, agent IP addresses, or arbitrary event fields.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Iterator, TextIO

__version__ = "0.2.0"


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
    """Validate and normalize the fields required for an aggregate summary."""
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
    agent_id = _required_text(str(agent.get("id", "")), "agent.id", line_number)
    agent_name = _required_text(agent.get("name"), "agent.name", line_number)

    rule = record.get("rule")
    if not isinstance(rule, dict):
        raise AlertFormatError(f"line {line_number}: 'rule' must be an object")
    rule_id = _required_text(str(rule.get("id", "")), "rule.id", line_number)
    if not rule_id.isdigit():
        raise AlertFormatError(f"line {line_number}: 'rule.id' must contain digits")
    level = _integer(rule.get("level"), "rule.level", line_number)
    if not 0 <= level <= 15:
        raise AlertFormatError(
            f"line {line_number}: 'rule.level' must be between 0 and 15"
        )
    _required_text(rule.get("description"), "rule.description", line_number)

    return {
        "timestamp": timestamp,
        "agent_id": agent_id,
        "agent_name": agent_name,
        "rule_id": rule_id,
        "level": level,
    }


def iter_alerts(path: str | Path) -> Iterator[dict[str, Any]]:
    """Stream and validate a Wazuh JSONL export one record at a time."""
    source = Path(path)
    try:
        with source.open("r", encoding="utf-8-sig") as stream:
            for line_number, raw_line in enumerate(stream, start=1):
                if not raw_line.strip():
                    continue
                try:
                    record = json.loads(raw_line)
                except json.JSONDecodeError as exc:
                    raise AlertFormatError(
                        f"line {line_number}: invalid JSON ({exc.msg})"
                    ) from None
                yield parse_alert(record, line_number)
    except OSError as exc:
        raise AlertFormatError(f"cannot read '{source}': {exc}") from exc
    except UnicodeError as exc:
        raise AlertFormatError(f"cannot decode '{source}' as UTF-8: {exc}") from exc


def load_alerts(path: str | Path) -> list[dict[str, Any]]:
    """Load a complete alert file (convenience helper for tests and small files)."""
    return list(iter_alerts(path))


def filter_alerts(
    alerts: Iterable[dict[str, Any]],
    *,
    min_level: int | None = None,
    agent: str | None = None,
    rule_id: str | None = None,
) -> Iterator[dict[str, Any]]:
    """Yield alerts matching all supplied filters without buffering the input."""
    for alert in alerts:
        if min_level is not None and alert["level"] < min_level:
            continue
        if agent and alert["agent_name"].casefold() != agent.casefold():
            continue
        if rule_id and alert["rule_id"] != str(rule_id):
            continue
        yield alert


def summarize(
    alerts: Iterable[dict[str, Any]], *, redact_agents: bool = False
) -> dict[str, Any]:
    """Build aggregate counts in one pass, without retaining every alert."""
    total = 0
    levels: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    agents: Counter[str] = Counter()

    for item in alerts:
        total += 1
        levels[str(item["level"])] += 1
        rules[item["rule_id"]] += 1
        agents[item["agent_name"]] += 1

    if redact_agents:
        ordered_names = sorted(agents, key=str.casefold)
        agent_counts = {
            f"agent-{index:02d}": agents[name]
            for index, name in enumerate(ordered_names, start=1)
        }
    else:
        agent_counts = dict(sorted(agents.items(), key=lambda pair: pair[0].casefold()))

    return {
        "total_alerts": total,
        "by_level": dict(sorted(levels.items(), key=lambda pair: int(pair[0]))),
        "by_rule_id": dict(sorted(rules.items())),
        "by_agent": agent_counts,
    }


def render_text(summary: dict[str, Any]) -> str:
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


def render_csv(summary: dict[str, Any], output: TextIO) -> None:
    """Write a spreadsheet-friendly summary, not raw alert records."""
    writer = csv.writer(output)
    writer.writerow(("group", "key", "count"))
    writer.writerow(("total", "all", summary["total_alerts"]))
    for group in ("by_level", "by_rule_id", "by_agent"):
        for key, count in summary[group].items():
            writer.writerow((group.removeprefix("by_"), key, count))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Summarize Wazuh alerts from a JSON Lines export."
    )
    parser.add_argument("file", type=Path, help="Path to an alerts.json or JSONL export")
    parser.add_argument(
        "--min-level", type=int, help="Keep alerts at or above this level (0-15)"
    )
    parser.add_argument("--agent", help="Match an agent name (case-insensitive)")
    parser.add_argument("--rule-id", help="Match one rule ID")
    parser.add_argument(
        "--format", choices=("text", "json", "csv"), default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "--redact-agents", action="store_true",
        help="Replace agent names with stable labels in the summary",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.min_level is not None and not 0 <= args.min_level <= 15:
        parser.error("--min-level must be between 0 and 15")

    try:
        alerts = iter_alerts(args.file)
        alerts = filter_alerts(
            alerts,
            min_level=args.min_level,
            agent=args.agent,
            rule_id=args.rule_id,
        )
        result = summarize(alerts, redact_agents=args.redact_agents)
    except AlertFormatError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
    elif args.format == "csv":
        render_csv(result, sys.stdout)
    else:
        print(render_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
