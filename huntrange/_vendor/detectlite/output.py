"""Alert rendering: text, JSON and SARIF 2.1.0.

Every string that came from a log or a rule is passed through
:func:`sanitize` before it reaches a terminal, so hostile logs cannot inject
ANSI escape sequences, carriage returns or bidirectional-override
characters into an analyst's console.  JSON output escapes control
characters by construction.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any, Dict, List, Optional

from . import __version__
from .attack import TACTICS, technique_name
from .engine import Alert
from .events import format_ts
from .rules import LEVELS, Rule

__all__ = ["sanitize", "alert_to_dict", "render_text", "render_json", "render_sarif", "truncate_event"]

_UNSAFE_RE = re.compile("[\x00-\x08\x0a-\x1f\x7f-\x9f​-‏‪-‮  ⁦-⁩﻿]")
MAX_FIELD_CHARS = 2048
MAX_EVENT_FIELDS = 64
TOOL_URI = "https://github.com/TPOALOS/detectlite"


def sanitize(value: Any, limit: Optional[int] = None) -> str:
    """Make ``value`` safe to print: escape control/bidi characters."""
    text = value if isinstance(value, str) else str(value)
    if limit is not None and len(text) > limit:
        text = text[:limit] + "..."
    return _UNSAFE_RE.sub(lambda m: f"\\x{ord(m.group()):02x}" if ord(m.group()) < 0x100 else f"\\u{ord(m.group()):04x}", text)


def truncate_event(fields: Dict[str, Any], max_chars: int = MAX_FIELD_CHARS) -> Dict[str, Any]:
    """Bounded copy of an event for output (long strings cut, deep data summarised)."""
    out: Dict[str, Any] = {}
    for idx, (key, value) in enumerate(fields.items()):
        if idx >= MAX_EVENT_FIELDS:
            out["..."] = f"{len(fields) - MAX_EVENT_FIELDS} more fields"
            break
        out[str(key)[:256]] = _truncate_value(value, max_chars, 0)
    return out


def _truncate_value(value: Any, max_chars: int, depth: int) -> Any:
    if isinstance(value, str):
        return value if len(value) <= max_chars else value[:max_chars] + "..."
    if isinstance(value, float) and value != value:
        return None
    if isinstance(value, float) and value in (float("inf"), float("-inf")):
        return str(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if depth >= 4:
        return "..."
    if isinstance(value, dict):
        return {str(k)[:256]: _truncate_value(v, max_chars, depth + 1) for k, v in list(value.items())[:MAX_EVENT_FIELDS]}
    if isinstance(value, list):
        return [_truncate_value(v, max_chars, depth + 1) for v in value[:MAX_EVENT_FIELDS]]
    return str(value)[:max_chars]


def alert_to_dict(alert: Alert) -> Dict[str, Any]:
    """JSON-ready representation of one alert (stable key set)."""
    rule = alert.rule
    return {
        "rule_id": rule.key,
        "rule_title": rule.title,
        "level": rule.level,
        "kind": alert.kind,
        "timestamp": format_ts(alert.ts),
        "first_timestamp": format_ts(alert.first_ts) if alert.first_ts is not None else None,
        "source": alert.source,
        "line": alert.line,
        "count": alert.count,
        "group": alert.group,
        "matched_selections": alert.matched,
        "steps": [dict(s, ts=format_ts(s.get("ts"))) for s in alert.steps],
        "tags": rule.tags,
        "attack": {"techniques": rule.attack.techniques, "tactics": rule.attack.tactics},
        "event": truncate_event(alert.event),
    }


def _summary_counts(alerts: List[Alert]) -> Dict[str, int]:
    counts = Counter(a.rule.level for a in alerts)
    return {lvl: counts[lvl] for lvl in reversed(LEVELS) if counts.get(lvl)}


def _event_line(fields: Dict[str, Any], limit: int = 12) -> str:
    parts = []
    for idx, (key, value) in enumerate(fields.items()):
        if idx >= limit:
            parts.append("...")
            break
        if isinstance(value, (dict, list)):
            value = json.dumps(value, sort_keys=True, default=str)
        elif isinstance(value, bool) or value is None:
            value = json.dumps(value)
        parts.append(f"{key}={value}")
    return sanitize(" ".join(parts), 400)


def render_text(alerts: List[Alert], summary: Dict[str, Any], warnings: List[str], color: bool = False) -> str:
    """Human-readable report."""
    lines: List[str] = []
    for alert in alerts:
        rule = alert.rule
        level = rule.level.upper()
        lines.append(f"[{level}] {sanitize(rule.title, 200)}  ({sanitize(rule.key, 100)})")
        where = f"{sanitize(alert.source, 200)}:{alert.line}"
        lines.append(f"  when: {format_ts(alert.ts) or '-'}   where: {where}")
        if rule.attack.techniques:
            techs = ", ".join(f"{t} {technique_name(t) or ''}".strip() for t in rule.attack.techniques)
            lines.append(f"  att&ck: {sanitize(techs, 300)}")
        if rule.attack.tactics:
            lines.append("  tactic: " + ", ".join(TACTICS[t][1] for t in rule.attack.tactics))
        if alert.kind == "aggregation":
            group = ", ".join(f"{k}={sanitize(v, 100)}" for k, v in alert.group.items()) or "all events"
            lines.append(f"  count: {alert.count} for {group} between {format_ts(alert.first_ts)} and {format_ts(alert.ts)}")
        elif alert.kind == "sequence":
            group = ", ".join(f"{k}={sanitize(v, 100)}" for k, v in alert.group.items()) or "all events"
            lines.append(f"  sequence for {group}:")
            for step in alert.steps:
                lines.append(f"    - {format_ts(step['ts'])} {sanitize(step['title'], 120)} ({sanitize(step['source'], 120)}:{step['line']})")
        else:
            if alert.matched:
                lines.append("  matched: " + sanitize(", ".join(alert.matched), 200))
        lines.append(f"  event: {_event_line(alert.event)}")
        lines.append("")
    by_level = summary.get("by_level") or {}
    level_text = ", ".join(f"{k}: {v}" for k, v in by_level.items())
    lines.append(
        f"{summary['alerts']} alert(s){' (' + level_text + ')' if level_text else ''} from {summary['events']} event(s) "
        f"in {summary['files']} file(s); {summary['rules']} rule(s) loaded"
        + (" [truncated by --max-alerts]" if summary.get("truncated") else ""))
    for w in warnings:
        lines.append(f"warning: {sanitize(w, 300)}")
    return "\n".join(lines) + "\n"


def render_json(alerts: List[Alert], summary: Dict[str, Any], warnings: List[str]) -> str:
    doc = {
        "tool": "detectlite",
        "version": __version__,
        "summary": summary,
        "alerts": [alert_to_dict(a) for a in alerts],
        "warnings": warnings,
    }
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "informational": "note"}
_SEVERITY_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "informational": "1.0"}


def render_sarif(alerts: List[Alert], rules: List[Rule]) -> str:
    """SARIF 2.1.0 log with one result per alert."""
    used = sorted({a.rule.key for a in alerts})
    rule_index = {key: i for i, key in enumerate(used)}
    by_key = {r.key: r for r in rules}
    for a in alerts:
        by_key.setdefault(a.rule.key, a.rule)
    sarif_rules = []
    for key in used:
        rule = by_key[key]
        sarif_rules.append({
            "id": key,
            "name": "".join(ch for ch in rule.title.title() if ch.isalnum())[:100] or "Rule",
            "shortDescription": {"text": rule.title or key},
            "fullDescription": {"text": (rule.description or rule.title or key).strip()},
            "help": {"text": "False positives: " + ("; ".join(rule.falsepositives) or "none documented")},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(rule.level, "warning")},
            "properties": {
                "tags": rule.tags,
                "security-severity": _SEVERITY_SCORE.get(rule.level, "5.0"),
                "attack-techniques": rule.attack.techniques,
            },
        })
    results = []
    for a in alerts:
        uri = "stdin" if a.source == "-" else a.source.replace("\\", "/")
        msg = a.rule.title
        if a.kind == "aggregation":
            msg += f" (count {a.count} for " + ", ".join(f"{k}={v}" for k, v in a.group.items()) + ")"
        elif a.kind == "sequence":
            msg += " (sequence " + " -> ".join(s["title"] for s in a.steps) + ")"
        results.append({
            "ruleId": a.rule.key,
            "ruleIndex": rule_index[a.rule.key],
            "level": _SARIF_LEVEL.get(a.rule.level, "warning"),
            "message": {"text": msg},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": max(1, a.line)},
            }}],
            "properties": {"timestamp": format_ts(a.ts), "kind": a.kind},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "detectlite", "version": __version__, "informationUri": TOOL_URI,
                                "rules": sarif_rules}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def build_summary(alerts: List[Alert], stats: Dict[str, Any], rule_count: int, truncated: bool) -> Dict[str, Any]:
    return {
        "alerts": len(alerts),
        "by_level": _summary_counts(alerts),
        "events": stats.get("events", 0),
        "files": stats.get("files", 0),
        "rules": rule_count,
        "truncated": truncated,
        "input": stats,
    }


__all__.append("build_summary")
