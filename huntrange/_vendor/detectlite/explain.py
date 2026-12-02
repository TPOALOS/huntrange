"""Human explanations of rules and ATT&CK coverage summaries."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .attack import TACTIC_ORDER, TACTICS, TECHNIQUES, technique_name
from .condition import describe
from .output import sanitize
from .rules import Rule, display_path

__all__ = ["find_rule", "explain_rule", "coverage", "render_coverage_text", "render_coverage_markdown",
           "format_duration"]


def format_duration(seconds: Optional[float]) -> str:
    if seconds is None:
        return "-"
    s = int(seconds)
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if s % size == 0 and s >= size:
            return f"{s // size}{unit}"
    return f"{s}s"


def find_rule(rules: List[Rule], query: str) -> Optional[Rule]:
    """Find a rule by id, name, key, exact title or unique title substring."""
    q = query.strip()
    for rule in rules:
        if q in (rule.id, rule.name, rule.key):
            return rule
    low = q.lower()
    exact = [r for r in rules if r.title.lower() == low]
    if len(exact) == 1:
        return exact[0]
    partial = [r for r in rules if low and low in r.title.lower()]
    if len(partial) == 1:
        return partial[0]
    by_file = [r for r in rules if r.path.endswith(q)]
    if len(by_file) == 1:
        return by_file[0]
    return None


def explain_rule(rule: Rule, all_rules: Optional[List[Rule]] = None) -> str:
    """Plain-language explanation of what ``rule`` detects."""
    s = sanitize
    lines = [f"{s(rule.title)}", "=" * min(len(rule.title), 78)]
    lines.append(f"id: {s(rule.key)}   level: {rule.level}   status: {s(rule.status or '-')}   kind: {rule.kind}")
    lines.append(f"file: {s(display_path(rule.path))}")
    if rule.description:
        lines += ["", "What it detects:"] + ["  " + s(x) for x in rule.description.strip().splitlines()]
    if rule.logsource:
        lines += ["", "Log source: " + ", ".join(f"{k}={s(v)}" for k, v in sorted(rule.logsource.items()))]
    if rule.sequence is not None:
        by_key = {r.key: r for r in (all_rules or [])}
        by = (" for the same " + ", ".join(f"'{s(b)}'" for b in rule.sequence.by)) if rule.sequence.by else ""
        lines += ["", f"Alerts when these rules fire in this order{by} within {format_duration(rule.sequence.within)}:"]
        refs = rule.sequence.resolved or rule.sequence.refs
        for i, ref in enumerate(refs, 1):
            target = by_key.get(ref)
            lines.append(f"  {i}. {s(target.title) if target else s(ref)} ({s(ref)})")
    else:
        lines += ["", "Selections:"]
        for name, sel in rule.selections.items():
            desc = sel.describe()
            lines.append(f"  {s(name)}: {s(desc[0])}")
            for extra in desc[1:]:
                lines.append(f"  {' ' * len(name)}  {s(extra)}")
        lines += ["", "Condition:"]
        for cond in rule.conditions:
            lines.append(f"  {s(cond.source)}")
            lines.append(f"  means: {s(describe(cond.expr))}")
            if cond.aggregation:
                window = f" within {format_duration(rule.timeframe)}" if rule.timeframe else " over the whole input"
                lines.append(f"  alert when there are {cond.aggregation.describe()}{window}")
        lines.append("  (string matching is case-insensitive unless the 'cased' modifier is used)")
    lines += ["", "ATT&CK mapping:"]
    if rule.attack.techniques:
        for t in rule.attack.techniques:
            lines.append(f"  {t} {technique_name(t) or '(not in the embedded technique table)'}")
    else:
        lines.append("  no technique tags")
    if rule.attack.tactics:
        lines.append("  tactics: " + ", ".join(f"{TACTICS[t][1]} ({TACTICS[t][0]})" for t in rule.attack.tactics))
    lines += ["", "False positives:"]
    lines += [f"  - {s(fp)}" for fp in rule.falsepositives] or ["  none documented"]
    if rule.references:
        lines += ["", "References:"] + [f"  - {s(r)}" for r in rule.references]
    n_match = len(rule.tests.get("match", []))
    n_nomatch = len(rule.tests.get("nomatch", []))
    lines += ["", f"Embedded tests: {n_match} match / {n_nomatch} nomatch example(s)"]
    if not rule.generate:
        lines.append("Note: generate: false - this rule only feeds sequence rules and is not reported on its own.")
    return "\n".join(lines) + "\n"


def coverage(rules: List[Rule]) -> Dict[str, Any]:
    """Map tactics -> techniques -> rule keys, in ATT&CK matrix order."""
    tactics: Dict[str, Dict[str, List[str]]] = {}
    untagged: List[str] = []
    for rule in rules:
        if not rule.attack.techniques and not rule.attack.tactics:
            untagged.append(rule.key)
            continue
        placed = set()
        for t in rule.attack.techniques:
            entry = TECHNIQUES.get(t) or TECHNIQUES.get(t.split(".")[0])
            # a technique sits under its own ATT&CK tactics; unknown ones under the rule's tactic tags
            for tactic in (entry[1] if entry else rule.attack.tactics):
                tactics.setdefault(tactic, {}).setdefault(t, []).append(rule.key)
                placed.add(tactic)
        for tactic in rule.attack.tactics:
            if tactic not in placed:
                tactics.setdefault(tactic, {}).setdefault("(tactic only)", []).append(rule.key)
    ordered = []
    for tactic in TACTIC_ORDER:
        techs = tactics.get(tactic)
        ordered.append({
            "tactic": tactic,
            "id": TACTICS[tactic][0],
            "name": TACTICS[tactic][1],
            "techniques": [
                {"id": t, "name": technique_name(t) or "", "rules": sorted(set(keys))}
                for t, keys in sorted((techs or {}).items())
            ],
        })
    all_techs = sorted({t for r in rules for t in r.attack.techniques})
    return {
        "rules": len(rules),
        "tactics_covered": sum(1 for o in ordered if o["techniques"]),
        "tactics_total": len(TACTIC_ORDER),
        "techniques_covered": len(all_techs),
        "matrix": ordered,
        "untagged_rules": sorted(untagged),
    }


def render_coverage_text(cov: Dict[str, Any]) -> str:
    lines = [f"ATT&CK coverage: {cov['techniques_covered']} technique(s) across "
             f"{cov['tactics_covered']}/{cov['tactics_total']} tactics from {cov['rules']} rule(s)", ""]
    for entry in cov["matrix"]:
        mark = "x" if entry["techniques"] else " "
        lines.append(f"[{mark}] {entry['id']} {entry['name']}")
        for t in entry["techniques"]:
            lines.append(f"      {t['id']:<13} {len(t['rules']):>2} rule(s)  {t['name']}".rstrip())
    if cov["untagged_rules"]:
        lines += ["", "rules without ATT&CK tags: " + ", ".join(sanitize(k) for k in cov["untagged_rules"])]
    return "\n".join(lines) + "\n"


def render_coverage_markdown(cov: Dict[str, Any]) -> str:
    lines = ["| Tactic | Technique | Name | Rules |", "|---|---|---|---|"]
    for entry in cov["matrix"]:
        if not entry["techniques"]:
            lines.append(f"| {entry['name']} ({entry['id']}) | - | not covered | 0 |")
            continue
        for t in entry["techniques"]:
            lines.append(f"| {entry['name']} ({entry['id']}) | {t['id']} | {t['name']} | {len(t['rules'])} |")
    lines.append("")
    lines.append(f"{cov['techniques_covered']} techniques across {cov['tactics_covered']} of "
                 f"{cov['tactics_total']} tactics, from {cov['rules']} rules.")
    return "\n".join(lines) + "\n"
