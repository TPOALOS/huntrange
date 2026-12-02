"""Rule validation (``detectlite validate``).

Unlike compilation, which stops at the first fatal problem, the linter
tries to report *every* problem in a rule, graded as:

* ``error``   - the rule cannot run or is certainly wrong
* ``warning`` - the rule runs but probably does not do what was meant
* ``info``    - style and completeness hints
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import yamlsubset
from .attack import tag_problem
from .condition import ConditionError, parse_condition
from .matchers import CompileError, FieldCondition, compile_selection
from .regexguard import check_regex
from .rules import (LEVELS, MAX_RULE_FILE_BYTES, STATUSES, LoadProblem, Rule, RuleError, compile_rule,
                    iter_rule_files, link_rules, parse_duration, read_capped)

__all__ = ["LintMessage", "lint_document", "lint_paths", "SEVERITIES"]

SEVERITIES = ("error", "warning", "info")
KNOWN_KEYS = {
    "title", "id", "name", "status", "description", "references", "author", "date", "modified", "tags",
    "logsource", "detection", "falsepositives", "level", "fields", "license", "related", "taxonomy",
    "scope", "tests", "sequence", "within", "by", "generate", "timeframe",
}
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z", re.IGNORECASE)


@dataclass
class LintMessage:
    path: str
    rule: str
    severity: str
    code: str
    message: str
    line: Optional[int] = None

    def as_dict(self) -> Dict[str, Any]:
        return {"path": self.path, "rule": self.rule, "severity": self.severity, "code": self.code,
                "message": self.message, "line": self.line}


def _add(out: List[LintMessage], path: str, rule: str, severity: str, code: str, message: str,
         line: Optional[int] = None) -> None:
    out.append(LintMessage(path, rule, severity, code, message, line))


def lint_document(doc: Any, path: str = "<memory>", index: int = 0) -> List[LintMessage]:
    """Lint one parsed rule document."""
    out: List[LintMessage] = []
    label = f"#{index + 1}"
    if not isinstance(doc, dict):
        _add(out, path, label, "error", "DL001", "rule is not a mapping")
        return out
    title = doc.get("title")
    label = str(doc.get("id") or title or label)
    is_sequence = "sequence" in doc

    if not isinstance(title, str) or not title.strip():
        _add(out, path, label, "error", "DL010", "missing 'title'")
    elif len(title) > 256:
        _add(out, path, label, "warning", "DL011", "title longer than 256 characters")
    rid = doc.get("id")
    if rid is None:
        _add(out, path, label, "warning", "DL012", "missing 'id' (use a UUID so references stay stable)")
    elif not isinstance(rid, str) or not rid.strip():
        _add(out, path, label, "error", "DL013", "'id' must be a non-empty string")
    elif not _UUID_RE.match(rid):
        _add(out, path, label, "info", "DL014", "'id' is not a UUID")
    level = doc.get("level")
    if level is None:
        _add(out, path, label, "error", "DL020", "missing 'level'")
    elif str(level).lower() not in LEVELS:
        _add(out, path, label, "error", "DL021", f"invalid level {level!r} (use one of {', '.join(LEVELS)})")
    status = doc.get("status")
    if status is None:
        _add(out, path, label, "info", "DL022", "missing 'status'")
    elif str(status).lower() not in STATUSES:
        _add(out, path, label, "warning", "DL023", f"invalid status {status!r}")
    if not doc.get("description"):
        _add(out, path, label, "info", "DL024", "missing 'description'")
    for key in doc:
        if key not in KNOWN_KEYS:
            _add(out, path, label, "info", "DL025", f"unknown top-level key '{key}'")

    _lint_tags(doc.get("tags"), out, path, label)
    fps = doc.get("falsepositives")
    if fps is None:
        _add(out, path, label, "info", "DL040", "no 'falsepositives' documented")
    elif not isinstance(fps, list):
        _add(out, path, label, "warning", "DL041", "'falsepositives' should be a list")

    if is_sequence:
        _lint_sequence(doc, out, path, label)
    else:
        _lint_detection(doc, out, path, label)
    _lint_tests(doc.get("tests"), out, path, label)
    return out


def _lint_tags(tags: Any, out: List[LintMessage], path: str, label: str) -> None:
    if tags is None:
        _add(out, path, label, "info", "DL030", "no tags (add ATT&CK tags such as attack.t1110.001)")
        return
    if not isinstance(tags, list):
        _add(out, path, label, "error", "DL031", "'tags' must be a list")
        return
    seen = set()
    has_attack = False
    for tag in tags:
        problem = tag_problem(tag)
        if problem:
            _add(out, path, label, "warning", "DL032", f"invalid tag {tag!r}: {problem}")
        if isinstance(tag, str):
            if tag in seen:
                _add(out, path, label, "warning", "DL033", f"duplicate tag {tag!r}")
            seen.add(tag)
            has_attack = has_attack or tag.startswith("attack.")
    if not has_attack:
        _add(out, path, label, "info", "DL034", "no ATT&CK tags")


def _lint_detection(doc: Dict[str, Any], out: List[LintMessage], path: str, label: str) -> None:
    logsource = doc.get("logsource")
    if logsource is None:
        _add(out, path, label, "warning", "DL050", "missing 'logsource'")
    elif not isinstance(logsource, dict):
        _add(out, path, label, "error", "DL051", "'logsource' must be a mapping")
    elif not any(k in logsource for k in ("category", "product", "service")):
        _add(out, path, label, "warning", "DL052", "'logsource' has none of category/product/service")
    detection = doc.get("detection")
    if detection is None:
        _add(out, path, label, "error", "DL060", "missing 'detection'")
        return
    if not isinstance(detection, dict):
        _add(out, path, label, "error", "DL061", "'detection' must be a mapping")
        return
    selections: Dict[str, Any] = {}
    for name, value in detection.items():
        if name in ("condition", "timeframe"):
            continue
        if isinstance(value, dict):
            for key, vals in value.items():
                _lint_field(name, key, vals, out, path, label)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    for key, vals in item.items():
                        _lint_field(name, key, vals, out, path, label)
        try:
            selections[name] = compile_selection(name, value)
        except CompileError as exc:
            if not any(m.code in ("DL070", "DL071", "DL072", "DL073") for m in out):
                _add(out, path, label, "error", "DL062", str(exc))
            selections[name] = None
    if not selections:
        _add(out, path, label, "error", "DL063", "'detection' defines no selections")
    cond = detection.get("condition")
    conditions: List[Any] = []
    if cond is None:
        _add(out, path, label, "error", "DL064", "missing 'detection.condition'")
    else:
        cond_list = cond if isinstance(cond, list) else [cond]
        for c in cond_list:
            if not isinstance(c, str):
                _add(out, path, label, "error", "DL065", "condition must be a string")
                continue
            try:
                conditions.append(parse_condition(c, list(selections)))
            except ConditionError as exc:
                code = "DL066" if "undefined selection" in str(exc) else "DL067"
                _add(out, path, label, "error", code, f"condition {c!r}: {exc}")
    if conditions:
        used = set()
        for pc in conditions:
            used.update(pc.names)
        for name in selections:
            if name not in used:
                _add(out, path, label, "warning", "DL068", f"selection '{name}' is never used by the condition (unreachable)")
    has_agg = any(pc.aggregation for pc in conditions)
    tf = detection.get("timeframe", doc.get("timeframe"))
    if tf is not None:
        try:
            parse_duration(tf)
        except RuleError as exc:
            _add(out, path, label, "error", "DL069", str(exc))
        if conditions and not has_agg:
            _add(out, path, label, "warning", "DL075", "'timeframe' has no effect without an aggregation (| count() ...)")
    elif has_agg:
        _add(out, path, label, "info", "DL076", "aggregation without 'timeframe' counts over the whole input")


def _lint_field(sel: str, key: Any, values: Any, out: List[LintMessage], path: str, label: str) -> None:
    if not isinstance(key, str):
        return
    try:
        FieldCondition(key, values)
    except CompileError as exc:
        msg = str(exc)
        if "unknown modifier" in msg or "not supported" in msg:
            code = "DL070"
        elif "regex" in msg:
            code = "DL071"
        else:
            code = "DL072"
        _add(out, path, label, "error", code, f"selection '{sel}': {msg}")
        return
    if "|re" in key:
        for v in values if isinstance(values, list) else [values]:
            if isinstance(v, str):
                _, warnings = check_regex(v)
                for w in warnings:
                    _add(out, path, label, "warning", "DL073", f"selection '{sel}': regex {v!r}: {w}")
    field = key.split("|")[0]
    if field and field != field.strip():
        _add(out, path, label, "warning", "DL074", f"selection '{sel}': field name {field!r} has surrounding spaces")


def _lint_sequence(doc: Dict[str, Any], out: List[LintMessage], path: str, label: str) -> None:
    if "detection" in doc:
        _add(out, path, label, "error", "DL080", "a rule has either 'detection' or 'sequence', not both")
    seq = doc.get("sequence")
    if not isinstance(seq, list) or len(seq) < 2:
        _add(out, path, label, "error", "DL081", "'sequence' must list at least two rule ids or names")
    if "within" not in doc:
        _add(out, path, label, "error", "DL082", "sequence rule needs 'within'")
    else:
        try:
            parse_duration(doc["within"])
        except RuleError as exc:
            _add(out, path, label, "error", "DL083", str(exc))
    if "by" not in doc:
        _add(out, path, label, "info", "DL084", "sequence without 'by' correlates across all sources")


def _lint_tests(tests: Any, out: List[LintMessage], path: str, label: str) -> None:
    if tests is None:
        _add(out, path, label, "info", "DL090", "no 'tests:' examples")
        return
    if not isinstance(tests, dict):
        _add(out, path, label, "error", "DL091", "'tests' must be a mapping with match / nomatch")
        return
    if not tests.get("match"):
        _add(out, path, label, "info", "DL092", "no positive ('match') test examples")
    if not tests.get("nomatch"):
        _add(out, path, label, "info", "DL093", "no negative ('nomatch') test examples")


def lint_paths(paths: Sequence[str], max_bytes: int = MAX_RULE_FILE_BYTES) -> Tuple[List[LintMessage], List[Rule]]:
    """Lint every rule under ``paths``; return messages and the usable rules."""
    out: List[LintMessage] = []
    problems: List[LoadProblem] = []
    compiled: List[Rule] = []
    for path in iter_rule_files(paths, problems):
        try:
            data = read_capped(path, max_bytes)
            docs = yamlsubset.load_all(data, max_bytes=max_bytes)
        except yamlsubset.YAMLError as exc:
            _add(out, path, "-", "error", "DL002", f"YAML: {exc.message}", exc.line)
            continue
        except (OSError, ValueError) as exc:
            _add(out, path, "-", "error", "DL003", f"cannot read: {exc}")
            continue
        if not docs:
            _add(out, path, "-", "warning", "DL004", "file contains no rules")
        for idx, doc in enumerate(docs):
            msgs = lint_document(doc, path, idx)
            out.extend(msgs)
            try:
                compiled.append(compile_rule(doc, path, idx))
            except RuleError as exc:
                if not any(m.severity == "error" for m in msgs):
                    label = msgs[0].rule if msgs else f"#{idx + 1}"
                    _add(out, path, label, "error", "DL099", str(exc))
    for p in problems:
        _add(out, p.path, "-", "warning" if "symlink" in p.message else "error", "DL005", p.message)
    link_problems: List[LoadProblem] = []
    linked = link_rules(compiled, link_problems)
    for p in link_problems:
        _add(out, p.path, "-", "error", "DL085", p.message)
    return out, linked
