"""Rule model, loading from files/directories and compilation.

A rule file may hold several YAML documents; each document is one rule.
Loading never follows symlinks while walking directories, caps file sizes,
and reports every problem with the file (and line, when known) instead of
raising half-way through a rule set.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import yamlsubset
from .attack import AttackMapping, parse_tags
from .condition import ConditionError, ParsedCondition, parse_condition
from .matchers import CompileError, Selection, compile_selection

__all__ = [
    "LEVELS",
    "STATUSES",
    "RuleError",
    "LoadProblem",
    "Rule",
    "SequenceSpec",
    "parse_duration",
    "level_rank",
    "compile_rule",
    "iter_rule_files",
    "load_rules",
    "bundled_rules_dir",
    "display_path",
    "MAX_RULE_FILE_BYTES",
]

LEVELS = ["informational", "low", "medium", "high", "critical"]
STATUSES = ["stable", "test", "experimental", "deprecated", "unsupported"]
MAX_RULE_FILE_BYTES = 1 << 20
MAX_RULE_FILES = 10000
RULE_EXTENSIONS = (".yml", ".yaml")
_DURATION_RE = re.compile(r"\s*(\d{1,9})\s*([smhd])\s*\Z")
_DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
# keys that the engine understands; anything else is kept in ``raw`` only
RESERVED_DETECTION_KEYS = ("condition", "timeframe")


class RuleError(ValueError):
    """A rule that cannot be compiled."""


@dataclass
class LoadProblem:
    """A problem found while loading rules (always fatal for that rule)."""

    path: str
    message: str
    line: Optional[int] = None

    def __str__(self) -> str:
        where = f"{self.path}:{self.line}" if self.line else self.path
        return f"{where}: {self.message}"


@dataclass
class SequenceSpec:
    """Native extension: an ordered sequence of other rules' alerts."""

    refs: List[str]
    within: float
    by: List[str]
    resolved: List[str] = field(default_factory=list)  # rule keys


@dataclass
class Rule:
    """A compiled detection rule."""

    raw: Dict[str, Any]
    path: str
    index: int
    id: Optional[str]
    name: Optional[str]
    title: str
    status: Optional[str]
    level: str
    description: str
    author: Optional[str]
    tags: List[str]
    falsepositives: List[str]
    references: List[str]
    logsource: Dict[str, str]
    attack: AttackMapping
    generate: bool
    timeframe: Optional[float]
    selections: Dict[str, Selection]
    conditions: List[ParsedCondition]
    sequence: Optional[SequenceSpec]
    tests: Dict[str, List[Any]]

    @property
    def key(self) -> str:
        """Stable unique key: the rule id, or ``path#index`` without one."""
        return self.id or f"{self.path}#{self.index}"

    @property
    def kind(self) -> str:
        if self.sequence is not None:
            return "sequence"
        if any(c.aggregation for c in self.conditions):
            return "aggregation"
        return "detection"

    @property
    def level_rank(self) -> int:
        return level_rank(self.level)

    def refs(self) -> List[str]:
        """Names this rule can be referenced by (id and name)."""
        return [r for r in (self.id, self.name) if r]


def level_rank(level: Optional[str]) -> int:
    try:
        return LEVELS.index(str(level).lower())
    except ValueError:
        return -1


def parse_duration(value: Any) -> float:
    """Parse ``30s``/``5m``/``2h``/``1d`` into seconds."""
    if isinstance(value, str):
        m = _DURATION_RE.match(value)
        if m:
            seconds = int(m.group(1)) * _DURATION_UNITS[m.group(2)]
            if seconds > 0:
                return float(seconds)
    raise RuleError(f"invalid duration {value!r} (use e.g. 30s, 5m, 2h, 1d)")


def _str_list(raw: Dict[str, Any], key: str) -> List[str]:
    value = raw.get(key)
    if value is None:
        return []
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        return [str(value)]
    if isinstance(value, list) and all(isinstance(v, (str, int, float)) and not isinstance(v, bool) for v in value):
        return [str(v) for v in value]
    raise RuleError(f"'{key}' must be a list of strings")


def _opt_str(raw: Dict[str, Any], key: str) -> Optional[str]:
    value = raw.get(key)
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        raise RuleError(f"'{key}' must be a string")
    return str(value)


def compile_rule(raw: Any, path: str = "<memory>", index: int = 0) -> Rule:
    """Compile one parsed YAML document into a :class:`Rule`.

    Raises :class:`RuleError` for anything that would make the rule
    unusable.  Style problems are left to :mod:`detectlite.lint`.
    """
    if not isinstance(raw, dict):
        raise RuleError("a rule must be a YAML mapping")
    title = _opt_str(raw, "title") or ""
    level = (_opt_str(raw, "level") or "medium").lower()
    tags = _str_list(raw, "tags")
    logsource_raw = raw.get("logsource") or {}
    if not isinstance(logsource_raw, dict):
        raise RuleError("'logsource' must be a mapping")
    logsource = {str(k): str(v) for k, v in logsource_raw.items() if v is not None and not isinstance(v, (dict, list))}
    generate = raw.get("generate", True)
    if not isinstance(generate, bool):
        raise RuleError("'generate' must be true or false")

    detection = raw.get("detection")
    sequence_raw = raw.get("sequence")
    if detection is not None and sequence_raw is not None:
        raise RuleError("a rule has either 'detection' or 'sequence', not both")
    if detection is None and sequence_raw is None:
        raise RuleError("missing 'detection'")

    selections: Dict[str, Selection] = {}
    conditions: List[ParsedCondition] = []
    timeframe: Optional[float] = None
    sequence: Optional[SequenceSpec] = None

    tf_raw = None
    if isinstance(detection, dict) and "timeframe" in detection:
        tf_raw = detection["timeframe"]
    elif "timeframe" in raw:
        tf_raw = raw["timeframe"]
    if tf_raw is not None:
        timeframe = parse_duration(tf_raw)

    if detection is not None:
        if not isinstance(detection, dict):
            raise RuleError("'detection' must be a mapping")
        for name, value in detection.items():
            if name in RESERVED_DETECTION_KEYS:
                continue
            try:
                selections[name] = compile_selection(name, value)
            except CompileError as exc:
                raise RuleError(str(exc)) from None
        if not selections:
            raise RuleError("'detection' defines no selections")
        cond_raw = detection.get("condition")
        if cond_raw is None:
            raise RuleError("missing 'detection.condition'")
        cond_list = cond_raw if isinstance(cond_raw, list) else [cond_raw]
        if not cond_list:
            raise RuleError("'detection.condition' is empty")
        for cond in cond_list:
            if not isinstance(cond, str):
                raise RuleError("each condition must be a string")
            try:
                conditions.append(parse_condition(cond, list(selections)))
            except ConditionError as exc:
                raise RuleError(f"condition {cond!r}: {exc}") from None
    else:
        sequence = _compile_sequence(raw, sequence_raw)

    tests = _compile_tests(raw.get("tests"))
    rule_id = _opt_str(raw, "id")
    return Rule(
        raw=raw,
        path=path,
        index=index,
        id=rule_id.strip() if rule_id else None,
        name=_opt_str(raw, "name"),
        title=title,
        status=(_opt_str(raw, "status") or None),
        level=level,
        description=_opt_str(raw, "description") or "",
        author=_opt_str(raw, "author"),
        tags=tags,
        falsepositives=_str_list(raw, "falsepositives"),
        references=_str_list(raw, "references"),
        logsource=logsource,
        attack=parse_tags(tags),
        generate=generate,
        timeframe=timeframe,
        selections=selections,
        conditions=conditions,
        sequence=sequence,
        tests=tests,
    )


def _compile_sequence(raw: Dict[str, Any], seq: Any) -> SequenceSpec:
    if not isinstance(seq, list) or len(seq) < 2:
        raise RuleError("'sequence' must be a list of at least two rule ids or names")
    if not all(isinstance(s, str) and s.strip() for s in seq):
        raise RuleError("'sequence' entries must be rule ids or names")
    if "within" not in raw:
        raise RuleError("a 'sequence' rule needs 'within' (e.g. within: 10m)")
    within = parse_duration(raw["within"])
    by_raw = raw.get("by")
    if by_raw is None:
        by: List[str] = []
    elif isinstance(by_raw, str):
        by = [by_raw]
    elif isinstance(by_raw, list) and all(isinstance(b, str) for b in by_raw):
        by = list(by_raw)
    else:
        raise RuleError("'by' must be a field name or a list of field names")
    return SequenceSpec(refs=[s.strip() for s in seq], within=within, by=by)


def _compile_tests(tests: Any) -> Dict[str, List[Any]]:
    if tests is None:
        return {}
    if not isinstance(tests, dict):
        raise RuleError("'tests' must be a mapping with 'match' and/or 'nomatch'")
    out: Dict[str, List[Any]] = {}
    for key, value in tests.items():
        if key not in ("match", "nomatch"):
            raise RuleError(f"unknown key 'tests.{key}' (use match / nomatch)")
        if not isinstance(value, list):
            raise RuleError(f"'tests.{key}' must be a list of examples")
        for example in value:
            if isinstance(example, dict):
                continue
            if isinstance(example, list) and example and all(isinstance(e, dict) for e in example):
                continue
            raise RuleError(f"each 'tests.{key}' example must be an event mapping or a list of events")
        out[key] = value
    return out


# ---------------------------------------------------------------------------
# files
# ---------------------------------------------------------------------------

def bundled_rules_dir() -> str:
    """Directory of the starter rules shipped inside the package."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")


def display_path(path: str) -> str:
    """Show bundled rules as ``bundled:<dir>/<file>`` instead of an install path."""
    base = bundled_rules_dir()
    try:
        full = os.path.abspath(path)
        if os.path.commonpath([full, base]) == base:
            return "bundled:" + os.path.relpath(full, base).replace(os.sep, "/")
    except ValueError:  # different drives on Windows
        pass
    return path


def iter_rule_files(paths: Iterable[str], problems: List[LoadProblem]) -> List[str]:
    """Expand files and directories into a sorted list of rule files.

    Symlinks found while walking a directory are skipped (and reported);
    paths given explicitly are used as-is.
    """
    out: List[str] = []
    for path in paths:
        try:
            st = os.stat(path)
        except OSError as exc:
            problems.append(LoadProblem(path, f"cannot access: {exc.strerror or exc}"))
            continue
        if stat.S_ISDIR(st.st_mode):
            found: List[str] = []
            for root, dirs, files in os.walk(path, followlinks=False):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and not os.path.islink(os.path.join(root, d)))
                for name in sorted(files):
                    if not name.lower().endswith(RULE_EXTENSIONS):
                        continue
                    full = os.path.join(root, name)
                    if os.path.islink(full):
                        problems.append(LoadProblem(full, "skipped symlink"))
                        continue
                    found.append(full)
            out.extend(sorted(found))
        elif stat.S_ISREG(st.st_mode):
            out.append(path)
        else:
            problems.append(LoadProblem(path, "not a regular file or directory"))
    if len(out) > MAX_RULE_FILES:
        problems.append(LoadProblem(str(len(out)), f"too many rule files (limit {MAX_RULE_FILES})"))
        out = out[:MAX_RULE_FILES]
    return out


def read_capped(path: str, max_bytes: int) -> bytes:
    """Read at most ``max_bytes``; raise ``ValueError`` if the file is larger."""
    with open(path, "rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"file larger than {max_bytes} bytes")
    return data


def load_rule_file(path: str, problems: List[LoadProblem], max_bytes: int = MAX_RULE_FILE_BYTES) -> List[Rule]:
    """Load every rule document from ``path``; problems are appended."""
    try:
        data = read_capped(path, max_bytes)
    except (OSError, ValueError) as exc:
        problems.append(LoadProblem(path, f"cannot read: {exc}"))
        return []
    try:
        docs = yamlsubset.load_all(data, max_bytes=max_bytes)
    except yamlsubset.YAMLError as exc:
        problems.append(LoadProblem(path, f"YAML: {exc.message}", exc.line))
        return []
    rules = []
    for idx, doc in enumerate(docs):
        try:
            rules.append(compile_rule(doc, path, idx))
        except RuleError as exc:
            label = f" (document {idx + 1})" if len(docs) > 1 else ""
            problems.append(LoadProblem(path, f"{exc}{label}"))
    return rules


def link_rules(rules: List[Rule], problems: List[LoadProblem]) -> List[Rule]:
    """Check id uniqueness and resolve sequence references.

    Rules with unresolvable references are dropped (and reported).
    """
    by_ref: Dict[str, Rule] = {}
    kept: List[Rule] = []
    for rule in rules:
        clash = [r for r in rule.refs() if r in by_ref]
        if clash:
            problems.append(LoadProblem(rule.path, f"duplicate rule id/name '{clash[0]}' (also in {by_ref[clash[0]].path})"))
            continue
        for r in rule.refs():
            by_ref[r] = rule
        kept.append(rule)
    final: List[Rule] = []
    for rule in kept:
        if rule.sequence is not None:
            resolved = []
            ok = True
            for ref in rule.sequence.refs:
                target = by_ref.get(ref)
                if target is None:
                    problems.append(LoadProblem(rule.path, f"sequence references unknown rule '{ref}'"))
                    ok = False
                    break
                if target.sequence is not None:
                    problems.append(LoadProblem(rule.path, f"sequence step '{ref}' is itself a sequence (not supported)"))
                    ok = False
                    break
                resolved.append(target.key)
            if not ok:
                continue
            rule.sequence.resolved = resolved
        final.append(rule)
    return final


def load_rules(paths: Sequence[str], max_bytes: int = MAX_RULE_FILE_BYTES) -> Tuple[List[Rule], List[LoadProblem]]:
    """Load, compile and link all rules found under ``paths``.

    Returns the usable rules (in deterministic path/document order) and the
    list of problems.  Callers decide whether problems are fatal.
    """
    problems: List[LoadProblem] = []
    rules: List[Rule] = []
    for path in iter_rule_files(paths, problems):
        rules.extend(load_rule_file(path, problems, max_bytes))
    return link_rules(rules, problems), problems
