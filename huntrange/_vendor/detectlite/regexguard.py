"""Heuristic guard against catastrophic-backtracking (ReDoS) regular expressions.

Python's ``re`` engine backtracks, so a rule author's regex such as
``(a+)+$`` can take exponential time on hostile log lines.  This module
parses a pattern with the standard library's own regex parser and:

* **rejects** nested unbounded quantifiers (``(a+)+``, ``(\\w*\\s?)*``),
  quantified groups whose alternatives can match the same text
  (``(a|ab)*``, ``(\\w|\\d)+``), and patterns longer than a size cap;
* **warns** about adjacent unbounded quantifiers over overlapping
  character sets (``\\d+\\d+``, ``.*.*``) and back-references.

It is a heuristic: it never executes the regex on attacker data to find
out, and it cannot prove a pattern safe.  The engine additionally bounds
the length of every string a regex is applied to.
"""

from __future__ import annotations

import re
import sys
from typing import Any, List, Optional, Tuple

if sys.version_info >= (3, 11):  # pragma: no cover - version dependent import
    from re import _constants as _sre_c  # type: ignore[attr-defined]
    from re import _parser as _sre_p  # type: ignore[attr-defined]
else:  # pragma: no cover
    import sre_constants as _sre_c  # type: ignore[no-redef]
    import sre_parse as _sre_p  # type: ignore[no-redef]

__all__ = ["RegexRejected", "check_regex", "compile_guarded", "MAX_PATTERN_LENGTH"]

MAX_PATTERN_LENGTH = 1024

_MAXREPEAT = _sre_c.MAXREPEAT
_REPEATS = {_sre_c.MAX_REPEAT, _sre_c.MIN_REPEAT}
_POSSESSIVE = getattr(_sre_c, "POSSESSIVE_REPEAT", None)
_UNBOUNDED_MIN = 16  # a max repeat >= this counts as "large"


class RegexRejected(ValueError):
    """Raised when a pattern is invalid, too large or ReDoS-prone."""


def _is_large(max_count: Any) -> bool:
    return max_count is _MAXREPEAT or max_count == _MAXREPEAT or (isinstance(max_count, int) and max_count >= _UNBOUNDED_MIN)


def _contains_large_repeat(items: Any) -> bool:
    for op, av in items:
        if op in _REPEATS or (_POSSESSIVE is not None and op == _POSSESSIVE):
            if _is_large(av[1]):
                return True
            if _contains_large_repeat(av[2]):
                return True
        elif op == _sre_c.SUBPATTERN:
            if _contains_large_repeat(av[-1]):
                return True
        elif op == _sre_c.BRANCH:
            if any(_contains_large_repeat(b) for b in av[1]):
                return True
        elif op in (_sre_c.ASSERT, _sre_c.ASSERT_NOT):
            if _contains_large_repeat(av[1]):
                return True
        elif getattr(_sre_c, "ATOMIC_GROUP", None) is not None and op == _sre_c.ATOMIC_GROUP:
            if _contains_large_repeat(av):
                return True
    return False


def _first_set(items: Any) -> Optional[Tuple[str, Any]]:
    """Return a coarse description of what the first char of ``items`` can be."""
    for op, av in items:
        if op == _sre_c.LITERAL:
            return ("lit", av)
        if op in (_sre_c.IN, _sre_c.ANY, _sre_c.CATEGORY, _sre_c.NOT_LITERAL):
            return ("class", None)
        if op == _sre_c.SUBPATTERN:
            return _first_set(av[-1])
        if op in _REPEATS or (_POSSESSIVE is not None and op == _POSSESSIVE):
            if av[0] == 0:
                return ("class", None)  # optional prefix: be conservative
            return _first_set(av[2])
        if op in (_sre_c.AT,):
            continue
        return ("class", None)
    return ("empty", None)


def _branches_overlap(branches: List[Any]) -> bool:
    firsts = [_first_set(b) for b in branches]
    seen = set()
    for kind, val in firsts:
        if kind in ("class", "empty"):
            return True
        if val in seen:
            return True
        seen.add(val)
    return False


def _char_kind(item: Any) -> Optional[str]:
    """Classify a single-character matcher for the adjacency heuristic."""
    op, av = item
    if op == _sre_c.ANY:
        return "any"
    if op in (_sre_c.IN, _sre_c.CATEGORY, _sre_c.NOT_LITERAL):
        return f"class:{av!r}"
    if op == _sre_c.LITERAL:
        return f"lit:{av}"
    return None


def _walk(items: Any, problems: List[str], warnings: List[str], inside_large: bool) -> None:
    prev_large_kind: Optional[str] = None
    for item in items:
        op, av = item
        if op in _REPEATS or (_POSSESSIVE is not None and op == _POSSESSIVE):
            lo, hi, body = av
            large = _is_large(hi)
            possessive = _POSSESSIVE is not None and op == _POSSESSIVE
            if large and not possessive:
                if _contains_large_repeat(body):
                    problems.append("nested quantifiers (e.g. '(a+)+') can backtrack catastrophically")
                for sub_op, sub_av in body:
                    if sub_op == _sre_c.SUBPATTERN:
                        for s_op, s_av in sub_av[-1]:
                            if s_op == _sre_c.BRANCH and _branches_overlap(s_av[1]):
                                problems.append("quantified alternation with overlapping branches (e.g. '(a|ab)*')")
                    elif sub_op == _sre_c.BRANCH and _branches_overlap(sub_av[1]):
                        problems.append("quantified alternation with overlapping branches (e.g. '(a|ab)*')")
                kind = _char_kind(body[0]) if len(body) == 1 else None
                if kind is not None and prev_large_kind is not None:
                    if kind == prev_large_kind or "any" in (kind, prev_large_kind):
                        warnings.append("adjacent unbounded quantifiers over overlapping characters (e.g. '\\d+\\d+')")
                prev_large_kind = kind
            else:
                prev_large_kind = None if lo > 0 else prev_large_kind
            _walk(body, problems, warnings, inside_large or large)
            continue
        if op == _sre_c.SUBPATTERN:
            _walk(av[-1], problems, warnings, inside_large)
        elif op == _sre_c.BRANCH:
            for b in av[1]:
                _walk(b, problems, warnings, inside_large)
        elif op in (_sre_c.ASSERT, _sre_c.ASSERT_NOT):
            _walk(av[1], problems, warnings, inside_large)
        elif op in (_sre_c.GROUPREF, getattr(_sre_c, "GROUPREF_EXISTS", None)):
            warnings.append("back-references make matching cost hard to bound")
        if op not in (_sre_c.AT,):
            prev_large_kind = None


def check_regex(pattern: str, max_length: int = MAX_PATTERN_LENGTH) -> Tuple[List[str], List[str]]:
    """Return ``(problems, warnings)`` for ``pattern``.

    ``problems`` are reasons to reject; an invalid pattern yields one problem.
    """
    if not isinstance(pattern, str):
        return (["regex must be a string"], [])
    if len(pattern) > max_length:
        return ([f"regex longer than {max_length} characters"], [])
    try:
        parsed = _sre_p.parse(pattern, 0)
    except (re.error, RecursionError, OverflowError, ValueError) as exc:
        return ([f"invalid regex: {exc}"], [])
    problems: List[str] = []
    warnings: List[str] = []
    try:
        _walk(list(parsed), problems, warnings, False)
    except RecursionError:
        problems.append("regex nesting too deep")
    # de-duplicate while keeping order
    return (list(dict.fromkeys(problems)), list(dict.fromkeys(warnings)))


def compile_guarded(pattern: str, flags: int = 0, max_length: int = MAX_PATTERN_LENGTH) -> "re.Pattern[str]":
    """Compile ``pattern`` after the ReDoS checks; raise :class:`RegexRejected`."""
    problems, _ = check_regex(pattern, max_length)
    if problems:
        raise RegexRejected(problems[0])
    try:
        return re.compile(pattern, flags)
    except (re.error, RecursionError, OverflowError, ValueError) as exc:  # pragma: no cover - parse() caught it
        raise RegexRejected(f"invalid regex: {exc}") from None
