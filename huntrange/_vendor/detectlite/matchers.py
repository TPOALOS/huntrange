"""Field matching: Sigma value semantics, modifiers and selections.

A *selection* is one named entry under ``detection:``.  It is either

* a mapping (all fields must match: AND),
* a list of mappings (any mapping may match: OR), or
* a list of plain values / a single value (keyword search: any string value
  anywhere in the event contains one of the keywords).

Within one field, a list of values is an OR unless the ``all`` modifier is
used.  String comparison is case-insensitive unless ``cased`` is given.
Values support the Sigma wildcards ``*`` (any run of characters) and ``?``
(one character); ``\\*``, ``\\?`` and ``\\\\`` escape them.  Wildcards are
matched by a linear-time segment search, never by building a regex.
"""

from __future__ import annotations

import ipaddress
import math
import re
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from .regexguard import RegexRejected, check_regex

__all__ = [
    "CompileError",
    "EventContext",
    "MISSING",
    "MAX_MATCH_LEN",
    "KNOWN_MODIFIERS",
    "UNSUPPORTED_MODIFIERS",
    "lookup",
    "compile_selection",
    "parse_wildcards",
    "glob_match",
    "Selection",
    "FieldCondition",
]

MAX_MATCH_LEN = 65536
MAX_FLATTEN_VALUES = 4096
MAX_FLATTEN_DEPTH = 16

KNOWN_MODIFIERS = {
    "contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr",
    "lt", "lte", "gt", "gte", "exists", "cased",
}
UNSUPPORTED_MODIFIERS = {
    "windash", "base64", "base64offset", "utf16", "utf16le", "utf16be", "wide",
    "expand", "fieldref",
}
_STRING_MODS = ("contains", "startswith", "endswith")
_NUMERIC_MODS = ("lt", "lte", "gt", "gte")


class CompileError(ValueError):
    """A detection construct that cannot be compiled."""


class _Missing:
    __slots__ = ()

    def __repr__(self) -> str:
        return "MISSING"


MISSING: Any = _Missing()

# wildcard tokens
_STAR = object()
_ONE = object()
Token = Union[str, object]


# ---------------------------------------------------------------------------
# events and field lookup
# ---------------------------------------------------------------------------

class EventContext:
    """Wraps an event's fields with per-event lookup caches."""

    __slots__ = ("fields", "_cache", "_flat")

    def __init__(self, fields: Dict[str, Any]) -> None:
        self.fields = fields
        self._cache: Dict[str, Any] = {}
        self._flat: Optional[List[str]] = None

    def get(self, path: str) -> Any:
        try:
            return self._cache[path]
        except KeyError:
            value = lookup(self.fields, path)
            self._cache[path] = value
            return value

    def flat_strings(self) -> List[str]:
        """All scalar values of the event as lowercase strings (bounded)."""
        if self._flat is None:
            out: List[str] = []
            _flatten(self.fields, out, 0)
            self._flat = out
        return self._flat


def _flatten(value: Any, out: List[str], depth: int) -> None:
    if len(out) >= MAX_FLATTEN_VALUES or depth > MAX_FLATTEN_DEPTH:
        return
    if isinstance(value, dict):
        for v in value.values():
            _flatten(v, out, depth + 1)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _flatten(v, out, depth + 1)
    else:
        text = to_text(value)
        if text is not None:
            out.append(text[:MAX_MATCH_LEN].lower())


def lookup(fields: Dict[str, Any], path: str) -> Any:
    """Look up ``path`` in an event.

    An exact (possibly dotted) top-level key wins; otherwise the dotted path
    is walked through nested mappings.  Lists along the way are searched
    element-wise and the found values are returned as a list.  Returns
    :data:`MISSING` when nothing is found.
    """
    if path in fields:
        return fields[path]
    if "." not in path:
        return MISSING
    return _walk_path(fields, path.split("."), 0)


def _walk_path(node: Any, parts: List[str], idx: int) -> Any:
    if idx == len(parts):
        return node
    if isinstance(node, dict):
        # allow keys that themselves contain dots at this level
        for j in range(len(parts), idx, -1):
            key = ".".join(parts[idx:j])
            if key in node:
                found = _walk_path(node[key], parts, j)
                if found is not MISSING:
                    return found
        return MISSING
    if isinstance(node, list):
        found_values = []
        for item in node[:MAX_FLATTEN_VALUES]:
            v = _walk_path(item, parts, idx)
            if v is not MISSING:
                found_values.append(v)
        return found_values if found_values else MISSING
    return MISSING


def to_text(value: Any) -> Optional[str]:
    """Convert a scalar event or rule value to the string used for matching."""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer():
            return str(int(value))
        return repr(value)
    return None


def _candidates(value: Any) -> List[Any]:
    """Scalar candidates of an event value (lists are matched element-wise)."""
    if isinstance(value, list):
        out: List[Any] = []
        for v in value[:MAX_FLATTEN_VALUES]:
            if isinstance(v, list):
                out.extend(x for x in v[:MAX_FLATTEN_VALUES] if not isinstance(x, (list, dict)))
            elif not isinstance(v, dict):
                out.append(v)
        return out
    if isinstance(value, dict):
        return []
    return [value]


# ---------------------------------------------------------------------------
# wildcard matching
# ---------------------------------------------------------------------------

def parse_wildcards(text: str) -> List[Token]:
    """Split a Sigma value into literal characters, ``*`` and ``?`` tokens."""
    tokens: List[Token] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n and text[i + 1] in "*?\\":
            tokens.append(text[i + 1])
            i += 2
            continue
        if ch == "*":
            if not tokens or tokens[-1] is not _STAR:
                tokens.append(_STAR)
        elif ch == "?":
            tokens.append(_ONE)
        else:
            tokens.append(ch)
        i += 1
    return tokens


Segment = Tuple[Optional[str], ...]  # None means "any one character"


def _segments(tokens: Sequence[Token]) -> List[Segment]:
    segs: List[Segment] = []
    current: List[Optional[str]] = []
    for tok in tokens:
        if tok is _STAR:
            segs.append(tuple(current))
            current = []
        elif tok is _ONE:
            current.append(None)
        else:
            current.append(tok)  # type: ignore[arg-type]
    segs.append(tuple(current))
    return segs


def _seg_at(seg: Segment, s: str, pos: int) -> bool:
    if pos < 0 or pos + len(seg) > len(s):
        return False
    for k, ch in enumerate(seg):
        if ch is not None and s[pos + k] != ch:
            return False
    return True


def _seg_find(seg: Segment, s: str, start: int, limit: int) -> int:
    if not seg:
        return start
    if None not in seg:
        return s.find("".join(seg), start, limit)  # type: ignore[arg-type]
    last = limit - len(seg)
    pos = start
    while pos <= last:
        if _seg_at(seg, s, pos):
            return pos
        pos += 1
    return -1


def glob_match(segs: List[Segment], s: str) -> bool:
    """Match pre-split wildcard segments against ``s`` (anchored at both ends).

    Greedy leftmost placement of the middle segments is correct for patterns
    made of ``*``-separated segments and runs in O(len(s) * len(pattern)).
    """
    if len(segs) == 1:
        return len(segs[0]) == len(s) and _seg_at(segs[0], s, 0)
    first, last = segs[0], segs[-1]
    if not _seg_at(first, s, 0):
        return False
    pos = len(first)
    tail_start = len(s) - len(last)
    if tail_start < pos or not _seg_at(last, s, tail_start):
        return False
    for seg in segs[1:-1]:
        idx = _seg_find(seg, s, pos, tail_start)
        if idx < 0:
            return False
        pos = idx + len(seg)
    return True


# ---------------------------------------------------------------------------
# value patterns
# ---------------------------------------------------------------------------

class _Pattern:
    description = ""

    def match(self, value: Any) -> bool:  # pragma: no cover - interface
        raise NotImplementedError


class NullPattern(_Pattern):
    """Matches a missing field or a JSON ``null``."""

    description = "is empty/absent"

    def match(self, value: Any) -> bool:
        return value is MISSING or value is None or value == []


class StringPattern(_Pattern):
    """Equality / contains / startswith / endswith with Sigma wildcards."""

    def __init__(self, raw: str, mode: str, cased: bool) -> None:
        self.raw = raw
        self.mode = mode
        self.cased = cased
        text = raw if cased else raw.lower()
        tokens = parse_wildcards(text)
        if mode in ("contains", "endswith") and (not tokens or tokens[0] is not _STAR):
            tokens.insert(0, _STAR)
        if mode in ("contains", "startswith") and (not tokens or tokens[-1] is not _STAR):
            tokens.append(_STAR)
        self.segs = _segments(tokens)
        self.fast = _fast_form(self.segs)
        verb = {"eq": "equals", "contains": "contains", "startswith": "starts with", "endswith": "ends with"}[mode]
        self.description = f"{verb} {raw!r}" + ("" if not cased else " (case-sensitive)")

    def match(self, value: Any) -> bool:
        text = to_text(value)
        if text is None:
            return False
        text = text[:MAX_MATCH_LEN]
        if not self.cased:
            text = text.lower()
        fast = self.fast
        if fast is not None:
            kind, lit = fast
            if kind == "eq":
                return text == lit
            if kind == "contains":
                return lit in text
            if kind == "startswith":
                return text.startswith(lit)
            return text.endswith(lit)
        return glob_match(self.segs, text)


def _fast_form(segs: List[Segment]) -> Optional[Tuple[str, str]]:
    """Recognise wildcard patterns that plain string methods can answer."""
    if any(None in seg for seg in segs):
        return None
    joined = ["".join(seg) for seg in segs]  # type: ignore[arg-type]
    if len(segs) == 1:
        return ("eq", joined[0])
    if len(segs) == 2:
        if joined[0] == "":
            return ("endswith", joined[1])
        if joined[1] == "":
            return ("startswith", joined[0])
        return None
    if len(segs) == 3 and joined[0] == "" and joined[2] == "":
        return ("contains", joined[1])
    return None


class RegexPattern(_Pattern):
    def __init__(self, raw: str, flags: int) -> None:
        problems, _ = check_regex(raw)
        if problems:
            raise CompileError(f"regex {raw!r} rejected: {problems[0]}")
        try:
            self.rx = re.compile(raw, flags)
        except (re.error, RecursionError, OverflowError, ValueError) as exc:  # pragma: no cover
            raise CompileError(f"invalid regex {raw!r}: {exc}") from None
        self.raw = raw
        self.description = f"matches regex {raw!r}" + (" (ignore case)" if flags & re.IGNORECASE else "")

    def match(self, value: Any) -> bool:
        text = to_text(value)
        if text is None:
            return False
        return self.rx.search(text[:MAX_MATCH_LEN]) is not None


class CidrPattern(_Pattern):
    def __init__(self, raw: Any) -> None:
        try:
            self.net = ipaddress.ip_network(str(raw).strip(), strict=False)
        except ValueError:
            raise CompileError(f"invalid CIDR {raw!r}") from None
        self.description = f"is an IP address in {self.net}"

    def match(self, value: Any) -> bool:
        text = to_text(value)
        if text is None or len(text) > 64:
            return False
        try:
            addr = ipaddress.ip_address(text.strip().strip("[]"))
        except ValueError:
            return False
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None and self.net.version == 4:
            addr = addr.ipv4_mapped
        return addr.version == self.net.version and addr in self.net


class NumericPattern(_Pattern):
    _OPS = {"lt": "<", "lte": "<=", "gt": ">", "gte": ">="}

    def __init__(self, op: str, raw: Any) -> None:
        number = _to_number(raw)
        if number is None:
            raise CompileError(f"'{op}' needs a number, got {raw!r}")
        self.op = op
        self.number = number
        self.description = f"is {self._OPS[op]} {raw}"

    def match(self, value: Any) -> bool:
        number = _to_number(value)
        if number is None:
            return False
        if self.op == "lt":
            return number < self.number
        if self.op == "lte":
            return number <= self.number
        if self.op == "gt":
            return number > self.number
        return number >= self.number


def _to_number(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        f = float(value)
        return f if math.isfinite(f) else None
    if isinstance(value, str) and 0 < len(value) <= 64:
        try:
            f = float(value.strip())
        except ValueError:
            return None
        return f if math.isfinite(f) else None
    return None


# ---------------------------------------------------------------------------
# field conditions and selections
# ---------------------------------------------------------------------------

class FieldCondition:
    """One ``Field|modifiers: values`` entry of a selection mapping."""

    def __init__(self, key: str, values: Any) -> None:
        if not isinstance(key, str):
            raise CompileError("field names must be strings")
        parts = key.split("|")
        self.field = parts[0].strip()
        self.modifiers = [m.strip() for m in parts[1:]]
        self.key = key
        for mod in self.modifiers:
            if mod in UNSUPPORTED_MODIFIERS:
                raise CompileError(f"modifier '{mod}' is not supported by detectlite")
            if mod not in KNOWN_MODIFIERS:
                raise CompileError(f"unknown modifier '{mod}' in '{key}'")
        mods = set(self.modifiers)
        if len(mods) != len(self.modifiers):
            raise CompileError(f"duplicate modifier in '{key}'")
        self.all = "all" in mods
        self.exists: Optional[bool] = None
        string_mods = [m for m in self.modifiers if m in _STRING_MODS]
        numeric_mods = [m for m in self.modifiers if m in _NUMERIC_MODS]
        exclusive = [m for m in ("re", "cidr", "exists") if m in mods]
        if len(string_mods) > 1:
            raise CompileError(f"'{key}': only one of contains/startswith/endswith may be used")
        if len(numeric_mods) > 1:
            raise CompileError(f"'{key}': only one of lt/lte/gt/gte may be used")
        if len(exclusive) + bool(string_mods) + bool(numeric_mods) > 1:
            raise CompileError(f"'{key}': incompatible modifiers")
        if mods & {"i", "m", "s"} and "re" not in mods:
            raise CompileError(f"'{key}': i/m/s modifiers only apply to 're'")
        if "cased" in mods and (exclusive or numeric_mods):
            raise CompileError(f"'{key}': 'cased' only applies to string matching")
        value_list = values if isinstance(values, list) else [values]
        if not value_list:
            raise CompileError(f"'{key}': empty value list")
        if "exists" in mods:
            if len(value_list) != 1 or not isinstance(value_list[0], bool):
                raise CompileError(f"'{key}': 'exists' needs true or false")
            self.exists = value_list[0]
            self.patterns: List[_Pattern] = []
            self.has_null = False
            return
        patterns: List[_Pattern] = []
        for v in value_list:
            if isinstance(v, (dict, list)):
                raise CompileError(f"'{key}': values must be scalars")
            if v is None:
                if exclusive or numeric_mods or string_mods:
                    raise CompileError(f"'{key}': null cannot be combined with modifiers")
                patterns.append(NullPattern())
            elif "re" in mods:
                if not isinstance(v, str):
                    raise CompileError(f"'{key}': regex must be a string")
                flags = (re.IGNORECASE if "i" in mods else 0) | (re.MULTILINE if "m" in mods else 0) | (
                    re.DOTALL if "s" in mods else 0)
                patterns.append(RegexPattern(v, flags))
            elif "cidr" in mods:
                patterns.append(CidrPattern(v))
            elif numeric_mods:
                patterns.append(NumericPattern(numeric_mods[0], v))
            else:
                text = to_text(v)
                if text is None:  # pragma: no cover - floats/ints/bools/strs all convert
                    raise CompileError(f"'{key}': unsupported value {v!r}")
                patterns.append(StringPattern(text, string_mods[0] if string_mods else "eq", "cased" in mods))
        self.patterns = patterns
        self.has_null = any(isinstance(p, NullPattern) for p in patterns)

    def match(self, ctx: EventContext) -> bool:
        value = ctx.get(self.field) if self.field else ctx.flat_strings()
        if self.exists is not None:
            return (value is not MISSING) == self.exists
        if value is MISSING and not self.has_null:
            return False
        if isinstance(value, (list, dict)):
            candidates: Sequence[Any] = _candidates(value)
        else:
            candidates = (value,)
        want_all = self.all
        for pattern in self.patterns:
            if isinstance(pattern, NullPattern):
                ok = pattern.match(value)
            elif value is MISSING:
                ok = False
            else:
                ok = False
                for c in candidates:
                    if pattern.match(c):
                        ok = True
                        break
            if ok and not want_all:
                return True
            if not ok and want_all:
                return False
        return want_all

    def describe(self) -> str:
        field = f"field '{self.field}'" if self.field else "any field"
        if self.exists is not None:
            return f"{field} {'exists' if self.exists else 'does not exist'}"
        joiner = " AND " if self.all else " OR "
        return f"{field} " + joiner.join(p.description for p in self.patterns)


class Selection:
    """A compiled named selection."""

    def __init__(self, name: str, kind: str, groups: List[List[FieldCondition]], keywords: List[StringPattern]) -> None:
        self.name = name
        self.kind = kind  # "map", "maplist" or "keywords"
        self.groups = groups
        self.keywords = keywords

    def match(self, ctx: EventContext) -> bool:
        if self.kind == "keywords":
            values = ctx.flat_strings()
            return any(kw.match(v) for kw in self.keywords for v in values)
        for group in self.groups:
            for cond in group:
                if not cond.match(ctx):
                    break
            else:
                return True
        return False

    def fields(self) -> List[str]:
        return sorted({c.field for g in self.groups for c in g if c.field})

    def describe(self) -> List[str]:
        """Human-readable description lines."""
        if self.kind == "keywords":
            return ["any value in the event contains one of: " + ", ".join(repr(k.raw) for k in self.keywords)]
        lines = []
        for idx, group in enumerate(self.groups):
            prefix = "" if len(self.groups) == 1 else f"alternative {idx + 1}: "
            lines.append(prefix + " AND ".join(c.describe() for c in group))
        return lines


def compile_selection(name: str, value: Any) -> Selection:
    """Compile the YAML value of a named selection."""
    if isinstance(value, dict):
        return Selection(name, "map", [_compile_map(name, value)], [])
    if isinstance(value, list):
        if not value:
            raise CompileError(f"selection '{name}' is empty")
        if all(isinstance(v, dict) for v in value):
            return Selection(name, "maplist", [_compile_map(name, v) for v in value], [])
        if all(isinstance(v, (str, int, float)) and not isinstance(v, bool) for v in value):
            return Selection(name, "keywords", [], [StringPattern(to_text(v) or "", "contains", False) for v in value])
        raise CompileError(f"selection '{name}' mixes mappings and plain values")
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        return Selection(name, "keywords", [], [StringPattern(to_text(value) or "", "contains", False)])
    raise CompileError(f"selection '{name}' must be a mapping, a list or a keyword")


def _compile_map(name: str, mapping: Dict[str, Any]) -> List[FieldCondition]:
    if not mapping:
        raise CompileError(f"selection '{name}' has an empty mapping")
    conds = []
    for key in mapping:
        try:
            conds.append(FieldCondition(key, mapping[key]))
        except CompileError as exc:
            raise CompileError(f"selection '{name}': {exc}") from None
    return conds


def iter_regexes(selections: Dict[str, Selection]) -> Iterator[Tuple[str, str]]:
    """Yield ``(selection name, regex source)`` for every regex used."""
    for name, sel in selections.items():
        for group in sel.groups:
            for cond in group:
                for p in cond.patterns:
                    if isinstance(p, RegexPattern):
                        yield name, p.raw


__all__.append("iter_regexes")
__all__.append("to_text")
__all__.append("RegexRejected")
