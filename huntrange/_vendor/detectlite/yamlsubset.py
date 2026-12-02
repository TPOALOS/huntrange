"""A small, safe YAML-subset parser sufficient for Sigma-style rules.

Supported:

* block mappings and block sequences, nested by indentation (spaces only)
* plain scalars resolved to str / int / float / bool / None (YAML 1.2 core
  schema; ``yes``/``no``/``on``/``off`` stay strings, numbers with a leading
  zero such as ``0755`` stay strings)
* single- and double-quoted strings (with the usual escapes)
* literal ``|`` and folded ``>`` block scalars with chomping (``-``/``+``)
  and explicit indentation indicators
* simple flow collections ``[a, b]`` and ``{a: 1, b: [x]}`` (may span lines)
* comments, multi-document streams separated by ``---`` (``...`` ends one)

Rejected with :class:`YAMLError` (always carrying a line number when one is
known): anchors, aliases, tags, merge keys, complex ``?`` keys, directives,
multi-line plain scalars, duplicate keys, tabs used for indentation, control
characters, and anything else outside the subset.  Input size, nesting depth
and node count are bounded.  Nothing is ever evaluated or instantiated:
mapping keys are always strings and values are only plain Python data.
"""

from __future__ import annotations

import re
from typing import Any, List, Optional, Tuple

__all__ = [
    "YAMLError",
    "loads",
    "load_all",
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_DEPTH",
    "DEFAULT_MAX_NODES",
]

DEFAULT_MAX_BYTES = 1 << 20  # 1 MiB of text per stream
DEFAULT_MAX_DEPTH = 32
DEFAULT_MAX_NODES = 200_000


class YAMLError(ValueError):
    """Raised for any input outside the supported, safe YAML subset."""

    def __init__(self, message: str, line: Optional[int] = None) -> None:
        self.message = message
        self.line = line
        super().__init__(f"line {line}: {message}" if line else message)


_CTRL_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f￾￿]")
_INT_RE = re.compile(r"[-+]?[0-9]+\Z")
_HEX_RE = re.compile(r"0x[0-9a-fA-F]+\Z")
_OCT_RE = re.compile(r"0o[0-7]+\Z")
_FLOAT_RE = re.compile(r"[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?\Z")
_BLOCK_HEADER_RE = re.compile(r"([|>])(?:([+-])([1-9])?|([1-9])([+-])?)?\Z")
_KEY_COLON_RE = re.compile(r"[ \t]*:(?=[ \t]|\Z)")
_PLAIN_COLON_RE = re.compile(r":(?=[ \t]|\Z)")

_NULLS = {"~", "null", "Null", "NULL", ""}
_TRUES = {"true", "True", "TRUE"}
_FALSES = {"false", "False", "FALSE"}
_INFS = {".inf", ".Inf", ".INF", "+.inf", "+.Inf", "+.INF"}
_NINFS = {"-.inf", "-.Inf", "-.INF"}
_NANS = {".nan", ".NaN", ".NAN"}

_SIMPLE_ESCAPES = {
    "0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n",
    "v": "\v", "f": "\f", "r": "\r", "e": "\x1b", " ": " ", '"': '"',
    "/": "/", "\\": "\\", "N": "\x85", "_": "\xa0", "L": " ",
    "P": " ",
}
_HEX_ESCAPES = {"x": 2, "u": 4, "U": 8}


# ---------------------------------------------------------------------------
# scalar helpers
# ---------------------------------------------------------------------------

def resolve_plain(text: str, line: Optional[int] = None) -> Any:
    """Resolve a plain (unquoted) scalar to a Python value."""
    if text in _NULLS:
        return None
    if text in _TRUES:
        return True
    if text in _FALSES:
        return False
    if text[0] in "&*!":
        raise YAMLError(_indicator_message(text[0]), line)
    if text[0] in "@`":
        raise YAMLError(f"plain scalars may not start with {text[0]!r}; quote the value", line)
    if len(text) <= 64:
        if _INT_RE.match(text):
            digits = text.lstrip("+-")
            if len(digits) > 1 and digits[0] == "0":
                return text  # keep '0755' and friends as strings
            return int(text)
        if _HEX_RE.match(text):
            return int(text[2:], 16)
        if _OCT_RE.match(text):
            return int(text[2:], 8)
        if _FLOAT_RE.match(text) and any(ch.isdigit() for ch in text):
            return float(text)
    if text in _INFS:
        return float("inf")
    if text in _NINFS:
        return float("-inf")
    if text in _NANS:
        return float("nan")
    return text


def _indicator_message(ch: str) -> str:
    return {
        "&": "anchors are not supported",
        "*": "aliases are not supported",
        "!": "tags are not supported",
    }[ch]


def parse_double_quoted(s: str, pos: int, line: Optional[int]) -> Tuple[str, int]:
    """Parse a double-quoted string starting at ``s[pos] == '"'``.

    Returns the decoded string and the index just past the closing quote.
    """
    out: List[str] = []
    i = pos + 1
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == '"':
            return "".join(out), i + 1
        if ch == "\\":
            if i + 1 >= n:
                break
            esc = s[i + 1]
            if esc in _SIMPLE_ESCAPES:
                out.append(_SIMPLE_ESCAPES[esc])
                i += 2
                continue
            if esc in _HEX_ESCAPES:
                width = _HEX_ESCAPES[esc]
                digits = s[i + 2:i + 2 + width]
                if len(digits) != width or any(c not in "0123456789abcdefABCDEF" for c in digits):
                    raise YAMLError(f"invalid \\{esc} escape in double-quoted string", line)
                code = int(digits, 16)
                if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                    raise YAMLError("escape is not a valid Unicode scalar value", line)
                out.append(chr(code))
                i += 2 + width
                continue
            raise YAMLError(f"unknown escape \\{esc} in double-quoted string", line)
        out.append(ch)
        i += 1
    raise YAMLError("unterminated double-quoted string (multi-line quoted strings are not supported)", line)


def parse_single_quoted(s: str, pos: int, line: Optional[int]) -> Tuple[str, int]:
    """Parse a single-quoted string starting at ``s[pos] == "'"``."""
    out: List[str] = []
    i = pos + 1
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "'":
            if i + 1 < n and s[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    raise YAMLError("unterminated single-quoted string (multi-line quoted strings are not supported)", line)


def strip_comment(s: str) -> str:
    """Remove a trailing ``# comment`` (quote-aware) from one line of text."""
    in_single = in_double = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        elif ch == '"' and (i == 0 or s[i - 1] in " \t[{,:"):
            in_double = True
        elif ch == "'" and (i == 0 or s[i - 1] in " \t[{,:"):
            in_single = True
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i]
        i += 1
    return s


def _flow_balance(s: str) -> int:
    """Return the bracket depth left open at the end of ``s`` (quote-aware)."""
    depth = 0
    in_single = in_double = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        elif ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        i += 1
    return depth


# ---------------------------------------------------------------------------
# flow collections
# ---------------------------------------------------------------------------

class _FlowParser:
    """Recursive-descent parser for simple single-logical-line flow nodes."""

    def __init__(self, text: str, line: int, depth: int, owner: "_DocParser") -> None:
        self.s = text
        self.pos = 0
        self.line = line
        self.depth = depth
        self.owner = owner

    def error(self, msg: str) -> YAMLError:
        return YAMLError(msg, self.line)

    def ws(self) -> None:
        while self.pos < len(self.s) and self.s[self.pos] in " \t":
            self.pos += 1

    def peek(self) -> str:
        return self.s[self.pos] if self.pos < len(self.s) else ""

    def parse(self) -> Any:
        self.ws()
        value = self.value(self.depth, in_map=False)
        self.ws()
        if self.pos != len(self.s):
            raise self.error("unexpected text after flow collection")
        return value

    def value(self, depth: int, in_map: bool) -> Any:
        self.owner.count_node(self.line)
        if depth > self.owner.max_depth:
            raise self.error("maximum nesting depth exceeded")
        self.ws()
        ch = self.peek()
        if ch == "[":
            return self.seq(depth)
        if ch == "{":
            return self.mapping(depth)
        if ch == '"':
            val, self.pos = parse_double_quoted(self.s, self.pos, self.line)
            return val
        if ch == "'":
            val, self.pos = parse_single_quoted(self.s, self.pos, self.line)
            return val
        if ch in "&*!":
            raise self.error(_indicator_message(ch))
        return self.plain(in_map_value=in_map)

    def plain(self, in_map_value: bool, as_key: bool = False) -> Any:
        start = self.pos
        stops = ",[]{}"
        while self.pos < len(self.s):
            ch = self.s[self.pos]
            if ch in stops:
                break
            if as_key and ch == ":" and (self.pos + 1 >= len(self.s) or self.s[self.pos + 1] in " \t,}]"):
                break
            self.pos += 1
        text = self.s[start:self.pos].strip()
        if as_key:
            return text
        if not in_map_value and _PLAIN_COLON_RE.search(text):
            raise self.error("key/value pairs inside flow sequences are not supported")
        if text == "":
            return None
        return resolve_plain(text, self.line)

    def seq(self, depth: int) -> List[Any]:
        self.pos += 1
        out: List[Any] = []
        while True:
            self.ws()
            ch = self.peek()
            if ch == "]":
                self.pos += 1
                return out
            if ch == "":
                raise self.error("unterminated flow sequence")
            if ch == ",":
                raise self.error("empty entry in flow sequence")
            out.append(self.value(depth + 1, in_map=False))
            self.ws()
            ch = self.peek()
            if ch == ",":
                self.pos += 1
            elif ch == "]":
                self.pos += 1
                return out
            else:
                raise self.error("expected ',' or ']' in flow sequence")

    def mapping(self, depth: int) -> dict:
        self.pos += 1
        out: dict = {}
        while True:
            self.ws()
            ch = self.peek()
            if ch == "}":
                self.pos += 1
                return out
            if ch == "":
                raise self.error("unterminated flow mapping")
            if ch == '"':
                key, self.pos = parse_double_quoted(self.s, self.pos, self.line)
            elif ch == "'":
                key, self.pos = parse_single_quoted(self.s, self.pos, self.line)
            elif ch in "[{":
                raise self.error("complex keys are not supported")
            elif ch in "&*!":
                raise self.error(_indicator_message(ch))
            elif ch == "?":
                raise self.error("explicit '?' keys are not supported")
            else:
                key = self.plain(in_map_value=False, as_key=True)
            if key == "":
                raise self.error("empty key in flow mapping")
            if key == "<<":
                raise self.error("merge keys are not supported")
            if key in out:
                raise self.error(f"duplicate key {key!r}")
            self.ws()
            if self.peek() == ":":
                self.pos += 1
                self.ws()
                if self.peek() in (",", "}"):
                    out[key] = None
                else:
                    out[key] = self.value(depth + 1, in_map=True)
            else:
                out[key] = None
            self.ws()
            ch = self.peek()
            if ch == ",":
                self.pos += 1
            elif ch == "}":
                self.pos += 1
                return out
            else:
                raise self.error("expected ',' or '}' in flow mapping")


# ---------------------------------------------------------------------------
# block structure
# ---------------------------------------------------------------------------

class _DocParser:
    """Parses one document given as a list of ``(line_number, text)``."""

    def __init__(self, lines: List[Tuple[int, str]], max_depth: int, counter: List[int], max_nodes: int) -> None:
        self.nums = [ln for ln, _ in lines]
        self.text = [tx for _, tx in lines]
        self.n = len(self.text)
        self.max_depth = max_depth
        self.counter = counter
        self.max_nodes = max_nodes

    # -- utilities ---------------------------------------------------------
    def lineno(self, i: int) -> Optional[int]:
        if 0 <= i < self.n:
            return self.nums[i]
        return self.nums[-1] if self.nums else None

    def count_node(self, line: Optional[int]) -> None:
        self.counter[0] += 1
        if self.counter[0] > self.max_nodes:
            raise YAMLError("too many nodes in document", line)

    def is_blank(self, i: int) -> bool:
        stripped = self.text[i].lstrip(" \t")
        return stripped == "" or stripped.startswith("#")

    def skip(self, i: int) -> int:
        while i < self.n and self.is_blank(i):
            i += 1
        return i

    def indent(self, i: int) -> int:
        line = self.text[i]
        k = 0
        while k < len(line) and line[k] == " ":
            k += 1
        if k < len(line) and line[k] == "\t":
            raise YAMLError("tabs are not allowed for indentation", self.lineno(i))
        return k

    @staticmethod
    def is_seq_item(content: str) -> bool:
        return content == "-" or content.startswith("- ") or content.startswith("-\t")

    def split_key(self, content: str, i: int) -> Optional[Tuple[str, str]]:
        """Return ``(key, rest)`` when ``content`` is a ``key: value`` line."""
        line = self.lineno(i)
        first = content[0]
        if first in "\"'":
            parser = parse_double_quoted if first == '"' else parse_single_quoted
            key, pos = parser(content, 0, line)
            m = _KEY_COLON_RE.match(content, pos)
            if not m:
                return None
            return key, content[m.end():]
        if first in "[{":
            return None
        if first == "?" and (len(content) == 1 or content[1] in " \t"):
            raise YAMLError("explicit '?' keys are not supported", line)
        body = strip_comment(content)
        m = _PLAIN_COLON_RE.search(body)
        if not m:
            return None
        key = body[:m.start()].rstrip()
        if key == "":
            raise YAMLError("empty mapping key", line)
        if key[0] in "&*!":
            raise YAMLError(_indicator_message(key[0]), line)
        if key == "<<":
            raise YAMLError("merge keys are not supported", line)
        return key, content[m.end():]

    # -- nodes -------------------------------------------------------------
    def parse_document(self) -> Any:
        i = self.skip(0)
        if i >= self.n:
            return None
        value, i = self.block_node(i, -1, 0)
        i = self.skip(i)
        if i < self.n:
            raise YAMLError("unexpected content (check indentation)", self.lineno(i))
        return value

    def block_node(self, i: int, parent_indent: int, depth: int) -> Tuple[Any, int]:
        if depth > self.max_depth:
            raise YAMLError("maximum nesting depth exceeded", self.lineno(i))
        ind = self.indent(i)
        content = self.text[i][ind:]
        if self.is_seq_item(content):
            return self.sequence(i, ind, depth)
        if self.split_key(content, i) is not None:
            return self.mapping(i, ind, depth)
        return self.value(content, i, parent_indent, depth, allow_same_indent_seq=False)

    def mapping(self, i: int, ind: int, depth: int) -> Tuple[dict, int]:
        self.count_node(self.lineno(i))
        out: dict = {}
        while True:
            i = self.skip(i)
            if i >= self.n:
                break
            li = self.indent(i)
            if li < ind:
                break
            if li > ind:
                raise YAMLError("unexpected indentation", self.lineno(i))
            content = self.text[i][ind:]
            if self.is_seq_item(content):
                raise YAMLError("sequence item found where a mapping key was expected", self.lineno(i))
            kv = self.split_key(content, i)
            if kv is None:
                raise YAMLError("expected 'key: value'", self.lineno(i))
            key, rest = kv
            if key in out:
                raise YAMLError(f"duplicate key {key!r}", self.lineno(i))
            value, i = self.value(rest, i, ind, depth + 1, allow_same_indent_seq=True)
            out[key] = value
        return out, i

    def sequence(self, i: int, ind: int, depth: int) -> Tuple[list, int]:
        self.count_node(self.lineno(i))
        out: list = []
        while True:
            i = self.skip(i)
            if i >= self.n:
                break
            li = self.indent(i)
            if li < ind:
                break
            if li > ind:
                raise YAMLError("unexpected indentation", self.lineno(i))
            content = self.text[i][ind:]
            if not self.is_seq_item(content):
                break
            after = content[1:]
            stripped = after.lstrip(" \t")
            if strip_comment(stripped).strip() == "":
                j = self.skip(i + 1)
                if j < self.n and self.indent(j) > ind:
                    value, i = self.block_node(j, ind, depth + 1)
                else:
                    self.count_node(self.lineno(i))
                    value, i = None, i + 1
            else:
                new_indent = ind + 1 + (len(after) - len(stripped))
                self.text[i] = " " * new_indent + stripped
                value, i = self.block_node(i, ind, depth + 1)
            out.append(value)
        return out, i

    def value(self, rest: str, i: int, parent_indent: int, depth: int,
              allow_same_indent_seq: bool) -> Tuple[Any, int]:
        """Parse the value that starts in ``rest`` on line ``i``."""
        line = self.lineno(i)
        if depth > self.max_depth:
            raise YAMLError("maximum nesting depth exceeded", line)
        body = strip_comment(rest).strip()
        if body == "":
            j = self.skip(i + 1)
            if j < self.n:
                lj = self.indent(j)
                if lj > parent_indent:
                    return self.block_node(j, parent_indent, depth)
                if allow_same_indent_seq and lj == parent_indent and self.is_seq_item(self.text[j][lj:]):
                    return self.sequence(j, lj, depth)
            self.count_node(line)
            return None, i + 1
        first = body[0]
        if first in "|>":
            return self.block_scalar(body, i, parent_indent)
        if first in "[{":
            return self.flow(rest, i, depth)
        if first in "&*!":
            raise YAMLError(_indicator_message(first), line)
        self.count_node(line)
        if first in "\"'":
            parser = parse_double_quoted if first == '"' else parse_single_quoted
            text = rest.lstrip(" \t")
            val, pos = parser(text, 0, line)
            if strip_comment(text[pos:]).strip() != "":
                raise YAMLError("unexpected text after quoted string", line)
            self.check_no_continuation(i, parent_indent)
            return val, i + 1
        if first in "]},":
            raise YAMLError(f"unexpected {first!r}", line)
        if self.is_seq_item(body):
            raise YAMLError("block sequence is not allowed on the same line as a key", line)
        if _PLAIN_COLON_RE.search(body):
            raise YAMLError("nested mappings on one line are not supported (quote the value?)", line)
        self.check_no_continuation(i, parent_indent)
        return resolve_plain(body, line), i + 1

    def check_no_continuation(self, i: int, parent_indent: int) -> None:
        """Reject multi-line plain/quoted scalars (unsupported)."""
        j = self.skip(i + 1)
        if j < self.n and parent_indent >= 0:
            lj = self.indent(j)
            content = self.text[j][lj:]
            own = self.indent(i)
            if lj > own and not self.is_seq_item(content) and self.split_key(content, j) is None:
                raise YAMLError("multi-line scalars are not supported (use '|' or '>')", self.lineno(j))

    def flow(self, rest: str, i: int, depth: int) -> Tuple[Any, int]:
        line = self.lineno(i)
        text = strip_comment(rest).strip()
        j = i + 1
        while _flow_balance(text) > 0:
            if j >= self.n:
                raise YAMLError("unterminated flow collection", line)
            text = text + " " + strip_comment(self.text[j]).strip()
            j += 1
        if _flow_balance(text) < 0:
            raise YAMLError("unbalanced brackets in flow collection", line)
        value = _FlowParser(text, line or 0, depth, self).parse()
        return value, j

    def block_scalar(self, header: str, i: int, parent_indent: int) -> Tuple[str, int]:
        line = self.lineno(i)
        self.count_node(line)
        m = _BLOCK_HEADER_RE.match(header)
        if not m:
            raise YAMLError("invalid block scalar header", line)
        style = m.group(1)
        chomp = m.group(2) or m.group(5) or ""
        explicit = m.group(3) or m.group(4)
        base = parent_indent if parent_indent >= 0 else 0
        content_indent: Optional[int] = None
        if explicit:
            content_indent = (base if parent_indent >= 0 else 0) + int(explicit)
        raw: List[str] = []
        j = i + 1
        while j < self.n:
            text = self.text[j]
            if text.strip(" ") == "":
                raw.append("")
                j += 1
                continue
            k = len(text) - len(text.lstrip(" "))
            if content_indent is None:
                if k <= parent_indent:
                    break
                content_indent = k
            if k < content_indent:
                if text.strip() == "":
                    raw.append("")
                    j += 1
                    continue
                break
            raw.append(text[content_indent:])
            j += 1
        # trailing blank lines belong to the scalar only for chomping purposes
        trailing = 0
        while raw and raw[-1] == "":
            raw.pop()
            trailing += 1
        if style == "|":
            body = "\n".join(raw)
        else:
            body = _fold(raw)
        if not raw:
            return ("\n" * trailing if chomp == "+" else ""), j
        if chomp == "-":
            return body, j
        if chomp == "+":
            return body + "\n" + "\n" * trailing, j
        return body + "\n", j


def _fold(lines: List[str]) -> str:
    """Apply YAML folding to the content lines of a ``>`` block scalar."""
    parts: List[str] = []
    pending_empty = 0
    prev_more = False
    first = True
    for ln in lines:
        if ln == "":
            pending_empty += 1
            continue
        more = ln[0] in " \t"
        if first:
            parts.append("\n" * pending_empty + ln)
        elif pending_empty == 0 and not more and not prev_more:
            parts.append(" " + ln)
        elif more or prev_more:
            parts.append("\n" + "\n" * pending_empty + ln)
        else:
            parts.append("\n" * pending_empty + ln)
        pending_empty = 0
        prev_more = more
        first = False
    return "".join(parts)


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------

def _prepare(text: Any, max_bytes: int) -> List[str]:
    if isinstance(text, (bytes, bytearray)):
        if len(text) > max_bytes:
            raise YAMLError(f"input larger than {max_bytes} bytes")
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise YAMLError(f"input is not valid UTF-8 (byte offset {exc.start})") from None
    if not isinstance(text, str):
        raise YAMLError("input must be str or bytes")
    if len(text) > max_bytes:
        raise YAMLError(f"input larger than {max_bytes} characters")
    if text.startswith("﻿"):
        text = text[1:]
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    m = _CTRL_RE.search(text)
    if m:
        line = text.count("\n", 0, m.start()) + 1
        raise YAMLError("control characters are not allowed", line)
    for k, ch in enumerate(text):
        if 0xD800 <= ord(ch) <= 0xDFFF:
            raise YAMLError("lone surrogate characters are not allowed", text.count("\n", 0, k) + 1)
    return text.split("\n")


def load_all(text: Any, *, max_bytes: int = DEFAULT_MAX_BYTES, max_depth: int = DEFAULT_MAX_DEPTH,
             max_nodes: int = DEFAULT_MAX_NODES) -> List[Any]:
    """Parse every document in ``text``; empty documents are skipped."""
    lines = _prepare(text, max_bytes)
    docs: List[Any] = []
    current: List[Tuple[int, str]] = []
    counter = [0]

    def flush() -> None:
        if any(not (t.strip() == "" or t.lstrip(" \t").startswith("#")) for _, t in current):
            docs.append(_DocParser(list(current), max_depth, counter, max_nodes).parse_document())
        current.clear()

    for idx, line in enumerate(lines, 1):
        if line.startswith("%"):
            raise YAMLError("directives are not supported", idx)
        for marker in ("---", "..."):
            if line.startswith(marker) and (len(line) == 3 or line[3] in " \t"):
                tail = strip_comment(line[3:]).strip()
                if tail:
                    raise YAMLError(f"content after '{marker}' is not supported", idx)
                flush()
                break
        else:
            current.append((idx, line))
    flush()
    return docs


def loads(text: Any, **limits: int) -> Any:
    """Parse a stream that must contain at most one document."""
    docs = load_all(text, **limits)
    if len(docs) > 1:
        raise YAMLError("expected a single document, found several")
    return docs[0] if docs else None
