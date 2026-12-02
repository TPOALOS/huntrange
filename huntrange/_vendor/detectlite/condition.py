"""Parser and evaluator for Sigma ``condition`` expressions.

Grammar (precedence: ``not`` > ``and`` > ``or``)::

    condition   := expr [ '|' aggregation ]
    expr        := term { 'or' term }
    term        := factor { 'and' factor }
    factor      := 'not' factor | '(' expr ')' | quantifier 'of' target | NAME
    quantifier  := 'all' | 'any' | INTEGER
    target      := 'them' | NAME            (NAME may contain '*' wildcards)
    aggregation := 'count' '(' [FIELD] ')' [ 'by' FIELD { ',' FIELD } ] OP NUMBER
    OP          := '>' | '>='

``them`` covers every selection whose name does not start with ``_``.
Only the streaming-friendly ``>`` and ``>=`` aggregation comparisons are
supported; ``near`` and the other Sigma aggregation functions are not.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence, Tuple, Union

__all__ = [
    "ConditionError",
    "Node",
    "Name",
    "Not",
    "And",
    "Or",
    "Quantified",
    "Aggregation",
    "ParsedCondition",
    "parse_condition",
    "referenced_names",
    "evaluate",
    "describe",
    "compile_node",
]

MAX_CONDITION_LENGTH = 4096
MAX_CONDITION_DEPTH = 64


class ConditionError(ValueError):
    """Invalid or unsupported condition."""


@dataclass(frozen=True)
class Name:
    name: str


@dataclass(frozen=True)
class Not:
    child: "Node"


@dataclass(frozen=True)
class And:
    children: Tuple["Node", ...]


@dataclass(frozen=True)
class Or:
    children: Tuple["Node", ...]


@dataclass(frozen=True)
class Quantified:
    quantifier: Union[int, str]  # positive int or "all"
    pattern: str  # selection name pattern, or "them"
    names: Tuple[str, ...] = ()  # resolved selection names


Node = Union[Name, Not, And, Or, Quantified]


@dataclass(frozen=True)
class Aggregation:
    function: str  # "count"
    field: Optional[str]
    group_by: Tuple[str, ...]
    op: str
    threshold: float

    def satisfied(self, value: float) -> bool:
        return value > self.threshold if self.op == ">" else value >= self.threshold

    def describe(self) -> str:
        what = f"distinct values of '{self.field}'" if self.field else "matching events"
        by = (" per " + ", ".join(f"'{g}'" for g in self.group_by)) if self.group_by else " overall"
        num = int(self.threshold) if float(self.threshold).is_integer() else self.threshold
        cmp = "more than" if self.op == ">" else "at least"
        return f"{cmp} {num} {what}{by}"


@dataclass
class ParsedCondition:
    source: str
    expr: Node
    aggregation: Optional[Aggregation] = None
    names: List[str] = field(default_factory=list)
    fn: Optional[Callable[[Callable[[str], bool]], bool]] = None

    def __post_init__(self) -> None:
        if self.fn is None:
            self.fn = compile_node(self.expr)


_TOKEN_RE = re.compile(
    r"\s*(?:(?P<lp>\()|(?P<rp>\))|(?P<pipe>\|)|(?P<op>>=|<=|==|!=|>|<|=)|(?P<comma>,)"
    r"|(?P<num>\d+(?:\.\d+)?)(?![\w*.-])|(?P<word>[A-Za-z0-9_*.\-]+)|(?P<bad>\S))"
)
_KEYWORDS = {"and", "or", "not", "of", "them", "all", "any", "1", "count", "by", "near"}


def _tokenize(text: str) -> List[Tuple[str, str]]:
    tokens = []
    pos = 0
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if not m or m.end() == pos:
            break
        pos = m.end()
        kind = m.lastgroup
        if kind is None:
            continue
        value = m.group(kind)
        if kind == "bad":
            raise ConditionError(f"unexpected character {value!r} in condition")
        tokens.append((kind, value))
    return tokens


class _Parser:
    def __init__(self, tokens: List[Tuple[str, str]], available: Sequence[str]) -> None:
        self.toks = tokens
        self.i = 0
        self.available = list(available)
        self.depth = 0

    def peek(self) -> Tuple[str, str]:
        return self.toks[self.i] if self.i < len(self.toks) else ("end", "")

    def take(self) -> Tuple[str, str]:
        tok = self.peek()
        self.i += 1
        return tok

    def word(self, value: str) -> bool:
        kind, val = self.peek()
        return kind == "word" and val.lower() == value

    def expr(self) -> Node:
        self.depth += 1
        if self.depth > MAX_CONDITION_DEPTH:
            raise ConditionError("condition nested too deeply")
        children = [self.term()]
        while self.word("or"):
            self.take()
            children.append(self.term())
        self.depth -= 1
        return children[0] if len(children) == 1 else Or(tuple(children))

    def term(self) -> Node:
        children = [self.factor()]
        while self.word("and"):
            self.take()
            children.append(self.factor())
        return children[0] if len(children) == 1 else And(tuple(children))

    def factor(self) -> Node:
        kind, val = self.peek()
        if kind == "word" and val.lower() == "not":
            self.take()
            self.depth += 1
            if self.depth > MAX_CONDITION_DEPTH:
                raise ConditionError("condition nested too deeply")
            node = Not(self.factor())
            self.depth -= 1
            return node
        if kind == "lp":
            self.take()
            node = self.expr()
            if self.take()[0] != "rp":
                raise ConditionError("missing ')' in condition")
            return node
        if kind in ("num", "word") and val.lower() in ("all", "any") or kind == "num":
            nxt = self.toks[self.i + 1] if self.i + 1 < len(self.toks) else ("end", "")
            if nxt[0] == "word" and nxt[1].lower() == "of":
                return self.quantified()
            if kind == "num":
                raise ConditionError(f"unexpected number {val!r} (did you mean '{val} of ...'?)")
        if kind == "word":
            low = val.lower()
            if low in ("and", "or", "of", "them", "by", "count"):
                raise ConditionError(f"unexpected keyword '{val}'")
            if low == "near":
                raise ConditionError("'near' is not supported")
            if "*" in val:
                raise ConditionError(f"wildcard '{val}' is only allowed after '1 of' / 'all of'")
            self.take()
            if val not in self.available:
                raise ConditionError(f"condition references undefined selection '{val}'")
            return Name(val)
        if kind == "end":
            raise ConditionError("condition ended unexpectedly")
        raise ConditionError(f"unexpected {val!r} in condition")

    def quantified(self) -> Node:
        kind, val = self.take()
        self.take()  # 'of'
        if kind == "num":
            if "." in val or int(val) < 1:
                raise ConditionError("quantifier must be a positive integer, 'any' or 'all'")
            quant: Union[int, str] = int(val)
        else:
            quant = "all" if val.lower() == "all" else 1
        tkind, target = self.take()
        if tkind != "word":
            raise ConditionError("expected a selection name or 'them' after 'of'")
        if target.lower() == "them":
            names = [n for n in self.available if not n.startswith("_")]
            pattern = "them"
        else:
            pattern = target
            names = [n for n in self.available if fnmatch.fnmatchcase(n, target)]
        if not names:
            raise ConditionError(f"'{pattern}' does not match any selection")
        if isinstance(quant, int) and quant > len(names):
            raise ConditionError(f"'{quant} of {pattern}' can never be true ({len(names)} selections match)")
        return Quantified(quant, pattern, tuple(sorted(names)))

    def aggregation(self) -> Aggregation:
        kind, val = self.take()
        if kind != "word":
            raise ConditionError("expected an aggregation function after '|'")
        func = val.lower()
        if func == "near":
            raise ConditionError("'near' aggregations are not supported")
        if func != "count":
            raise ConditionError(f"aggregation '{val}' is not supported (only count)")
        if self.take()[0] != "lp":
            raise ConditionError("expected '(' after count")
        agg_field = None
        kind, val = self.peek()
        if kind == "word":
            agg_field = val
            self.take()
        if self.take()[0] != "rp":
            raise ConditionError("expected ')' in count()")
        group_by: List[str] = []
        if self.word("by"):
            self.take()
            while True:
                kind, val = self.take()
                if kind != "word":
                    raise ConditionError("expected a field name after 'by'")
                group_by.append(val)
                if self.peek()[0] == "comma":
                    self.take()
                    continue
                break
        kind, op = self.take()
        if kind != "op":
            raise ConditionError("expected a comparison like '> 5' in the aggregation")
        if op not in (">", ">="):
            raise ConditionError(f"aggregation operator '{op}' is not supported (use > or >=)")
        kind, num = self.take()
        if kind != "num":
            raise ConditionError("expected a number in the aggregation")
        if self.peek()[0] != "end":
            raise ConditionError(f"unexpected {self.peek()[1]!r} after aggregation")
        return Aggregation("count", agg_field, tuple(group_by), op, float(num))


def parse_condition(text: str, available: Sequence[str]) -> ParsedCondition:
    """Parse ``text`` against the list of available selection names."""
    if not isinstance(text, str) or not text.strip():
        raise ConditionError("condition must be a non-empty string")
    if len(text) > MAX_CONDITION_LENGTH:
        raise ConditionError("condition too long")
    tokens = _tokenize(text)
    pipe_at = [k for k, t in enumerate(tokens) if t[0] == "pipe"]
    if len(pipe_at) > 1:
        raise ConditionError("only one '|' aggregation is allowed")
    head = tokens[:pipe_at[0]] if pipe_at else tokens
    parser = _Parser(head, available)
    expr = parser.expr()
    if parser.peek()[0] != "end":
        raise ConditionError(f"unexpected {parser.peek()[1]!r} in condition")
    agg = None
    if pipe_at:
        agg = _Parser(tokens[pipe_at[0] + 1:], available).aggregation()
    return ParsedCondition(text, expr, agg, referenced_names(expr))


def referenced_names(node: Node) -> List[str]:
    """Selection names the expression can consult, sorted."""
    out = set()
    stack: List[Node] = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, Name):
            out.add(n.name)
        elif isinstance(n, Not):
            stack.append(n.child)
        elif isinstance(n, (And, Or)):
            stack.extend(n.children)
        elif isinstance(n, Quantified):
            out.update(n.names)
    return sorted(out)


def evaluate(node: Node, is_match: Callable[[str], bool]) -> bool:
    """Evaluate ``node``; ``is_match(name)`` should cache per event."""
    if isinstance(node, Name):
        return is_match(node.name)
    if isinstance(node, Not):
        return not evaluate(node.child, is_match)
    if isinstance(node, And):
        return all(evaluate(c, is_match) for c in node.children)
    if isinstance(node, Or):
        return any(evaluate(c, is_match) for c in node.children)
    if isinstance(node, Quantified):
        if node.quantifier == "all":
            return all(is_match(n) for n in node.names)
        need = int(node.quantifier)
        hits = 0
        for n in node.names:
            if is_match(n):
                hits += 1
                if hits >= need:
                    return True
        return False
    raise ConditionError(f"unknown node {node!r}")  # pragma: no cover


def describe(node: Node, top: bool = True) -> str:
    """Render a node back as an English-ish expression."""
    if isinstance(node, Name):
        return node.name
    if isinstance(node, Not):
        return "NOT " + describe(node.child, False)
    if isinstance(node, (And, Or)):
        word = " AND " if isinstance(node, And) else " OR "
        inner = word.join(describe(c, False) for c in node.children)
        return inner if top else f"({inner})"
    if isinstance(node, Quantified):
        q = "all" if node.quantifier == "all" else ("any" if node.quantifier == 1 else f"at least {node.quantifier}")
        return f"{q} of [{', '.join(node.names)}]"
    return "?"  # pragma: no cover



Matcher = Callable[[str], bool]


def compile_node(node: Node) -> Callable[[Matcher], bool]:
    """Turn an AST into a closure ``f(is_match) -> bool`` (faster than :func:`evaluate`)."""
    if isinstance(node, Name):
        name = node.name
        return lambda m: m(name)
    if isinstance(node, Not):
        child = compile_node(node.child)
        return lambda m: not child(m)
    if isinstance(node, (And, Or)):
        kids = [compile_node(c) for c in node.children]
        if isinstance(node, And):
            def all_of(m: Matcher) -> bool:
                for k in kids:
                    if not k(m):
                        return False
                return True
            return all_of

        def any_of(m: Matcher) -> bool:
            for k in kids:
                if k(m):
                    return True
            return False
        return any_of
    if isinstance(node, Quantified):
        names = node.names
        if node.quantifier == "all":
            def every(m: Matcher) -> bool:
                for n in names:
                    if not m(n):
                        return False
                return True
            return every
        need = int(node.quantifier)

        def at_least(m: Matcher) -> bool:
            hits = 0
            for n in names:
                if m(n):
                    hits += 1
                    if hits >= need:
                        return True
            return False
        return at_least
    raise ConditionError(f"unknown node {node!r}")  # pragma: no cover
