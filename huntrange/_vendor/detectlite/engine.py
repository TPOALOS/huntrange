"""The detection engine: per-event matching, aggregations and sequences.

Events are processed strictly in input order.  For each event every
applicable rule is evaluated in rule order, so output is deterministic.

* **Detection rules** alert on every matching event.
* **Aggregation rules** (``selection | count() by F > N``) keep, per group,
  only the events inside the sliding ``timeframe`` window (bounded per
  group and in number of groups).  When the threshold is crossed the alert
  fires and that group's window is reset, so a long attack produces one
  alert per threshold crossing rather than one per event.
* **Sequence rules** (native extension) watch the alerts of other rules and
  fire when they occur in order, for the same ``by`` values, within
  ``within`` of the first step.

Events without a parseable timestamp inherit the previous event's
timestamp (or 0) so they can still be counted.
"""

from __future__ import annotations

from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from .condition import Aggregation
from .events import Event
from .matchers import MISSING, EventContext, lookup, to_text
from .rules import Rule

__all__ = ["Alert", "Engine", "field_gate", "rule_applies", "with_dependencies", "DEFAULT_MAX_GROUPS", "DEFAULT_MAX_WINDOW"]

DEFAULT_MAX_GROUPS = 100_000
DEFAULT_MAX_WINDOW = 10_000
_LOGSOURCE_KEYS = ("category", "product", "service")


@dataclass
class Alert:
    """One alert produced by a rule."""

    rule: Rule
    kind: str  # "event", "aggregation" or "sequence"
    ts: Optional[float]
    source: str
    line: int
    event: Dict[str, Any]
    matched: List[str] = field(default_factory=list)
    group: Dict[str, Any] = field(default_factory=dict)
    count: Optional[int] = None
    first_ts: Optional[float] = None
    steps: List[Dict[str, Any]] = field(default_factory=list)


def rule_applies(rule: Rule, event_logsource: Dict[str, str]) -> bool:
    """A rule applies unless rule and event disagree on a logsource key."""
    if not event_logsource or not rule.logsource:
        return True
    for key in _LOGSOURCE_KEYS:
        a = rule.logsource.get(key)
        b = event_logsource.get(key)
        if a is not None and b is not None and a.lower() != b.lower():
            return False
    return True


def with_dependencies(selected: Iterable[Rule], all_rules: Iterable[Rule]) -> List[Rule]:
    """Add the rules that selected sequence rules depend on, keeping order."""
    by_key = {r.key: r for r in all_rules}
    keys: Set[str] = set()
    for rule in selected:
        keys.add(rule.key)
        if rule.sequence is not None:
            keys.update(rule.sequence.resolved)
    return [r for r in by_key.values() if r.key in keys]


def field_gate(rule: Rule) -> Optional[frozenset]:
    """Top-level keys of which an event must contain at least one for ``rule`` to match.

    Returns ``None`` when no such cheap pre-check is sound (keyword
    selections, ``null``/``exists: false`` values, or a condition that can be
    true while no selection matches, e.g. ``not filter``).
    """
    if rule.sequence is not None or not rule.conditions:
        return None
    for cond in rule.conditions:
        if cond.fn is None or cond.fn(lambda _name: False):
            return None
    keys = set()
    for sel in rule.selections.values():
        if sel.kind == "keywords":
            return None
        for group in sel.groups:
            required = [c.field for c in group
                        if c.field and not c.has_null and c.exists is not False]
            if not required:
                return None
            for fld in required:
                parts = fld.split(".")
                keys.update(".".join(parts[:i]) for i in range(1, len(parts) + 1))
    return frozenset(keys)


class _Window:
    """Sliding window state for one aggregation group."""

    __slots__ = ("items", "distinct")

    def __init__(self) -> None:
        self.items: Deque[Tuple[float, Optional[str]]] = deque()
        self.distinct: Counter = Counter()

    def push(self, ts: float, value: Optional[str], timeframe: Optional[float], max_items: int) -> None:
        self.items.append((ts, value))
        if value is not None:
            self.distinct[value] += 1
        if timeframe is not None:
            while self.items and ts - self.items[0][0] > timeframe:
                self._pop()
        while len(self.items) > max_items:
            self._pop()

    def _pop(self) -> None:
        _, old = self.items.popleft()
        if old is not None:
            self.distinct[old] -= 1
            if self.distinct[old] <= 0:
                del self.distinct[old]


@dataclass
class _SeqState:
    index: int
    start: float
    steps: List[Dict[str, Any]]


class Engine:
    """Runs compiled rules over a stream of events.

    ``visible`` limits which rules' alerts are *reported*; dependencies of
    sequence rules still run internally.  Rules with ``generate: false`` are
    evaluated but never reported.
    """

    def __init__(self, rules: List[Rule], *, visible: Optional[Iterable[str]] = None,
                 max_groups: int = DEFAULT_MAX_GROUPS, max_window: int = DEFAULT_MAX_WINDOW) -> None:
        self.rules = list(rules)
        self.visible = set(visible) if visible is not None else {r.key for r in self.rules}
        self.max_groups = max_groups
        self.max_window = max_window
        self.detection_rules = [r for r in self.rules if r.sequence is None]
        self.sequence_rules = [r for r in self.rules if r.sequence is not None]
        self.windows: Dict[Tuple[str, int], "OrderedDict[Tuple[Any, ...], _Window]"] = {}
        self.seq_state: Dict[str, "OrderedDict[Tuple[Any, ...], _SeqState]"] = {}
        self.seq_by_step: Dict[str, List[Rule]] = {}
        for rule in self.sequence_rules:
            assert rule.sequence is not None
            for ref in dict.fromkeys(rule.sequence.resolved):
                self.seq_by_step.setdefault(ref, []).append(rule)
        self._applicable: Dict[Tuple[Tuple[str, str], ...], List[Rule]] = {}
        self._gates: Dict[str, Optional[frozenset]] = {r.key: field_gate(r) for r in self.detection_rules}
        self.last_ts = 0.0
        self.events_seen = 0
        self.groups_evicted = 0

    # -- public API ---------------------------------------------------------
    def process(self, event: Event) -> List[Alert]:
        """Process one event; return every alert (including hidden ones)."""
        self.events_seen += 1
        if event.ts is not None:
            self.last_ts = event.ts
        ts = event.ts if event.ts is not None else self.last_ts
        ctx = EventContext(event.fields)
        out: List[Alert] = []
        source_key = tuple(sorted(event.logsource.items())) if event.logsource else ()
        applicable = self._applicable.get(source_key)
        if applicable is None:
            applicable = [r for r in self.detection_rules if rule_applies(r, event.logsource)]
            self._applicable[source_key] = applicable
        fields = event.fields
        gates = self._gates
        for rule in applicable:
            gate = gates[rule.key]
            if gate is not None and not any(k in fields for k in gate):
                continue
            cache: Dict[str, bool] = {}

            def is_match(name: str, _rule: Rule = rule, _cache: Dict[str, bool] = cache) -> bool:
                hit = _cache.get(name)
                if hit is None:
                    hit = _rule.selections[name].match(ctx)
                    _cache[name] = hit
                return hit

            emitted_event_alert = False
            for idx, cond in enumerate(rule.conditions):
                if not cond.fn(is_match):  # type: ignore[misc]
                    continue
                matched = [n for n in rule.selections if cache.get(n)]
                if cond.aggregation is None:
                    if not emitted_event_alert:
                        out.append(Alert(rule, "event", ts, event.source, event.line, event.fields, matched))
                        emitted_event_alert = True
                else:
                    alert = self._aggregate(rule, idx, cond.aggregation, ctx, ts, event, matched)
                    if alert is not None:
                        out.append(alert)
        seq_alerts: List[Alert] = []
        for alert in out:
            seq_alerts.extend(self._advance_sequences(alert))
        out.extend(seq_alerts)
        return out

    def run(self, events: Iterable[Event]) -> Iterator[Alert]:
        """Yield the reportable alerts for ``events``."""
        for event in events:
            for alert in self.process(event):
                if self.reportable(alert):
                    yield alert

    def reportable(self, alert: Alert) -> bool:
        return alert.rule.generate and alert.rule.key in self.visible

    # -- aggregation --------------------------------------------------------
    def _aggregate(self, rule: Rule, idx: int, agg: Aggregation, ctx: EventContext, ts: float,
                   event: Event, matched: List[str]) -> Optional[Alert]:
        value: Optional[str] = None
        if agg.field:
            raw = ctx.get(agg.field)
            if raw is MISSING or raw is None:
                return None
            value = _group_text(raw)
            if value is None:
                return None
        group = tuple(_group_text(ctx.get(f)) for f in agg.group_by)
        groups = self.windows.setdefault((rule.key, idx), OrderedDict())
        window = groups.get(group)
        if window is None:
            window = _Window()
            groups[group] = window
            if len(groups) > self.max_groups:
                groups.popitem(last=False)
                self.groups_evicted += 1
        else:
            groups.move_to_end(group)
        window.push(ts, value, rule.timeframe, self.max_window)
        count = len(window.distinct) if agg.field else len(window.items)
        if not agg.satisfied(count):
            return None
        first_ts = window.items[0][0] if window.items else ts
        del groups[group]
        return Alert(rule, "aggregation", ts, event.source, event.line, event.fields, matched,
                     group=dict(zip(agg.group_by, group)), count=count, first_ts=first_ts)

    # -- sequences ----------------------------------------------------------
    def _advance_sequences(self, alert: Alert) -> List[Alert]:
        fired: List[Alert] = []
        for seq_rule in self.seq_by_step.get(alert.rule.key, []):
            spec = seq_rule.sequence
            assert spec is not None
            key_values = []
            missing = False
            for f in spec.by:
                v = alert.group.get(f) if f in alert.group else _group_text(lookup(alert.event, f))
                if v is None:
                    missing = True
                    break
                key_values.append(v)
            if missing:
                continue
            gkey = tuple(key_values)
            states = self.seq_state.setdefault(seq_rule.key, OrderedDict())
            ts = alert.ts if alert.ts is not None else self.last_ts
            step = {"rule": alert.rule.key, "title": alert.rule.title, "ts": ts,
                    "source": alert.source, "line": alert.line}
            state = states.get(gkey)
            if state is not None and ts - state.start > spec.within:
                del states[gkey]
                state = None
            if state is not None and spec.resolved[state.index] == alert.rule.key:
                state.index += 1
                state.steps.append(step)
                states.move_to_end(gkey)
            elif spec.resolved[0] == alert.rule.key:
                state = _SeqState(1, ts, [step])
                states[gkey] = state
                states.move_to_end(gkey)
                if len(states) > self.max_groups:
                    states.popitem(last=False)
                    self.groups_evicted += 1
            else:
                continue
            if state.index >= len(spec.resolved):
                del states[gkey]
                fired.append(Alert(seq_rule, "sequence", ts, alert.source, alert.line, alert.event,
                                   group=dict(zip(spec.by, gkey)), first_ts=state.start, steps=state.steps))
        return fired


def _group_text(value: Any) -> Optional[str]:
    if value is MISSING or value is None:
        return None
    if isinstance(value, list):
        parts = [to_text(v) for v in value if not isinstance(v, (dict, list))]
        return ",".join(p for p in parts if p is not None) or None
    return to_text(value)
