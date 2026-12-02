"""Grade answers, and grade detection rules on cases the player has not seen."""
import os
import re
import tempfile

from ._vendor.detectlite import engine as dl_engine, events as dl_events, rules as dl_rules
from .case import Case
from .world import FILES, World

TIME_TOLERANCE = 2                                       # minutes
MAX_RULE_BYTES = 100000
LOGSOURCE = {"process.jsonl": {"product": "linux", "category": "process_creation"}, "cloud.jsonl": {"product": "cloud", "service": "audit"}}
UNSEEN, CLEAN = 3, 2                                     # attack days and ordinary days used for rules


def normalise(kind, text):
    t = " ".join(str(text).strip().strip("\"'`").split())
    if kind in ("choice", "ip", "text"):
        t = t.lower()
    if kind == "choice":
        t = {"y": "yes", "evet": "yes", "true": "yes", "n": "no", "hayir": "no", "hayır": "no", "false": "no"}.get(t, t)
    return t


def _minutes(t):
    m = re.match(r"^(\d{1,2}):(\d{2})(?::\d{2})?$", t)
    return int(m.group(1)) * 60 + int(m.group(2)) if m and int(m.group(1)) < 24 and int(m.group(2)) < 60 else None


def is_correct(question, answer):
    kind = question["kind"]
    got, want = normalise(kind, answer), normalise(kind, question["answer"])
    if not got:
        return False
    if kind == "time":
        a, b = _minutes(got), _minutes(want)
        if a is None:
            return False
        d = abs(a - b)
        return min(d, 1440 - d) <= TIME_TOLERANCE
    if kind == "number":
        return got.isdigit() and int(got) == int(want)
    return got == want


def worth(question, wrong, hinted, revealed):
    """Points for a correct answer: a quarter less per wrong try, a third less for the hint, nothing after the solution."""
    if revealed:
        return 0
    p = question["points"] * max(0.0, 1 - 0.25 * wrong)
    return int(round(p * (2 / 3.0 if hinted else 1)))


class CleanDay:
    """A day without any storyline."""
    def __init__(self, seed, level):
        w = World("clean:%s" % seed, level)
        w.noise()
        self.day, self.truth, self.steps = w.day, {}, []
        self.lines = {f: [] for f in FILES}
        for e in sorted(w.events, key=lambda e: (e.ts, e.order)):
            self.lines[e.file].append(e.text)


def load_rules(text):
    """Compile rule text (one or more YAML documents). Raises ValueError with the problems."""
    if len(text.encode("utf-8")) > MAX_RULE_BYTES:
        raise ValueError("the rules are larger than %d bytes" % MAX_RULE_BYTES)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "rules.yml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        rules, problems = dl_rules.load_rules([path])
    if problems:
        raise ValueError("\n".join(str(p).replace(path, "rules.yml") for p in problems))
    if not rules:
        raise ValueError("no rule found")
    return rules


def bundled_rules():
    rules, _problems = dl_rules.load_rules([dl_rules.bundled_rules_dir()])
    return rules


def alerts(case, rules):
    """Run rules over a case. Returns sorted (file, line, rule title), without duplicates."""
    out = set()
    with tempfile.TemporaryDirectory() as d:
        for name in FILES:
            path = os.path.join(d, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("".join(l + "\n" for l in case.lines[name]))
            tags = LOGSOURCE.get(name)
            eng = dl_engine.Engine(rules)
            for a in eng.run(dl_events.read_events(path, "auto", year=case.day.year, logsource=tags)):
                out.add((name, a.line, a.rule.title))
    return sorted(out)


def score_case(case, rules):
    found, good, bad = set(), 0, 0
    for f, line, _title in alerts(case, rules):
        sid = case.truth.get((f, line))
        if sid:
            good += 1
            found.add(sid)
        else:
            bad += 1
    total = sum(s["points"] for s in case.steps)
    got = sum(s["points"] for s in case.steps if s["id"] in found)
    return {"found": found, "true_alerts": good, "false_alerts": bad, "detection": got / total if total else None}


def grade_rules(scenario, seed, level, rules):
    """Grade rules on UNSEEN other days of the same scenario and CLEAN ordinary days.

    score = 100 x detection x precision. Detection is the weighted share of attack steps with at least one alert, averaged over the
    unseen days; precision is the share of all alerts (clean days included) that point at an attack line. A rule that names this
    case's addresses finds nothing on the other days.
    """
    per_step, results = {}, []
    for i in range(1, UNSEEN + 1):
        c = Case(scenario, (int(seed) * 1009 + 7919 * i) % 1000000007, level)
        r = score_case(c, rules)
        results.append(r)
        for s in c.steps:
            e = per_step.setdefault(s["id"], {"title": s["title"], "technique": s["technique"], "days": 0})
            e["days"] += s["id"] in r["found"]
    clean = [score_case(CleanDay("%s:%d" % (seed, i), level), rules) for i in range(CLEAN)]
    good = sum(r["true_alerts"] for r in results)
    bad = sum(r["false_alerts"] for r in results + clean)
    detection = sum(r["detection"] for r in results) / len(results)
    precision = good / (good + bad) if good + bad else 0.0
    return {"score": int(round(100 * detection * precision)), "detection": detection, "precision": precision,
            "true_alerts": good, "false_alerts": bad, "clean_day_alerts": sum(r["false_alerts"] for r in clean),
            "unseen_days": UNSEEN, "clean_days": CLEAN,
            "steps": [dict(v, id=k, of=UNSEEN) for k, v in per_step.items()]}
