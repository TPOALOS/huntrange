"""Build a case: a scenario on a seeded day, as log files plus the hidden truth."""
from .scenarios import SCENARIOS
from .world import FILES, LEVELS, World


class Case:
    def __init__(self, scenario, seed, level="normal"):
        if scenario not in SCENARIOS:
            raise ValueError("unknown scenario %r (see: huntrange list)" % scenario)
        self.scenario, self.seed, self.level = scenario, int(seed), level
        meta = SCENARIOS[scenario]
        self.title, self.difficulty = meta["title"], meta["difficulty"]
        w = World("%s:%s" % (scenario, self.seed), level)
        story = meta["build"](w)
        w.noise()
        self.day = w.day
        self.briefing, self.steps, self.questions = story["briefing"], story["steps"], story["questions"]
        self.lines = {f: [] for f in FILES}
        self.truth = {}                                   # (file, line number) -> step id
        self.story = []                                   # the same, in order of time
        for e in sorted(w.events, key=lambda e: (e.ts, e.order)):
            self.lines[e.file].append(e.text)
            if e.step:
                self.truth[(e.file, len(self.lines[e.file]))] = e.step
                self.story.append((e.ts, e.file, len(self.lines[e.file]), e.step))

    @property
    def id(self):
        return "%s-%d-%s" % (self.scenario, self.seed, self.level)

    def text(self, file):
        return "".join(l + "\n" for l in self.lines[file])

    def question(self, qid):
        for q in self.questions:
            if q["id"] == qid:
                return q
        raise ValueError("unknown question %r" % qid)

    def timeline(self):
        names = {s["id"]: s for s in self.steps}
        out = []
        for ts, f, n, sid in self.story:
            out.append({"time": ts.strftime("%H:%M:%S"), "file": f, "line": n, "step": sid, "title": names[sid]["title"],
                        "technique": names[sid]["technique"], "text": self.lines[f][n - 1]})
        return out


def from_id(case_id):
    parts = str(case_id).rsplit("-", 2)
    if len(parts) != 3 or not parts[1].isdigit() or len(parts[1]) > 9 or parts[2] not in LEVELS:
        raise ValueError("bad case id %r" % case_id)
    return Case(parts[0], int(parts[1]), parts[2])
