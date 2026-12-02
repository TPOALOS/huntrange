"""Progress, kept in one JSON file on this computer."""
import json
import os
import tempfile
import threading

from . import grading

LOCK = threading.Lock()


def default_path():
    return os.path.join(os.environ.get("HUNTRANGE_HOME") or os.path.join(os.path.expanduser("~"), ".huntrange"), "progress.json")


class Progress:
    def __init__(self, path=None):
        self.path = path or default_path()
        self.data = {"cases": {}}
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as fh:
                    d = json.load(fh)
            except (ValueError, OSError) as exc:
                raise ValueError("cannot read %s: %s" % (self.path, exc))
            if not isinstance(d, dict) or not isinstance(d.get("cases"), dict):
                raise ValueError("%s is not a huntrange progress file" % self.path)
            self.data = d

    def save(self):
        folder = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(folder, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".progress-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, indent=1, sort_keys=True)
        os.replace(tmp, self.path)

    def case(self, case_id):
        return self.data["cases"].setdefault(case_id, {"questions": {}, "revealed": False, "rules_best": None})

    def entry(self, case_id, qid):
        return self.case(case_id)["questions"].setdefault(qid, {"wrong": 0, "hint": False, "points": None})

    def answer(self, case, qid, text):
        with LOCK:
            q, e = case.question(qid), self.entry(case.id, qid)
            if e["points"] is not None:
                return {"correct": True, "points": e["points"], "why": q["why"], "already": True}
            if grading.is_correct(q, text):
                e["points"] = grading.worth(q, e["wrong"], e["hint"], self.case(case.id)["revealed"])
                self.save()
                return {"correct": True, "points": e["points"], "why": q["why"]}
            e["wrong"] += 1
            self.save()
            return {"correct": False, "worth": grading.worth(q, e["wrong"], e["hint"], self.case(case.id)["revealed"])}

    def hint(self, case, qid):
        with LOCK:
            q, e = case.question(qid), self.entry(case.id, qid)
            if e["points"] is None:
                e["hint"] = True
                self.save()
            return q["hint"]

    def reveal(self, case):
        with LOCK:
            self.case(case.id)["revealed"] = True
            self.save()

    def rules(self, case, score):
        with LOCK:
            c = self.case(case.id)
            if not c["revealed"] and (c["rules_best"] is None or score > c["rules_best"]):
                c["rules_best"] = score
                self.save()
            return c["rules_best"]

    def summary(self, case):
        c = self.data["cases"].get(case.id, {"questions": {}, "revealed": False, "rules_best": None})
        done = [q for q in case.questions if c["questions"].get(q["id"], {}).get("points") is not None]
        return {"points": sum(c["questions"][q["id"]]["points"] for q in done), "max": sum(q["points"] for q in case.questions),
                "answered": len(done), "questions": len(case.questions), "revealed": c["revealed"], "rules_best": c["rules_best"],
                "state": {q["id"]: c["questions"].get(q["id"], {"wrong": 0, "hint": False, "points": None}) for q in case.questions}}

    def finished(self, case):
        s = self.summary(case)
        return s["revealed"] or s["answered"] == s["questions"]
