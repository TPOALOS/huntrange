"""Command line interface."""
import argparse
import json
import os
import random
import sys

from . import __version__, grading
from .case import Case, from_id
from .progress import Progress
from .scenarios import SCENARIOS
from .world import FILES, LEVELS


def build_parser():
    ap = argparse.ArgumentParser(prog="huntrange", description="Practise log investigation and detection writing, offline, on made-up incidents.")
    ap.add_argument("--version", action="version", version="huntrange " + __version__)
    ap.add_argument("--progress", help="progress file (default ~/.huntrange/progress.json)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list the scenarios")
    p = sub.add_parser("new", help="write a case to a folder")
    p.add_argument("scenario", choices=sorted(SCENARIOS))
    p.add_argument("--seed", type=int, help="same seed, same case (default: random)")
    p.add_argument("--level", choices=sorted(LEVELS), default="normal", help="amount of ordinary activity")
    p.add_argument("-o", "--out", help="folder (default: the case id)")
    for name, text in (("show", "show the questions and your points"), ("solution", "show the solution (unanswered questions are then worth 0)")):
        p = sub.add_parser(name, help=text)
        p.add_argument("case", help="case folder or id")
    p = sub.add_parser("answer", help="answer a question")
    p.add_argument("case"), p.add_argument("question"), p.add_argument("text")
    p = sub.add_parser("hint", help="show a hint (costs a third of the points)")
    p.add_argument("case"), p.add_argument("question")
    p = sub.add_parser("rules", help="grade detection rules on days you have not seen")
    p.add_argument("case")
    p.add_argument("file", nargs="?", help="Sigma-style rule file (default: the bundled starter rules)")
    p = sub.add_parser("serve", help="play in the browser (this computer only)")
    p.add_argument("--port", type=int, default=8765)
    return ap


def load_case(arg):
    meta = os.path.join(arg, "case.json")
    if os.path.isfile(meta):
        with open(meta, encoding="utf-8") as fh:
            try:
                arg = json.load(fh)["id"]
            except (ValueError, KeyError, TypeError):
                raise ValueError("%s is not a huntrange case" % meta)
    return from_id(arg)


def write_case(case, folder):
    if os.path.exists(folder) and (not os.path.isdir(folder) or os.listdir(folder)):
        raise ValueError("%s already exists and is not empty" % folder)
    os.makedirs(os.path.join(folder, "logs"), exist_ok=True)
    for f in FILES:
        with open(os.path.join(folder, "logs", f), "w", encoding="utf-8") as fh:
            fh.write(case.text(f))
    with open(os.path.join(folder, "briefing.md"), "w", encoding="utf-8") as fh:
        fh.write("# %s\n\n%s\n\n" % (case.title, case.briefing))
        fh.writelines("- **%s** (%d points): %s\n" % (q["id"], q["points"], q["text"]) for q in case.questions)
    with open(os.path.join(folder, "case.json"), "w", encoding="utf-8") as fh:
        json.dump({"id": case.id}, fh)


def run(a, out):
    if a.cmd == "list":
        for s in sorted(SCENARIOS.values(), key=lambda s: (s["difficulty"], s["id"])):
            out.write("%-17s %-4s  %s\n" % (s["id"], "*" * s["difficulty"], s["title"]))
        return 0
    if a.cmd == "new":
        seed = a.seed if a.seed is not None else random.SystemRandom().randrange(1, 100000)
        if not 0 <= seed < 10 ** 9:
            raise ValueError("--seed must be between 0 and 999999999")
        case = Case(a.scenario, seed, a.level)
        folder = a.out or case.id
        write_case(case, folder)
        out.write("%s\n\n%s\n\nLogs, briefing and questions are in %s/\n" % (case.title, case.briefing, folder))
        return 0
    if a.cmd == "serve":
        from . import web
        return web.serve(a.port, Progress(a.progress), out)
    case, prog = load_case(a.case), Progress(a.progress)
    if a.cmd == "show":
        s = prog.summary(case)
        out.write("%s  (%s)\n%s\n\n" % (case.title, case.id, case.briefing))
        for q in case.questions:
            e = s["state"][q["id"]]
            mark = "%d/%d" % (e["points"], q["points"]) if e["points"] is not None else "open, %d" % grading.worth(q, e["wrong"], e["hint"], s["revealed"])
            out.write("  %-10s [%s]  %s\n" % (q["id"], mark, q["text"]))
        out.write("\n%d of %d points%s\n" % (s["points"], s["max"], "" if s["rules_best"] is None else ", best rule score %d" % s["rules_best"]))
    elif a.cmd == "answer":
        r = prog.answer(case, a.question, a.text)
        out.write("Correct, %d points. %s\n" % (r["points"], r["why"]) if r["correct"] else "Not right. Now worth %d points.\n" % r["worth"])
        return 0 if r["correct"] else 1
    elif a.cmd == "hint":
        out.write(prog.hint(case, a.question) + "\n")
    elif a.cmd == "solution":
        prog.reveal(case)
        for q in case.questions:
            out.write("%-10s %s  (%s)\n" % (q["id"], q["answer"], q["why"]))
        out.write("\n")
        for t in case.timeline():
            out.write("%-10s %s:%d  %s\n" % (t["technique"], t["file"], t["line"], t["text"]))
    elif a.cmd == "rules":
        if a.file:
            with open(a.file, encoding="utf-8") as fh:
                rules = grading.load_rules(fh.read())
        else:
            rules = grading.bundled_rules()
        r = grading.grade_rules(case.scenario, case.seed, case.level, rules)
        if a.file:
            prog.rules(case, r["score"])
        out.write("score %d/100  detection %.0f%%  precision %.0f%%  (%d useful alerts, %d false, %d of them on ordinary days)\n" % (
            r["score"], r["detection"] * 100, r["precision"] * 100, r["true_alerts"], r["false_alerts"], r["clean_day_alerts"]))
        out.write("graded on %d unseen days of this scenario and %d ordinary days\n\n" % (r["unseen_days"], r["clean_days"]))
        known = prog.finished(case)                       # step names would give the story away
        for i, s in enumerate(r["steps"], 1):
            out.write("  %d/%d days  %s\n" % (s["days"], s["of"], "%-10s %s" % (s["technique"], s["title"]) if known else "step %d" % i))
    return 0


def main(argv=None, out=None):
    a = build_parser().parse_args(argv)
    try:
        return run(a, out or sys.stdout)
    except (ValueError, OSError) as exc:
        sys.stderr.write("huntrange: error: %s\n" % exc)
        return 2
