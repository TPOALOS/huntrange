import json
import re
import unittest

from huntrange import grading
from huntrange.case import Case, from_id
from huntrange.scenarios import SCENARIOS
from huntrange.world import FILES, LEVELS, World
from huntrange._vendor.detectlite import events

SEEDS = (1, 7, 42, 999, 123456)


class CaseTests(unittest.TestCase):
    def test_same_seed_same_case_other_seed_other_case(self):
        for s in SCENARIOS:
            a, b, c = Case(s, 5), Case(s, 5), Case(s, 6)
            self.assertEqual([a.text(f) for f in FILES], [b.text(f) for f in FILES])
            self.assertEqual(a.questions, b.questions)
            self.assertNotEqual(a.text("auth.log"), c.text("auth.log"))

    def test_every_step_leaves_evidence_and_every_line_has_a_step(self):
        for s in SCENARIOS:
            for seed in SEEDS:
                c = Case(s, seed)
                self.assertEqual(set(c.truth.values()), {x["id"] for x in c.steps}, (s, seed))
                self.assertEqual(len(c.timeline()), len(c.truth))
                self.assertEqual([t["time"] for t in c.timeline()], sorted(t["time"] for t in c.timeline()), (s, seed))

    def test_the_whole_story_happens_on_one_day(self):
        for s in SCENARIOS:
            for seed in range(40):
                c = Case(s, seed, "easy")
                days = {l.split()[1] for l in c.lines["auth.log"]}
                self.assertLessEqual(len(days), 2, (s, seed))
                self.assertTrue(all(t[0].date() == c.day.date() for t in c.story), (s, seed))

    def test_answers_can_be_found_in_the_logs(self):
        skip = {"verdict", "count", "success", "account", "page", "denied", "runs", "files"}
        for s in SCENARIOS:
            for seed in SEEDS:
                c = Case(s, seed)
                text = "\n".join(c.text(f) for f in FILES)
                for q in c.questions:
                    if q["id"] not in skip:
                        self.assertIn(q["answer"], text, (s, seed, q["id"]))

    def test_counting_questions(self):
        for seed in SEEDS:
            c = Case("leaked-key", seed)
            self.assertEqual(sum("AccessDenied" in l for l in c.lines["cloud.jsonl"]), int(c.question("denied")["answer"]))
            c = Case("hot-cpu", seed)
            self.assertEqual(sum('"Image": "/dev/shm/kworkerd"' in l for l in c.lines["process.jsonl"]), int(c.question("runs")["answer"]))
            c = Case("far-away", seed)
            hotel = c.question("hotel")["answer"]
            self.assertEqual(sum(hotel in l and "GetObject" in l for l in c.lines["cloud.jsonl"]), int(c.question("files")["answer"]))

    def test_the_travelling_person_is_nowhere_else(self):
        for seed in SEEDS:
            c = Case("far-away", seed)
            hotel, ip = c.question("hotel")["answer"], c.question("ip")["answer"]
            who = [json.loads(l)["User"] for l in c.lines["cloud.jsonl"] if hotel in l][0]
            self.assertTrue(all(hotel in l or ip in l for l in c.lines["cloud.jsonl"] if '"User": "%s"' % who in l))
            self.assertFalse(any(" %s from" % who in l for l in c.lines["auth.log"]))

    def test_people_use_the_cloud_from_their_own_address(self):
        for s in SCENARIOS:
            w = World("x:%s" % s, "hard")
            w.noise()
            for e in w.events:
                if e.file == "cloud.jsonl":
                    d = json.loads(e.text)
                    self.assertEqual(d["SourceIp"], w.home.get(d["User"], d["SourceIp"]))

    def test_backups_are_deleted_after_the_nightly_job(self):
        for seed in range(20):
            c = Case("locked-files", seed, "easy")
            job = [i for i, l in enumerate(c.lines["process.jsonl"]) if "rsync -a /srv/backup" in l][0]
            gone = [i for i, l in enumerate(c.lines["process.jsonl"]) if "rm -rf /srv/backup" in l][0]
            self.assertLess(job, gone)

    def test_only_documentation_addresses(self):
        ok = re.compile(r"^(192\.0\.2|198\.51\.100|203\.0\.113|127\.0\.0|10\.0\.0)\.\d+$")
        for s in SCENARIOS:
            c = Case(s, 3)
            for f in FILES:
                for ip in re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", c.text(f)):
                    self.assertTrue(ok.match(ip), (s, f, ip))

    def test_parsers_understand_every_line(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            for s in SCENARIOS:
                c = Case(s, 11)
                for f in FILES:
                    p = os.path.join(d, f)
                    with open(p, "w") as fh:
                        fh.write(c.text(f))
                    stats = events.ReadStats()
                    self.assertEqual(len(list(events.read_events(p, "auto", stats=stats, year=c.day.year))), len(c.lines[f]), (s, f))

    def test_levels_change_the_amount_of_noise(self):
        n = [len(Case("webshell", 4, l).lines["access.log"]) for l in ("easy", "normal", "hard")]
        self.assertEqual(n, sorted(n))

    def test_ids(self):
        c = Case("full-chain", 12, "hard")
        self.assertEqual(from_id(c.id).text("auth.log"), c.text("auth.log"))
        for bad in ("", "x", "full-chain", "full-chain-x-hard", "full-chain-1-insane", "nope-1-easy", "../etc-1-easy", "full-chain-99999999999-easy"):
            with self.assertRaises(ValueError):
                from_id(bad)

    def test_content_is_complete(self):
        for s in SCENARIOS:
            c = Case(s, 1)
            self.assertEqual(len({q["id"] for q in c.questions}), len(c.questions))
            self.assertIn("verdict", [q["id"] for q in c.questions])
            for q in c.questions:
                self.assertTrue(q["hint"] and q["why"] and q["points"] > 0)
                self.assertTrue(grading.is_correct(q, q["answer"]), q)
                if len(q["answer"]) > 3:
                    self.assertNotRegex(q["hint"], r"(?<!\w)%s(?!\w)" % re.escape(q["answer"]))
            for x in c.steps:
                self.assertRegex(x["technique"], r"^T\d{4}(\.\d{3})?$")


if __name__ == "__main__":
    unittest.main()
