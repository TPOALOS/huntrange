import os
import tempfile
import unittest

from huntrange import grading
from huntrange.case import Case
from huntrange.progress import Progress

RULE = """title: Many failed logins from one address
id: 22222222-2222-4222-8222-222222222222
logsource: {product: linux, service: auth}
detection:
  selection:
    EventType: ssh_failed_password
%s
  condition: %s
level: medium
"""


def q(kind, answer, points=20):
    return {"id": "x", "kind": kind, "answer": answer, "points": points}


class AnswerTests(unittest.TestCase):
    def test_kinds(self):
        self.assertTrue(grading.is_correct(q("ip", "203.0.113.5"), " 203.0.113.5 "))
        self.assertTrue(grading.is_correct(q("text", "Deploy"), "'deploy'"))
        self.assertFalse(grading.is_correct(q("text", "deploy"), ""))
        self.assertTrue(grading.is_correct(q("number", "4"), "04"))
        self.assertFalse(grading.is_correct(q("number", "4"), "four"))
        for yes in ("yes", "Y", "evet"):
            self.assertTrue(grading.is_correct(q("choice", "yes"), yes))

    def test_times_have_a_small_tolerance(self):
        t = q("time", "00:01")
        for ok in ("00:01", "0:03", "23:59", "00:01:30"):
            self.assertTrue(grading.is_correct(t, ok), ok)
        for bad in ("00:04", "12:01", "25:00", "00:61", "noon"):
            self.assertFalse(grading.is_correct(t, bad), bad)

    def test_worth(self):
        self.assertEqual([grading.worth(q("ip", "x"), n, False, False) for n in range(6)], [20, 15, 10, 5, 0, 0])
        self.assertEqual(grading.worth(q("ip", "x"), 0, True, False), 13)
        self.assertEqual(grading.worth(q("ip", "x"), 0, False, True), 0)


class RuleTests(unittest.TestCase):
    def test_a_general_rule_works_on_unseen_days(self):
        r = grading.grade_rules("guessed-password", 5, "easy", grading.load_rules(RULE % ("  timeframe: 5m", "selection | count() by SrcIp > 8")))
        self.assertEqual(r["steps"][0]["days"], 3)
        self.assertEqual(r["clean_day_alerts"], 0)
        self.assertGreater(r["score"], 0)

    def test_naming_the_attacker_scores_nothing(self):
        for seed in range(6):
            c = Case("guessed-password", seed, "easy")
            ip = c.question("ip")["answer"]
            rules = grading.load_rules(RULE % ("    SrcIp: %s" % ip, "selection"))
            self.assertGreater(grading.score_case(c, rules)["true_alerts"], 0)
            self.assertLess(grading.grade_rules("guessed-password", seed, "easy", rules)["score"], 10, seed)

    def test_alerting_on_everything_is_punished(self):
        text = "title: All\nid: 33333333-3333-4333-8333-333333333333\nlogsource: {product: linux}\ndetection:\n  selection:\n    Image|contains: /\n  condition: selection\nlevel: low\n"
        r = grading.grade_rules("insider", 5, "easy", grading.load_rules(text))
        self.assertGreater(r["detection"], 0.7)
        self.assertLess(r["score"], 40)

    def test_bundled_rules_leave_work_to_do(self):
        rules = grading.bundled_rules()
        self.assertGreater(grading.grade_rules("guessed-password", 2, "easy", rules)["score"], 60)
        for s in ("slow-spray", "insider"):
            self.assertLess(grading.grade_rules(s, 2, "easy", rules)["score"], 50, s)

    def test_new_scenarios_can_be_solved_with_rules(self):
        def rule(i, product, selection, condition, extra=""):
            return ("title: r%d\nid: 55555555-5555-4555-8555-%012d\nlogsource: {product: %s}\ndetection:\n  s:\n%s%s\n  condition: %s\nlevel: high\n"
                    % (i, i, product, "".join("    %s\n" % l for l in selection), extra, condition))
        cases = {
            "leaked-key": [rule(1, "cloud", ["User: ci-bot", "UserAgent|contains: cli"], "s"), rule(2, "cloud", ["Action: [StopLogging, StartLogging]"], "s"),
                           rule(3, "cloud", ["Action: GetObject", "UserAgent|contains: cli"], "s")],
            "far-away": [rule(4, "cloud", ["Result: WrongPassword"], "s | count() by SourceIp > 4", "  timeframe: 30m"), rule(5, "cloud", ["Result: MfaFailed"], "s")],
            "hot-cpu": [rule(6, "linux", ["Image|startswith: /dev/shm/"], "s"), rule(7, "linux", ["CommandLine|contains: /dev/shm/"], "s"),
                        rule(8, "linux", ["CommandLine|contains: pkill -f"], "s"), rule(9, "nginx", ["UserAgent|contains: python-requests"], "s")],
            "locked-files": [rule(10, "linux", ["CommandLine|contains: [rm -rf /srv, systemctl stop, systemctl disable]"], "s"),
                             rule(11, "linux", ["Image|startswith: /var/tmp/"], "s"), rule(12, "linux", ["CommandLine|contains: /var/tmp/n "], "s"),
                             rule(13, "linux", ["EventType: sudo_command", "CommandLine: /bin/bash"], "s")],
        }
        for name, texts in cases.items():
            r = grading.grade_rules(name, 3, "normal", grading.load_rules("---\n".join(texts)))
            self.assertGreaterEqual(r["score"], 60, (name, r["score"], r["steps"]))
            self.assertEqual(r["clean_day_alerts"], 0, name)

    def test_clean_days_have_no_truth(self):
        d = grading.CleanDay(1, "easy")
        self.assertEqual(d.truth, {})
        self.assertTrue(d.lines["auth.log"])

    def test_bad_rules_are_explained(self):
        for text in ("", "title: x\n", "a: [", "x" * (grading.MAX_RULE_BYTES + 1)):
            with self.assertRaises(ValueError):
                grading.load_rules(text)


class ProgressTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = os.path.join(d.name, "sub", "p.json")
        self.case = Case("webshell", 3, "easy")

    def test_wrong_hint_right(self):
        p = Progress(self.path)
        self.assertEqual(p.answer(self.case, "ip", "1.1.1.1"), {"correct": False, "worth": 8})
        p.hint(self.case, "ip")
        r = p.answer(self.case, "ip", self.case.question("ip")["answer"])
        self.assertEqual((r["correct"], r["points"]), (True, 5))
        self.assertEqual(Progress(self.path).summary(self.case)["points"], 5)
        self.assertTrue(p.answer(self.case, "ip", "wrong now")["correct"])       # already answered
        self.assertEqual(Progress(self.path).summary(self.case)["state"]["ip"]["wrong"], 1)

    def test_reveal_makes_the_rest_worthless(self):
        p = Progress(self.path)
        self.assertFalse(p.finished(self.case))
        p.reveal(self.case)
        self.assertTrue(p.finished(self.case))
        self.assertEqual(p.answer(self.case, "ip", self.case.question("ip")["answer"])["points"], 0)
        self.assertIsNone(p.rules(self.case, 90))

    def test_best_rule_score_is_kept(self):
        p = Progress(self.path)
        self.assertEqual([p.rules(self.case, n) for n in (40, 70, 10)], [40, 70, 70])

    def test_damaged_file(self):
        os.makedirs(os.path.dirname(self.path))
        for text in ("{", "[]", '{"cases": 3}'):
            with open(self.path, "w") as fh:
                fh.write(text)
            with self.assertRaises(ValueError):
                Progress(self.path)

    def test_reading_does_not_create_entries(self):
        p = Progress(self.path)
        p.summary(self.case)
        self.assertEqual(p.data["cases"], {})


if __name__ == "__main__":
    unittest.main()
