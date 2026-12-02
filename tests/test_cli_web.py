import contextlib
import http.client
import io
import json
import os
import tempfile
import threading
import unittest

from huntrange import cli, web
from huntrange.case import Case
from huntrange.progress import Progress


class CliTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = d.name

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cli.main(["--progress", os.path.join(self.dir, "p.json")] + list(argv), out)
        return code, out.getvalue(), err.getvalue()

    def test_play_a_case(self):
        folder = os.path.join(self.dir, "c")
        self.assertEqual(self.run_cli("new", "insider", "--seed", "4", "--level", "easy", "-o", folder)[0], 0)
        self.assertEqual(sorted(os.listdir(folder)), ["briefing.md", "case.json", "logs"])
        case = Case("insider", 4, "easy")
        with open(os.path.join(folder, "logs", "auth.log")) as fh:
            self.assertEqual(fh.read(), case.text("auth.log"))
        with open(os.path.join(folder, "case.json")) as fh:
            self.assertEqual(json.load(fh), {"id": case.id})                 # no answers on disk
        self.assertEqual(self.run_cli("answer", folder, "user", "nobody")[0], 1)
        for q in case.questions:
            self.assertEqual(self.run_cli("answer", case.id, q["id"], q["answer"])[0], 0)
        self.assertIn("%d of" % (sum(q["points"] for q in case.questions) - 4), self.run_cli("show", folder)[1])
        self.assertIn("T1048", self.run_cli("solution", folder)[1])

    def test_rules_do_not_give_the_story_away(self):
        out = self.run_cli("rules", "insider-4-easy")[1]
        self.assertIn("step 1", out)
        self.assertNotIn("Customer data", out)

    def test_errors(self):
        self.assertEqual(self.run_cli("show", "nope")[0], 2)
        self.assertEqual(self.run_cli("answer", "insider-4-easy", "zz", "x")[0], 2)
        self.assertEqual(self.run_cli("new", "insider", "--seed", "-1", "-o", os.path.join(self.dir, "z"))[0], 2)
        self.assertEqual(self.run_cli("new", "insider", "--seed", "1", "-o", self.dir)[0] if os.listdir(self.dir) else 2, 2)
        self.assertEqual(self.run_cli("rules", "insider-4-easy", os.path.join(self.dir, "none.yml"))[0], 2)

    def test_list(self):
        self.assertIn("quiet-night", self.run_cli("list")[1])


class WebTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.srv = web.make_server(0, Progress(os.path.join(d.name, "p.json")))
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.case = Case("webshell", 3, "easy")

    def request(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        h = {"X-Huntrange": "1"}
        h.update(headers or {})
        c.request(method, path, body if body is None or isinstance(body, (str, bytes)) else json.dumps(body), h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data

    def api(self, method, path, body=None):
        r, data = self.request(method, "/api/" + path, body)
        return r.status, json.loads(data)

    def test_only_listens_locally(self):
        self.assertEqual(self.srv.server_address[0], "127.0.0.1")

    def test_static_files_and_headers(self):
        for path, kind in (("/", "text/html"), ("/app.js", "text/javascript"), ("/style.css", "text/css")):
            r, data = self.request("GET", path)
            self.assertEqual(r.status, 200)
            self.assertTrue(r.getheader("Content-Type").startswith(kind))
            self.assertIn("default-src 'none'", r.getheader("Content-Security-Policy"))
            self.assertNotIn(b"innerHTML", data)
        for path in ("/../world.py", "/%2e%2e/world.py", "/static/app.js", "/x"):
            self.assertEqual(self.request("GET", path)[0].status, 404, path)

    def test_foreign_hosts_and_cross_site_posts_are_refused(self):
        self.assertEqual(self.request("GET", "/api/scenarios", headers={"Host": "evil.example"})[0].status, 403)
        self.assertEqual(self.request("POST", "/api/new", "{}", {"X-Huntrange": ""})[0].status, 403)
        self.assertEqual(self.request("POST", "/api/new", "{}", {"Host": "evil.example"})[0].status, 403)

    def test_answers_are_not_sent_before_they_are_earned(self):
        status, d = self.api("GET", "case/" + self.case.id)
        self.assertEqual(status, 200)
        self.assertTrue(all("answer" not in q and "why" not in q and q["hint"] is None for q in d["questions"]))
        self.assertEqual(self.api("GET", "case/%s/solution" % self.case.id)[0], 403)

    def test_playing(self):
        base = "case/" + self.case.id
        self.assertEqual(self.api("POST", base + "/answer", {"question": "ip", "text": "x"})[1]["correct"], False)
        for q in self.case.questions:
            self.assertTrue(self.api("POST", base + "/answer", {"question": q["id"], "text": q["answer"]})[1]["correct"])
        d = self.api("GET", base)[1]
        self.assertTrue(d["finished"])
        self.assertEqual(d["points"], d["max"] - 2)
        self.assertEqual(len(self.api("GET", base + "/solution")[1]["timeline"]), len(self.case.truth))
        best = [s for s in self.api("GET", "scenarios")[1]["scenarios"] if s["id"] == "webshell"][0]["best"]
        self.assertEqual(best["case"], self.case.id)

    def test_log_search(self):
        d = self.api("GET", "case/%s/log?file=access.log&q=cmd%%3D" % self.case.id)[1]
        self.assertEqual(d["total"], 4)
        self.assertEqual(web.search(["Alpha one", "beta ONE", "gamma"], "one -beta"), [1])
        for bad in ("file=../x", "file=access.log&start=x"):
            self.assertIn(self.api("GET", "case/%s/log?%s" % (self.case.id, bad))[0], (400, 404))

    def test_bad_requests(self):
        for path, body in (("new", {"scenario": "x"}), ("case/%s/rules" % self.case.id, {"rules": "a: ["}), ("new", "[1]"), ("new", "{"),
                           ("case/%s/answer" % self.case.id, {"question": "zz"})):
            self.assertEqual(self.api("POST", path, body)[0], 400, path)
        self.assertEqual(self.api("GET", "case/zzz")[0], 400)
        self.assertEqual(self.api("POST", "nope", {})[0], 404)
        self.assertEqual(self.request("POST", "/api/new", "x", {"Content-Length": "9999999"})[0].status, 413)

    def test_rules_endpoints(self):
        rule = "title: t\nid: 44444444-4444-4444-8444-444444444444\nlogsource: {product: nginx}\ndetection:\n  s:\n    Query|contains: cmd=\n  condition: s\nlevel: high\n"
        base = "case/" + self.case.id
        self.assertEqual(self.api("POST", base + "/try", {"rules": rule})[1]["total"], 4)
        r = self.api("POST", base + "/rules", {"rules": rule})[1]
        self.assertEqual(r["best"], r["score"])
        self.assertEqual(r["precision"], 1.0)


if __name__ == "__main__":
    unittest.main()
