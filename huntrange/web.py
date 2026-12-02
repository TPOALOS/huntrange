"""The browser version: a small server that only listens on this computer."""
import json
import os
import random
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import __version__, grading
from .case import from_id
from .scenarios import SCENARIOS
from .world import FILES, LEVELS

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
TYPES = {"index.html": "text/html; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "style.css": "text/css; charset=utf-8"}
MAX_BODY = 150000
PAGE = 200


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def search(lines, query):
    """Line numbers that contain every word of the query; -word excludes. Case-insensitive."""
    words = query.lower().split()
    want = [w for w in words if not (w.startswith("-") and len(w) > 1)]
    skip = [w[1:] for w in words if w.startswith("-") and len(w) > 1]
    return [n for n, l in enumerate(lines, 1) if all(w in l.lower() for w in want) and not any(w in l.lower() for w in skip)]


class Api:
    def __init__(self, progress):
        self.progress = progress

    def get(self, path, query):
        parts = [p for p in path.split("/") if p]
        if parts == ["api", "scenarios"]:
            done = {}
            for cid in self.progress.data["cases"]:
                try:
                    c = from_id(cid)
                except ValueError:
                    continue
                s = self.progress.summary(c)
                best = done.get(c.scenario)
                if not best or s["points"] > best["points"]:
                    done[c.scenario] = {"points": s["points"], "max": s["max"], "case": cid, "rules_best": s["rules_best"]}
            return {"version": __version__, "levels": list(LEVELS),
                    "scenarios": [{"id": s["id"], "title": s["title"], "difficulty": s["difficulty"], "best": done.get(s["id"])}
                                  for s in sorted(SCENARIOS.values(), key=lambda s: (s["difficulty"], s["id"]))]}
        if len(parts) >= 3 and parts[:2] == ["api", "case"]:
            case = from_id(parts[2])
            if len(parts) == 3:
                return self.describe(case)
            if parts[3:] == ["log"]:
                name = query.get("file", [""])[0]
                if name not in FILES:
                    raise ApiError(404, "no such file")
                try:
                    start = max(0, int(query.get("start", ["0"])[0]))
                except ValueError:
                    raise ApiError(400, "start must be a number")
                hits = search(case.lines[name], query.get("q", [""])[0][:200])
                return {"total": len(hits), "start": start, "page": PAGE, "lines": [[n, case.lines[name][n - 1]] for n in hits[start:start + PAGE]]}
            if parts[3:] == ["solution"]:
                if not self.progress.finished(case):
                    raise ApiError(403, "answer every question or reveal the solution first")
                return {"answers": [{"id": q["id"], "text": q["text"], "answer": q["answer"], "why": q["why"]} for q in case.questions],
                        "timeline": case.timeline()}
        raise ApiError(404, "not found")

    def describe(self, case):
        s = self.progress.summary(case)
        qs = []
        for q in case.questions:
            e = s["state"][q["id"]]
            item = {"id": q["id"], "text": q["text"], "kind": q["kind"], "points": q["points"], "earned": e["points"], "wrong": e["wrong"],
                    "worth": grading.worth(q, e["wrong"], e["hint"], s["revealed"]), "hint": q["hint"] if e["hint"] else None}
            if e["points"] is not None:
                item.update(answer=q["answer"], why=q["why"])
            qs.append(item)
        return {"id": case.id, "title": case.title, "difficulty": case.difficulty, "briefing": case.briefing, "day": case.day.strftime("%d %B %Y"),
                "files": {f: len(case.lines[f]) for f in FILES}, "questions": qs, "points": s["points"], "max": s["max"],
                "rules_best": s["rules_best"], "revealed": s["revealed"], "finished": self.progress.finished(case)}

    def post(self, path, body):
        parts = [p for p in path.split("/") if p]
        if parts == ["api", "new"]:
            if body.get("scenario") not in SCENARIOS or body.get("level", "normal") not in LEVELS:
                raise ApiError(400, "unknown scenario or level")
            return {"id": "%s-%d-%s" % (body["scenario"], random.SystemRandom().randrange(1, 100000), body.get("level", "normal"))}
        if len(parts) == 4 and parts[:2] == ["api", "case"]:
            case, action = from_id(parts[2]), parts[3]
            if action == "answer":
                return self.progress.answer(case, str(body.get("question")), str(body.get("text", ""))[:300])
            if action == "hint":
                return {"hint": self.progress.hint(case, str(body.get("question")))}
            if action == "reveal":
                self.progress.reveal(case)
                return {"ok": True}
            if action == "rules":
                rules = grading.load_rules(str(body.get("rules", "")))
                r = grading.grade_rules(case.scenario, case.seed, case.level, rules)
                r["best"] = self.progress.rules(case, r["score"])
                return r
            if action == "try":
                rules = grading.load_rules(str(body.get("rules", "")))
                found = grading.alerts(case, rules)
                return {"total": len(found), "alerts": [{"file": f, "line": n, "rule": t, "text": case.lines[f][n - 1]} for f, n, t in found[:200]]}
        raise ApiError(404, "not found")


class Handler(BaseHTTPRequestHandler):
    server_version = "huntrange"
    sys_version = ""
    api = None

    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                                                    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def _local(self):
        """Refuse other Host names, so a web page cannot reach this server through DNS rebinding."""
        port = self.server.server_address[1]
        return self.headers.get("Host", "") in ("127.0.0.1:%d" % port, "localhost:%d" % port)

    def _run(self, fn):
        try:
            self._send(200, fn())
        except ApiError as exc:
            self._send(exc.status, {"error": str(exc)})
        except ValueError as exc:
            self._send(400, {"error": str(exc)})
        except OSError as exc:
            self._send(500, {"error": "cannot save progress: %s" % exc})

    def do_GET(self):
        if not self._local():
            return self._send(403, {"error": "wrong host"})
        u = urlsplit(self.path)
        if u.path.startswith("/api/"):
            return self._run(lambda: self.api.get(u.path, parse_qs(u.query)))
        name = "index.html" if u.path == "/" else u.path.lstrip("/")
        if name not in TYPES:
            return self._send(404, {"error": "not found"})
        with open(os.path.join(STATIC, name), "rb") as fh:
            self._send(200, fh.read(), TYPES[name])

    def do_POST(self):
        # a custom header forces other sites into a CORS preflight, which is never answered
        if not self._local() or self.headers.get("X-Huntrange") != "1":
            return self._send(403, {"error": "refused"})
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._send(411, {"error": "length required"})
        if not 0 <= n <= MAX_BODY:
            self.close_connection = True
            return self._send(413, {"error": "too large"})

        def handle():
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            if not isinstance(body, dict):
                raise ValueError("expected a JSON object")
            return self.api.post(urlsplit(self.path).path, body)
        self._run(handle)


def make_server(port, progress):
    handler = type("BoundHandler", (Handler,), {"api": Api(progress)})
    return ThreadingHTTPServer(("127.0.0.1", port), handler)


def serve(port, progress, out):
    srv = make_server(port, progress)
    out.write("huntrange is running at http://127.0.0.1:%d/  (Ctrl+C to stop)\n" % srv.server_address[1])
    out.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        out.write("\n")
    finally:
        srv.server_close()
    return 0
