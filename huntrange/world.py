"""A small made-up company, and log lines written in real formats. Everything comes from a seed; nothing is executed.

Addresses are from the ranges reserved for documentation (RFC 5737), so no line points at a real machine.
"""
import datetime
import json
import random

FILES = ("auth.log", "access.log", "process.jsonl", "cloud.jsonl")
LEVELS = {"easy": 120, "normal": 500, "hard": 2000}      # benign activities per day
NAMES = ["alice", "bruno", "chen", "dana", "emre", "farah", "goran", "hana", "ines", "jonas", "kaya", "lena", "mehmet", "nora"]
AGENTS = ["Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.5 Safari/605.1.15",
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"]
PAGES = ["/", "/products", "/products/42", "/about", "/contact", "/static/app.js", "/static/site.css", "/login", "/api/items", "/cart"]
CI_IP = "198.51.100.240"                               # the build server
CONSOLE = "Console/1.0 (browser)"
SDK = "cloud-sdk/3.4 python/3.12"
SCANNER_IP = "192.0.2.10"                                # the company's own, authorised vulnerability scanner


class Event:
    __slots__ = ("ts", "file", "text", "step", "order")

    def __init__(self, ts, file, text, step, order):
        self.ts, self.file, self.text, self.step, self.order = ts, file, text, step, order


class World:
    def __init__(self, seed, level="normal"):
        if level not in LEVELS:
            raise ValueError("level must be one of %s" % ", ".join(LEVELS))
        self.rng = random.Random("huntrange:%s" % seed)
        r = self.rng
        self.level = level
        self.day = datetime.datetime(2026, 1, 5) + datetime.timedelta(days=r.randrange(0, 300))
        people = r.sample(NAMES, 7)
        ips = r.sample(range(20, 220), 7)
        self.people = people
        self.absent = None                                # somebody who is away and leaves no ordinary traces
        self.admin, self.dev = people[0], people[1]
        self.home = {p: "198.51.100.%d" % ip for p, ip in zip(people, ips)}
        self.services = ["deploy", "backup"]
        outside = r.sample(range(2, 250), 16)
        self.outside = ["203.0.113.%d" % o for o in outside]
        self.hosts = ["web01", "db01"]
        self.events = []
        self._pid = r.randrange(1200, 4000)

    # -- time and ids
    def at(self, hour, minute=0, second=0):
        return self.day + datetime.timedelta(hours=hour, minutes=minute, seconds=second)

    def pid(self):
        self._pid += self.rng.randrange(1, 9)
        return self._pid

    def later(self, ts, low, high):
        return ts + datetime.timedelta(seconds=self.rng.randint(low, high))

    # -- raw lines
    def _add(self, ts, file, text, step):
        self.events.append(Event(ts, file, text, step, len(self.events)))

    def auth(self, ts, prog, msg, host="web01", step=None, pid=None):
        self._add(ts, "auth.log", "%s %2d %s %s %s[%d]: %s" % (
            ts.strftime("%b"), ts.day, ts.strftime("%H:%M:%S"), host, prog, pid or self.pid(), msg), step)

    def web(self, ts, ip, path, status=200, size=None, method="GET", agent=None, step=None, referer="-"):
        size = self.rng.randint(300, 22000) if size is None else size
        self._add(ts, "access.log", '%s - - [%s +0000] "%s %s HTTP/1.1" %d %d "%s" "%s"' % (
            ip, ts.strftime("%d/%b/%Y:%H:%M:%S"), method, path, status, size, referer, agent or self.rng.choice(AGENTS)), step)

    def proc(self, ts, user, image, cmd, host="web01", step=None, parent=None):
        rec = {"timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "host": host, "User": user, "Image": image, "CommandLine": cmd}
        if parent:
            rec["ParentImage"] = parent
        self._add(ts, "process.jsonl", json.dumps(rec), step)

    def cloud(self, ts, user, ip, action, target="", mfa=False, error=None, agent=SDK, step=None):
        rec = {"timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "User": user, "SourceIp": ip, "Action": action, "Target": target,
               "Mfa": mfa, "Result": error or "Success", "UserAgent": agent}
        self._add(ts, "cloud.jsonl", json.dumps(rec), step)

    # -- activities made of several lines
    def ssh_fail(self, ts, user, ip, host="web01", step=None, invalid=False):
        port = self.rng.randint(30000, 60999)
        pid = self.pid()
        if invalid:
            self.auth(ts, "sshd", "Invalid user %s from %s port %d" % (user, ip, port), host, step, pid)
        self.auth(ts, "sshd", "Failed password for %s%s from %s port %d ssh2" % ("invalid user " if invalid else "", user, ip, port), host, step, pid)

    def ssh_ok(self, ts, user, ip, method="publickey", host="web01", step=None):
        pid = self.pid()
        key = ": ED25519 SHA256:%s" % "".join(self.rng.choice("abcdefghjkmnpqrstuvwxyzABCDEFGH23456789") for _ in range(43)) if method == "publickey" else ""
        self.auth(ts, "sshd", "Accepted %s for %s from %s port %d ssh2%s" % (method, user, ip, self.rng.randint(30000, 60999), key), host, step, pid)
        self.auth(ts, "sshd", "pam_unix(sshd:session): session opened for user %s(uid=%d) by (uid=0)" % (user, 1000 + len(user)), host, step, pid)

    def sudo(self, ts, user, cmd, host="web01", step=None, as_user="root"):
        self._add(ts, "auth.log", "%s %2d %s %s sudo: %8s : TTY=pts/%d ; PWD=/home/%s ; USER=%s ; COMMAND=%s" % (
            ts.strftime("%b"), ts.day, ts.strftime("%H:%M:%S"), host, user, self.rng.randint(0, 4), user, as_user, cmd), step)

    # -- ordinary days
    def noise(self):
        r = self.rng
        here = [p for p in self.people if p != self.absent]
        for _ in range(LEVELS[self.level]):
            ts = self.at(0) + datetime.timedelta(seconds=r.randrange(86400))
            office = self.at(r.choices(range(7, 20), weights=[2, 6, 9, 9, 8, 6, 8, 9, 9, 7, 5, 2, 1])[0], r.randrange(60), r.randrange(60))
            kind = r.choices(["web", "ssh", "sudo", "proc", "cron", "typo", "bot"], weights=[52, 9, 6, 16, 9, 3, 5])[0]
            who = r.choice(here)
            if kind == "web":
                ip = "198.51.100.%d" % r.randint(1, 254)
                for i in range(r.randint(1, 4)):
                    page = r.choice(PAGES)
                    self.web(self.later(ts, i, i * 4 + 2), ip, page, r.choices([200, 304, 404, 302], weights=[88, 6, 4, 2])[0])
            elif kind == "ssh":
                self.ssh_ok(office, who, self.home[who], host=r.choice(self.hosts))
            elif kind == "sudo":
                self.sudo(office, r.choice([self.admin, self.dev]), r.choice([
                    "/usr/bin/apt update", "/usr/bin/systemctl restart nginx", "/usr/bin/systemctl status postgresql",
                    "/usr/bin/journalctl -u nginx", "/usr/bin/tail -n 50 /var/log/nginx/error.log"]))
            elif kind == "proc":
                image, cmd = r.choice([("/usr/bin/git", "git pull --ff-only"), ("/usr/bin/python3", "python3 manage.py check"),
                                       ("/usr/bin/vim", "vim notes.txt"), ("/usr/bin/ls", "ls -la"), ("/usr/bin/df", "df -h"),
                                       ("/usr/bin/curl", "curl -s http://127.0.0.1:8080/health"), ("/usr/bin/grep", "grep -c ERROR app.log")])
                self.proc(office, who, image, cmd, host=r.choice(self.hosts))
            elif kind == "cron":
                self.auth(ts, "CRON", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)", host=r.choice(self.hosts))
            elif kind == "typo":                          # somebody mistypes a password, then gets in
                for i in range(r.randint(1, 2)):
                    self.ssh_fail(self.later(office, i * 6, i * 6 + 5), who, self.home[who])
                self.ssh_ok(self.later(office, 14, 40), who, self.home[who], "password")
            else:                                         # background radiation of the internet
                self.web(ts, r.choice(self.outside[8:]), r.choice(["/robots.txt", "/favicon.ico", "/wp-login.php", "/"]), r.choice([200, 404]),
                         agent="Mozilla/5.0 (compatible; ExampleBot/1.0; +http://www.example.com/bot)")
        # fixed, legitimate jobs that look interesting
        t = self.at(2, 30, r.randrange(60))
        self.ssh_ok(t, "backup", "198.51.100.250", host="db01")
        self.proc(self.later(t, 3, 9), "backup", "/usr/bin/tar", "tar czf /srv/backup/db-nightly.tar.gz /srv/db/dump", host="db01")
        self.proc(self.later(t, 20, 60), "backup", "/usr/bin/rsync", "rsync -a /srv/backup/ backup.example.com:/vault/", host="db01")
        t = self.at(4, r.randrange(60))
        for path in ("/", "/login", "/admin", "/server-status", "/.well-known/security.txt"):
            t = self.later(t, 1, 5)
            self.web(t, SCANNER_IP, path, 404 if path != "/" else 200, agent="ExampleCorp-VulnScan/2.1 (authorised)")
        self.cloud_noise()

    def cloud_noise(self):
        """Ordinary use of the cloud account. Runs last, so it does not change the other logs of a seed."""
        r = self.rng
        here = [p for p in self.people if p != self.absent]
        for _ in range(LEVELS[self.level] // 4):
            ts = self.at(0) + datetime.timedelta(seconds=r.randrange(86400))
            office = self.at(r.randint(7, 18), r.randrange(60), r.randrange(60))
            who = r.choice(here)
            kind = r.choices(["ci", "login", "look", "read", "oops"], weights=[40, 14, 20, 22, 4])[0]
            if kind == "ci":
                self.cloud(ts, "ci-bot", CI_IP, r.choice(["PutObject", "PutObject", "DescribeInstances", "UpdateService"]), r.choice(["web-assets", "releases"]))
            elif kind == "login":
                self.cloud(office, who, self.home[who], "ConsoleLogin", mfa=True, agent=CONSOLE)
            elif kind == "look":
                boss = r.choice([self.admin, self.dev])
                self.cloud(office, boss, self.home[boss], r.choice(["ListBuckets", "DescribeInstances", "ListUsers", "GetCostReport"]), mfa=True, agent=CONSOLE)
            elif kind == "read":
                self.cloud(office, who, self.home[who], "GetObject", r.choice(["web-assets/logo.svg", "handbook/holidays.pdf", "releases/notes.txt"]), mfa=True, agent=CONSOLE)
            else:
                self.cloud(office, who, self.home[who], "ConsoleLogin", error="WrongPassword", agent=CONSOLE)
                self.cloud(self.later(office, 10, 40), who, self.home[who], "ConsoleLogin", mfa=True, agent=CONSOLE)
        t = self.at(3, r.randrange(50))
        for i in range(12):
            t = self.later(t, 1, 4)
            self.cloud(t, "backup-bot", "198.51.100.250", "GetObject", "customer-exports/part-%02d.csv" % i)
