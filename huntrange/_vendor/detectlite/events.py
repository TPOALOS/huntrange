"""Event inputs: JSON Lines, JSON arrays, CSV and built-in text log parsers.

Every reader streams line by line (except JSON arrays, which must be parsed
whole and are therefore size-capped), transparently reads gzip files,
enforces a per-file byte cap (after decompression) and a per-line cap, and
never raises on malformed input: bad lines are counted in
:class:`ReadStats` and skipped.
"""

from __future__ import annotations

import calendar
import csv
import datetime as _dt
import gzip
import io
import json
import os
import re
import stat
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple
from urllib.parse import unquote

__all__ = [
    "Event",
    "ReadStats",
    "LogInputError",
    "FORMATS",
    "FORMAT_LOGSOURCE",
    "TIMESTAMP_FIELDS",
    "parse_timestamp",
    "format_ts",
    "parse_syslog_line",
    "parse_auth_line",
    "parse_nginx_line",
    "read_events",
    "iter_log_files",
    "guess_format",
    "YearTracker",
]

FORMATS = ("auto", "jsonl", "json", "csv", "auth", "nginx", "syslog")
DEFAULT_MAX_FILE_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_LINE_BYTES = 64 * 1024
DEFAULT_MAX_JSON_BYTES = 64 * 1024 * 1024
TIMESTAMP_FIELDS = ("timestamp", "@timestamp", "time", "ts", "datetime", "date", "EventTime",
                    "TimeCreated", "UtcTime", "eventTime", "event_time")
FORMAT_LOGSOURCE: Dict[str, Dict[str, str]] = {
    "auth": {"product": "linux", "service": "auth"},
    "syslog": {"product": "linux", "service": "syslog"},
    "nginx": {"product": "nginx", "category": "webserver"},
}
_MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}
_MAX_WARNINGS = 20
_READ_ERRORS = (OSError, EOFError, zlib.error)


class LogInputError(ValueError):
    """A log input that cannot be read at all."""


@dataclass
class Event:
    """One normalised event."""

    fields: Dict[str, Any]
    ts: Optional[float]
    source: str
    line: int
    logsource: Dict[str, str] = field(default_factory=dict)


@dataclass
class ReadStats:
    """Counters and warnings gathered while reading inputs."""

    files: int = 0
    lines: int = 0
    events: int = 0
    skipped_long: int = 0
    skipped_unparsed: int = 0
    truncated_files: int = 0
    warnings: List[str] = field(default_factory=list)

    def warn(self, msg: str) -> None:
        if len(self.warnings) < _MAX_WARNINGS:
            self.warnings.append(msg)
        elif len(self.warnings) == _MAX_WARNINGS:
            self.warnings.append("further warnings suppressed")

    def as_dict(self) -> Dict[str, Any]:
        return {
            "files": self.files, "lines": self.lines, "events": self.events,
            "skipped_long_lines": self.skipped_long, "skipped_unparsed": self.skipped_unparsed,
            "truncated_files": self.truncated_files,
        }


# ---------------------------------------------------------------------------
# timestamps
# ---------------------------------------------------------------------------

_ISO_RE = re.compile(
    r"\s*(\d{4})-(\d{2})-(\d{2})(?:[Tt ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,9}))?)?)?"
    r"\s*(Z|z|[+-]\d{2}(?::?\d{2})?)?\s*\Z")
_SYSLOG_TS_RE = re.compile(r"\s*([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:\s+(\d{4}))?\s*\Z")
_CLF_TS_RE = re.compile(r"\s*(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})?\s*\Z")
_MIN_EPOCH = 0.0
_MAX_EPOCH = 4102444800.0  # 2100-01-01


class YearTracker:
    """Infers the year of syslog timestamps that omit it.

    Starts at ``year`` (default: the current UTC year) and moves to the next
    year when the month jumps backwards by more than six months (e.g. a
    December -> January rollover inside one file).
    """

    def __init__(self, year: Optional[int] = None) -> None:
        self.year = year if year is not None else _dt.datetime.now(_dt.timezone.utc).year
        self.last_month: Optional[int] = None

    def year_for(self, month: int) -> int:
        if self.last_month is not None and month < self.last_month - 6:
            self.year += 1
        self.last_month = month
        return self.year


def _offset_seconds(tz: Optional[str]) -> int:
    if not tz or tz in ("Z", "z"):
        return 0
    sign = -1 if tz[0] == "-" else 1
    digits = tz[1:].replace(":", "")
    hours = int(digits[:2])
    minutes = int(digits[2:4]) if len(digits) >= 4 else 0
    if hours > 23 or minutes > 59:
        raise ValueError("bad offset")
    return sign * (hours * 3600 + minutes * 60)


def _epoch(year: int, month: int, day: int, hh: int, mm: int, ss: int, frac: Optional[str], tz: Optional[str]) -> float:
    _dt.datetime(year, month, day, hh, mm, min(ss, 59))  # validates ranges
    base = calendar.timegm((year, month, day, hh, mm, ss, 0, 0, 0)) - _offset_seconds(tz)
    return base + (float("0." + frac) if frac else 0.0)


def parse_timestamp(value: Any, years: Optional[YearTracker] = None) -> Optional[float]:
    """Normalise a timestamp to epoch seconds (UTC), or ``None``.

    Understands epoch seconds/milliseconds/microseconds, ISO-8601 /
    RFC 3339 (naive times are taken as UTC), BSD syslog (``Nov 15 10:00:01``,
    year inferred) and the nginx/Apache ``15/Nov/2026:10:00:01 +0000`` form.
    """
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return _from_epoch(float(value))
    if not isinstance(value, str) or len(value) > 64:
        return None
    text = value.strip()
    if not text:
        return None
    try:
        if text.replace(".", "", 1).isdigit():
            return _from_epoch(float(text))
        m = _ISO_RE.match(text)
        if m:
            y, mo, d, hh, mi, ss, frac, tz = m.groups()
            return _epoch(int(y), int(mo), int(d), int(hh or 0), int(mi or 0), int(ss or 0), frac, tz)
        m = _CLF_TS_RE.match(text)
        if m:
            d, mon, y, hh, mi, ss, tz = m.groups()
            month = _MONTHS.get(mon.lower())
            if month is None:
                return None
            return _epoch(int(y), month, int(d), int(hh), int(mi), int(ss), None, tz)
        m = _SYSLOG_TS_RE.match(text)
        if m:
            mon, d, hh, mi, ss, frac, y = m.groups()
            month = _MONTHS.get(mon.lower())
            if month is None:
                return None
            if y:
                year = int(y)
            else:
                year = (years or YearTracker()).year_for(month)
            return _epoch(year, month, int(d), int(hh), int(mi), int(ss), frac, None)
    except (ValueError, OverflowError):
        return None
    return None


def _from_epoch(x: float) -> Optional[float]:
    if x != x:  # NaN
        return None
    if x > 1e14:
        x /= 1e6
    elif x > 1e11:
        x /= 1e3
    if _MIN_EPOCH <= x <= _MAX_EPOCH:
        return x
    return None


def format_ts(ts: Optional[float]) -> Optional[str]:
    """Render epoch seconds as ``YYYY-MM-DDTHH:MM:SSZ`` (UTC)."""
    if ts is None:
        return None
    dt = _dt.datetime(1970, 1, 1) + _dt.timedelta(seconds=ts)
    if dt.microsecond:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def event_timestamp(fields: Dict[str, Any], ts_field: Optional[str] = None,
                    years: Optional[YearTracker] = None) -> Optional[float]:
    """Find and parse the timestamp of a structured event."""
    names = (ts_field,) if ts_field else TIMESTAMP_FIELDS
    for name in names:
        if name is None:
            continue
        value = fields.get(name)
        if value is None and "." in name:
            node: Any = fields
            for part in name.split("."):
                node = node.get(part) if isinstance(node, dict) else None
            value = node
        if value is not None:
            ts = parse_timestamp(value, years)
            if ts is not None:
                return ts
    return None


# ---------------------------------------------------------------------------
# text log parsers
# ---------------------------------------------------------------------------

_SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?"
    r"(?P<ts>[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?"
    r"|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})?)"
    r" +(?P<host>\S+)"
    r" +(?P<prog>[^\s\[\]:]{1,64})(?:\[(?P<pid>\d{1,10})\])?: ?(?P<msg>.*)\Z")

# RFC 5424: <pri>1 timestamp host app procid msgid [structured data] message
_RFC5424_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>1 (?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2}))"
    r" (?P<host>\S+) (?P<prog>\S{1,64}) (?:(?P<pid>\d{1,10})|\S+) \S+"
    r" (?:-|(?:\[(?:[^\]\\]|\\.)*\])+)(?: (?:\ufeff)?(?P<msg>.*))?\Z")


def parse_syslog_line(line: str, years: Optional[YearTracker] = None) -> Optional[Tuple[Dict[str, Any], Optional[float]]]:
    """Parse a BSD-syslog or RFC 3339-timestamped syslog line."""
    m = _SYSLOG_RE.match(line) or _RFC5424_RE.match(line)
    if not m:
        return None
    ts_text = m.group("ts")
    fields: Dict[str, Any] = {
        "timestamp": ts_text,
        "Hostname": m.group("host"),
        "Program": m.group("prog"),
        "Message": m.group("msg") or "",
    }
    if m.group("pid"):
        fields["Pid"] = int(m.group("pid"))
    if m.group("pri"):
        pri = int(m.group("pri"))
        fields["Facility"] = pri // 8
        fields["Severity"] = pri % 8
    ts = parse_timestamp(ts_text, years)
    if ts is not None:
        fields["timestamp"] = format_ts(ts)
    return fields, ts


_SSHD_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("failed", re.compile(r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*?) from (?P<ip>\S+) port (?P<port>\d+)")),
    ("accepted", re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")),
    ("invalid", re.compile(r"^Invalid user (?P<user>.*?) from (?P<ip>\S+)(?: port (?P<port>\d+))?\s*$")),
    ("maxauth", re.compile(r"^error: maximum authentication attempts exceeded for (?P<invalid>invalid user )?(?P<user>.*?) from (?P<ip>\S+) port (?P<port>\d+)")),
    ("pamfail", re.compile(r"^pam_unix\(sshd:auth\): authentication failure;.*?\brhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?")),
    ("preauth", re.compile(r"^(?:Connection closed|Disconnected) by (?:(?:authenticating|invalid) user (?P<user>\S+) )?(?P<ip>\S+) port (?P<port>\d+) \[preauth\]")),
    ("noident", re.compile(r"^Did not receive identification string from (?P<ip>\S+)")),
    ("session", re.compile(r"^pam_unix\(sshd:session\): session opened for user (?P<user>\S+)")),
]
_SU_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("su_failed", re.compile(r"^FAILED SU \(to (?P<target>\S+)\) (?P<user>\S+) on (?P<tty>\S+)")),
    ("su_failed", re.compile(r"^FAILED su for (?P<target>\S+) by (?P<user>\S+)")),
    ("su_session", re.compile(r"^\(to (?P<target>\S+)\) (?P<user>\S+) on (?P<tty>\S+)")),
    ("su_session", re.compile(r"^Successful su for (?P<target>\S+) by (?P<user>\S+)")),
    ("su_session", re.compile(r"^pam_unix\(su(?:-l)?:session\): session opened for user (?P<target>[^\s(]+)(?:\(uid=\d+\))? by (?P<user>[^\s(]*)")),
    ("su_failed", re.compile(r"^pam_unix\(su(?:-l)?:auth\): authentication failure;.*?\bruser=(?P<user>\S*).*?\buser=(?P<target>\S+)")),
]
_ACCOUNT_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("user_added", re.compile(r"^new user: name=(?P<target>[^,\s]+),(?:.*?\bshell=(?P<shell>[^,\s]+))?")),
    ("group_added", re.compile(r"^new group: name=(?P<group>[^,\s]+)")),
    ("user_group_added", re.compile(r"^add '(?P<target>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")),
    ("user_deleted", re.compile(r"^delete user '(?P<target>[^']+)'")),
    ("password_changed", re.compile(r"^pam_unix\(passwd:chauthtok\): password changed for (?P<target>\S+)")),
]
_ACCOUNT_PROGRAMS = {"useradd", "adduser", "groupadd", "usermod", "userdel", "passwd", "chpasswd", "gpasswd"}


def _set(fields: Dict[str, Any], key: str, value: Optional[str]) -> None:
    if value:
        fields[key] = value


def _parse_sshd(msg: str, fields: Dict[str, Any]) -> None:
    for kind, rx in _SSHD_PATTERNS:
        m = rx.match(msg)
        if not m:
            continue
        gd = m.groupdict()
        _set(fields, "User", gd.get("user"))
        _set(fields, "SrcIp", gd.get("ip"))
        if gd.get("port"):
            fields["SrcPort"] = int(gd["port"])
        if kind == "failed":
            method = gd["method"]
            fields["AuthMethod"] = method
            fields["EventType"] = "ssh_failed_password" if method == "password" else (
                "ssh_failed_publickey" if method == "publickey" else "ssh_failed_auth")
            fields["InvalidUser"] = bool(gd.get("invalid"))
        elif kind == "accepted":
            fields["AuthMethod"] = gd["method"]
            fields["EventType"] = "ssh_accepted"
        elif kind == "invalid":
            fields["EventType"] = "ssh_invalid_user"
            fields["InvalidUser"] = True
        elif kind == "maxauth":
            fields["EventType"] = "ssh_max_auth_exceeded"
            fields["InvalidUser"] = bool(gd.get("invalid"))
        elif kind == "pamfail":
            fields["EventType"] = "ssh_auth_failure"
        elif kind == "preauth":
            fields["EventType"] = "ssh_preauth_disconnect"
        elif kind == "noident":
            fields["EventType"] = "ssh_no_identification"
        elif kind == "session":
            fields["EventType"] = "ssh_session_opened"
        return


def _parse_sudo(msg: str, fields: Dict[str, Any]) -> None:
    if msg.startswith("pam_unix(sudo:auth): authentication failure"):
        fields["EventType"] = "sudo_auth_failure"
        m = re.search(r"\bruser=(\S*)", msg)
        if m:
            _set(fields, "User", m.group(1))
        return
    user, sep, rest = msg.partition(" : ")
    if not sep or " " in user.strip():
        return
    fields["User"] = user.strip()
    cmd_at = rest.find("COMMAND=")
    head = rest[:cmd_at] if cmd_at >= 0 else rest
    if cmd_at >= 0:
        fields["CommandLine"] = rest[cmd_at + len("COMMAND="):]
    problem = None
    for part in head.split(" ; "):
        part = part.strip().rstrip(";").strip()
        if not part:
            continue
        key, eq, val = part.partition("=")
        if not eq:
            problem = part
            continue
        if key == "TTY":
            fields["Tty"] = val
        elif key == "PWD":
            fields["Pwd"] = val
        elif key == "USER":
            fields["TargetUser"] = val
    if problem:
        fields["Problem"] = problem
        low = problem.lower()
        if "incorrect password" in low:
            fields["EventType"] = "sudo_auth_failure"
        elif "not in sudoers" in low:
            fields["EventType"] = "sudo_not_in_sudoers"
        elif "command not allowed" in low:
            fields["EventType"] = "sudo_command_denied"
        else:
            fields["EventType"] = "sudo_problem"
    elif "CommandLine" in fields:
        fields["EventType"] = "sudo_command"


def _apply(patterns: List[Tuple[str, "re.Pattern[str]"]], msg: str, fields: Dict[str, Any]) -> None:
    for kind, rx in patterns:
        m = rx.match(msg)
        if m:
            gd = m.groupdict()
            fields["EventType"] = kind
            _set(fields, "User", gd.get("user"))
            _set(fields, "TargetUser", gd.get("target"))
            _set(fields, "Tty", gd.get("tty"))
            _set(fields, "Group", gd.get("group"))
            _set(fields, "Shell", gd.get("shell"))
            return


def parse_auth_line(line: str, years: Optional[YearTracker] = None) -> Optional[Tuple[Dict[str, Any], Optional[float]]]:
    """Parse an auth.log / secure line (sshd, sudo, su, account tools).

    Recognised lines get an ``EventType`` such as ``ssh_failed_password``,
    ``ssh_accepted``, ``ssh_invalid_user``, ``sudo_command``, ``su_failed``
    or ``user_added`` plus fields like ``User``, ``SrcIp``, ``SrcPort``,
    ``TargetUser`` and ``CommandLine``.  Other syslog lines are returned with
    the generic syslog fields only.
    """
    parsed = parse_syslog_line(line, years)
    if parsed is None:
        return None
    fields, ts = parsed
    _apply_auth(fields)
    return fields, ts


def _apply_auth(fields: Dict[str, Any]) -> None:
    """Add EventType, User, SrcIp, ... for the auth programs, from Program and Message."""
    prog = str(fields.get("Program", "")).lower()
    msg = str(fields.get("Message", ""))
    if prog == "sshd" or prog.startswith("sshd-"):
        _parse_sshd(msg, fields)
    elif prog == "sudo":
        _parse_sudo(msg, fields)
    elif prog in ("su", "su-l"):
        _apply(_SU_PATTERNS, msg, fields)
    elif prog in _ACCOUNT_PROGRAMS:
        _apply(_ACCOUNT_PATTERNS, msg, fields)


_NGINX_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<ruser>\S+) \[(?P<time>[^\]]{1,64})\] "(?P<request>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?')
_REQUEST_RE = re.compile(r"^(?P<method>[A-Za-z]{1,16}) (?P<path>\S+)(?: (?P<proto>HTTP/\d(?:\.\d)?))?$")
_HEX_ESC_RE = re.compile(r"\\x([0-9A-Fa-f]{2})")


def _nginx_unescape(text: str) -> str:
    return _HEX_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), text).replace('\\"', '"').replace("\\\\", "\\")


def _decode_url(text: str) -> str:
    out = text
    for _ in range(2):  # undo up to two layers of percent-encoding
        new = unquote(out, errors="replace")
        if new == out:
            break
        out = new
    return out


def parse_nginx_line(line: str, years: Optional[YearTracker] = None) -> Optional[Tuple[Dict[str, Any], Optional[float]]]:
    """Parse an nginx/Apache *combined* (or common) access log line."""
    m = _NGINX_RE.match(line)
    if not m:
        return None
    request = _nginx_unescape(m.group("request"))
    fields: Dict[str, Any] = {
        "SrcIp": m.group("ip"),
        "Status": int(m.group("status")),
        "Bytes": 0 if m.group("bytes") == "-" else int(m.group("bytes")),
        "Request": request,
    }
    if m.group("ruser") != "-":
        fields["RemoteUser"] = m.group("ruser")
    rm = _REQUEST_RE.match(request)
    if rm:
        fields["Method"] = rm.group("method").upper()
        path = rm.group("path")
        if rm.group("proto"):
            fields["Protocol"] = rm.group("proto")
    else:
        fields["Method"] = ""
        path = request
    fields["Path"] = path
    uri, _, query = path.partition("?")
    fields["UriPath"] = uri
    fields["Query"] = query
    fields["PathDecoded"] = _decode_url(path)
    if m.group("referer") is not None:
        ref = _nginx_unescape(m.group("referer"))
        fields["Referer"] = "" if ref == "-" else ref
    if m.group("ua") is not None:
        ua = _nginx_unescape(m.group("ua"))
        fields["UserAgent"] = "" if ua == "-" else ua
    ts = parse_timestamp(m.group("time"), years)
    fields["timestamp"] = format_ts(ts) if ts is not None else m.group("time")
    return fields, ts


_TEXT_PARSERS = {
    "auth": parse_auth_line,
    "nginx": parse_nginx_line,
    "syslog": parse_syslog_line,
}


# ---------------------------------------------------------------------------
# file access
# ---------------------------------------------------------------------------

def iter_log_files(paths: Iterable[str], stats: ReadStats) -> List[str]:
    """Expand paths into log files; directory walks never follow symlinks."""
    out: List[str] = []
    for path in paths:
        if path == "-":
            out.append(path)
            continue
        try:
            st = os.stat(path)
        except OSError as exc:
            raise LogInputError(f"{path}: cannot access ({exc.strerror or exc})") from None
        if stat.S_ISDIR(st.st_mode):
            found = []
            for root, dirs, files in os.walk(path, followlinks=False):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and not os.path.islink(os.path.join(root, d)))
                for name in sorted(files):
                    full = os.path.join(root, name)
                    if name.startswith("."):
                        continue
                    if os.path.islink(full):
                        stats.warn(f"{full}: skipped symlink")
                        continue
                    found.append(full)
            out.extend(sorted(found))
        elif stat.S_ISREG(st.st_mode):
            out.append(path)
        else:
            raise LogInputError(f"{path}: not a regular file or directory")
    return out


class _Capped(io.RawIOBase):
    """Binary reader that stops after ``limit`` bytes and records truncation."""

    def __init__(self, inner: Any, limit: int) -> None:
        self.inner = inner
        self.remaining = limit
        self.truncated = False

    def readable(self) -> bool:
        return True

    def hit_limit(self) -> bool:
        """True once the cap was reached while the underlying stream had more data."""
        if self.remaining <= 0 and not self.truncated:
            if self.inner.read(1):
                self.truncated = True
        return self.truncated

    def readinto(self, buf: Any) -> int:
        if self.remaining <= 0:
            self.hit_limit()
            return 0
        view = memoryview(buf)[:min(len(buf), self.remaining)]
        data = self.inner.read(len(view))
        n = len(data)
        view[:n] = data
        self.remaining -= n
        return n


def _open_binary(path: str, max_bytes: int) -> Tuple[Any, _Capped, Any]:
    """Open ``path`` (or stdin for ``-``), gunzipping when needed."""
    import sys

    if path == "-":
        raw: Any = sys.stdin.buffer
    else:
        raw = open(path, "rb")
    head = raw.peek(2)[:2] if hasattr(raw, "peek") else b""
    inner = raw
    if head == b"\x1f\x8b" or (path != "-" and path.lower().endswith(".gz")):
        inner = gzip.GzipFile(fileobj=raw, mode="rb")
    capped = _Capped(inner, max_bytes)
    return io.BufferedReader(capped, buffer_size=65536), capped, raw


def _iter_lines(fh: Any, max_line: int, stats: ReadStats, label: str,
                capped: Optional["_Capped"] = None) -> Iterator[Tuple[int, str]]:
    lineno = 0
    while True:
        try:
            chunk = fh.readline(max_line + 1)
        except _READ_ERRORS as exc:
            stats.warn(f"{label}: read error after line {lineno}: {exc}")
            return
        if not chunk:
            return
        lineno += 1
        if len(chunk) > max_line and not chunk.endswith(b"\n"):
            try:
                while True:
                    rest = fh.readline(65536)
                    if not rest or rest.endswith(b"\n"):
                        break
            except _READ_ERRORS as exc:
                stats.warn(f"{label}: read error: {exc}")
                return
            stats.skipped_long += 1
            stats.warn(f"{label}:{lineno}: line longer than {max_line} bytes skipped")
            continue
        if capped is not None and not chunk.endswith(b"\n") and capped.hit_limit():
            stats.skipped_unparsed += 1  # partial last line cut by --max-file-bytes
            return
        stats.lines += 1
        text = chunk.decode("utf-8", "replace").rstrip("\r\n")
        if "\x00" in text:
            stats.skipped_unparsed += 1
            continue
        yield lineno, text


def _format_from_name(path: str) -> Optional[str]:
    """The format a file name clearly implies, or None when the name says nothing."""
    name = os.path.basename(path).lower()
    if name.endswith(".gz"):
        name = name[:-3]
    if name.endswith((".jsonl", ".ndjson")):
        return "jsonl"
    if name.endswith(".csv"):
        return "csv"
    if name.endswith(".json"):
        return "json"
    if "auth" in name or "secure" in name:
        return "auth"
    if "access" in name or "nginx" in name:
        return "nginx"
    if "syslog" in name or "messages" in name:
        return "syslog"
    return None


def guess_format(path: str) -> str:
    """Pick a format from the file name (and first byte for JSON)."""
    return _format_from_name(path) or "syslog"


# programs whose syslog lines belong to the auth log (sshd, sudo, su, account tools)
_AUTH_PROGRAMS = {"sshd", "sshd-session", "sshd-auth", "sudo", "su", "su-l", "adduser", "useradd", "usermod", "userdel", "groupadd", "groupmod", "gpasswd",
                  "passwd", "chpasswd", "chage", "login", "systemd-logind", "polkitd", "pkexec"}


def sniff_format(head: bytes) -> Optional[str]:
    """Guess the format from the first bytes of a log, or None when nothing fits.

    Used for stdin and for files whose name gives no hint, so that piped auth logs are not read as JSON.
    """
    text = head.decode("utf-8", "replace").lstrip("﻿ \t\r\n")
    if not text:
        return None
    if text.startswith("["):
        return "json"
    if text.startswith("{"):
        return "jsonl"
    lines = [l for l in text.splitlines() if l.strip()]
    if len(head) >= 4096 and len(lines) > 1:
        lines = lines[:-1]                          # the last line may be cut off
    lines = lines[:50]
    if not lines:
        return None
    nginx = sum(1 for l in lines if parse_nginx_line(l) is not None)
    sys_parsed = [p for p in (parse_syslog_line(l) for l in lines) if p is not None]
    need = (len(lines) + 1) // 2
    if nginx > len(sys_parsed) and nginx >= need:
        return "nginx"
    if len(sys_parsed) >= need:
        progs = {str(f.get("Program", "")).lower() for f, _ts in sys_parsed}
        return "auth" if progs & _AUTH_PROGRAMS else "syslog"
    first = lines[0]
    if first.count(",") >= 1 and len(lines) > 1 and all(l.count(",") == first.count(",") for l in lines[1:6]):
        return "csv"
    return None


def _json_kind(fh: Any) -> str:
    head = fh.peek(4096)[:4096] if hasattr(fh, "peek") else b""
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    return "json" if stripped.startswith(b"[") else "jsonl"


def read_events(path: str, fmt: str = "auto", *, stats: Optional[ReadStats] = None,
                max_file_bytes: int = DEFAULT_MAX_FILE_BYTES, max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
                year: Optional[int] = None, ts_field: Optional[str] = None,
                logsource: Optional[Dict[str, str]] = None) -> Iterator[Event]:
    """Stream :class:`Event` objects from one file (``-`` is stdin)."""
    stats = stats if stats is not None else ReadStats()
    if fmt not in FORMATS:
        raise LogInputError(f"unknown format '{fmt}'")
    auto = fmt == "auto"
    if auto:
        named = _format_from_name(path) if path != "-" else None
    try:
        fh, capped, raw = _open_binary(path, max_file_bytes)
    except OSError as exc:
        raise LogInputError(f"{path}: cannot open ({exc.strerror or exc})") from None
    if auto:
        sniffed = None
        if named is None:
            try:
                sniffed = sniff_format(fh.peek(65536)[:65536])
            except _READ_ERRORS:
                sniffed = None
        fmt = named or sniffed or ("jsonl" if path == "-" else "syslog")
    stats.files += 1
    events_before, lines_before = stats.events, stats.lines
    years = YearTracker(year)
    label = path
    source_tags = dict(FORMAT_LOGSOURCE.get(fmt, {}))
    if logsource:
        source_tags.update(logsource)
    try:
        if fmt in ("json", "jsonl"):
            try:
                kind = _json_kind(fh)
            except _READ_ERRORS as exc:
                stats.warn(f"{label}: read error: {exc}")
                return
            if kind == "json":
                yield from _read_json_array(fh, label, stats, max_file_bytes, years, ts_field, source_tags)
            else:
                yield from _read_jsonl(fh, label, stats, max_line_bytes, years, ts_field, source_tags, capped)
        elif fmt == "csv":
            yield from _read_csv(fh, label, stats, max_line_bytes, years, ts_field, source_tags, capped)
        else:
            parser = _TEXT_PARSERS[fmt]
            for lineno, text in _iter_lines(fh, max_line_bytes, stats, label, capped):
                if not text.strip():
                    continue
                parsed = parser(text, years)
                if parsed is None:
                    stats.skipped_unparsed += 1
                    continue
                fields, ts = parsed
                stats.events += 1
                yield Event(fields, ts, label, lineno, source_tags)
    finally:
        read_lines = stats.lines - lines_before
        if read_lines and stats.events == events_before:
            stats.warn(f"{label}: none of its {read_lines} line(s) could be read as '{fmt}'; "
                       f"pick the format with -f/--format")
        if capped.truncated:
            stats.truncated_files += 1
            stats.warn(f"{label}: stopped after {max_file_bytes} bytes (--max-file-bytes)")
        if path != "-":
            try:
                raw.close()
            except OSError:  # pragma: no cover
                pass


def _make_event(obj: Any, label: str, lineno: int, stats: ReadStats, years: YearTracker,
                ts_field: Optional[str], tags: Dict[str, str]) -> Optional[Event]:
    if not isinstance(obj, dict):
        stats.skipped_unparsed += 1
        return None
    stats.events += 1
    if not tags and not ts_field and "MESSAGE" in obj and "SYSLOG_IDENTIFIER" in obj:
        return _journal_event(obj, label, lineno, years)
    return Event(obj, event_timestamp(obj, ts_field, years), label, lineno, tags)


def _journal_event(obj: Dict[str, Any], label: str, lineno: int, years: YearTracker) -> Event:
    """One record of ``journalctl -o json``, with the same fields and logsource as a syslog or auth.log line."""
    msg = obj.get("MESSAGE")
    if isinstance(msg, list):                       # journald writes non-UTF-8 messages as a list of bytes
        try:
            msg = bytes(msg).decode("utf-8", "replace")
        except (TypeError, ValueError):
            msg = ""
    fields = dict(obj)
    fields["Program"] = str(obj.get("SYSLOG_IDENTIFIER"))
    fields["Message"] = str(msg or "")
    if obj.get("_HOSTNAME"):
        fields["Hostname"] = str(obj["_HOSTNAME"])
    pid = str(obj.get("_PID") or obj.get("SYSLOG_PID") or "")
    if pid.isdigit():
        fields["Pid"] = int(pid)
    ts = parse_timestamp(obj.get("__REALTIME_TIMESTAMP"), years)
    if ts is not None:
        fields["timestamp"] = format_ts(ts)
    auth = fields["Program"].lower() in _AUTH_PROGRAMS
    if auth:
        _apply_auth(fields)
    return Event(fields, ts, label, lineno, dict(FORMAT_LOGSOURCE["auth" if auth else "syslog"]))


def _read_jsonl(fh: Any, label: str, stats: ReadStats, max_line: int, years: YearTracker,
                ts_field: Optional[str], tags: Dict[str, str], capped: Optional[_Capped] = None) -> Iterator[Event]:
    for lineno, text in _iter_lines(fh, max_line, stats, label, capped):
        if not text.strip():
            continue
        try:
            obj = json.loads(text)
        except (ValueError, RecursionError):
            stats.skipped_unparsed += 1
            stats.warn(f"{label}:{lineno}: invalid JSON skipped")
            continue
        ev = _make_event(obj, label, lineno, stats, years, ts_field, tags)
        if ev is not None:
            yield ev


def _read_json_array(fh: Any, label: str, stats: ReadStats, max_bytes: int, years: YearTracker,
                     ts_field: Optional[str], tags: Dict[str, str]) -> Iterator[Event]:
    limit = min(max_bytes, DEFAULT_MAX_JSON_BYTES)
    try:
        data = fh.read(limit + 1)
    except _READ_ERRORS as exc:
        stats.warn(f"{label}: read error: {exc}")
        return
    if len(data) > limit:
        stats.warn(f"{label}: JSON array larger than {limit} bytes; use JSON Lines for big files")
        stats.truncated_files += 1
        return
    try:
        doc = json.loads(data.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        stats.skipped_unparsed += 1
        stats.warn(f"{label}: invalid JSON document")
        return
    if not isinstance(doc, list):
        stats.warn(f"{label}: expected a JSON array of objects")
        stats.skipped_unparsed += 1
        return
    stats.lines += 1
    for idx, obj in enumerate(doc, 1):
        ev = _make_event(obj, label, idx, stats, years, ts_field, tags)
        if ev is not None:
            yield ev


def _read_csv(fh: Any, label: str, stats: ReadStats, max_line: int, years: YearTracker,
              ts_field: Optional[str], tags: Dict[str, str], capped: Optional[_Capped] = None) -> Iterator[Event]:
    line_numbers: List[int] = []

    def lines() -> Iterator[str]:
        for lineno, text in _iter_lines(fh, max_line, stats, label, capped):
            line_numbers.append(lineno)
            if len(line_numbers) > 2:
                del line_numbers[0]
            yield text + "\n"

    old_limit = csv.field_size_limit()
    csv.field_size_limit(max(max_line, 1024))
    try:
        reader = csv.reader(lines())
        header: Optional[List[str]] = None
        while True:
            try:
                row = next(reader)
            except StopIteration:
                break
            except csv.Error as exc:
                stats.skipped_unparsed += 1
                stats.warn(f"{label}: CSV error: {exc}")
                continue
            if not row or all(not c.strip() for c in row):
                continue
            if header is None:
                header = []
                for idx, name in enumerate(row):
                    name = name.strip().lstrip("﻿") or f"column_{idx + 1}"
                    while name in header:
                        name += "_"
                    header.append(name)
                continue
            obj = {header[i]: row[i] for i in range(min(len(header), len(row)))}
            ev = _make_event(obj, label, line_numbers[-1] if line_numbers else 0, stats, years, ts_field, tags)
            if ev is not None:
                yield ev
    finally:
        csv.field_size_limit(old_limit)
