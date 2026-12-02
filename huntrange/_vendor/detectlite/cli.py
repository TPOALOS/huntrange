"""Command-line interface.

Exit codes (all commands):

* ``0`` - clean (no alerts / no findings / all tests passed)
* ``1`` - findings (alerts, lint errors or warnings, failing rule tests)
* ``2`` - usage or input error (bad arguments, unreadable or invalid rules or logs)
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import sys
import tempfile
from typing import Dict, List, Optional, Sequence

from . import __version__
from .engine import Engine, with_dependencies
from .events import FORMATS, LogInputError, ReadStats, iter_log_files, read_events
from .explain import (coverage, explain_rule, find_rule, render_coverage_markdown, render_coverage_text)
from .lint import lint_paths
from .output import build_summary, render_json, render_sarif, render_text, sanitize
from .rules import LEVELS, Rule, bundled_rules_dir, display_path, level_rank, load_rules
from .ruletests import run_rule_tests

__all__ = ["main", "build_parser", "EXIT_CLEAN", "EXIT_FINDINGS", "EXIT_ERROR"]

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


class UsageError(Exception):
    """Bad command-line input (exit code 2)."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> "None":  # type: ignore[override]
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(EXIT_ERROR)


def _kv_list(values: Optional[List[str]], option: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for item in values or []:
        for part in item.split(","):
            key, eq, val = part.partition("=")
            if not eq or not key.strip() or not val.strip():
                raise UsageError(f"{option} expects key=value, got {part!r}")
            out[key.strip()] = val.strip()
    return out


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from None
    if value < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="detectlite",
        description="Run Sigma-style detection rules over local logs and report ATT&CK-mapped alerts. "
                    "Read-only: never executes anything, never uses the network.",
        epilog="Exit codes: 0 clean, 1 findings, 2 usage/input error.",
    )
    parser.add_argument("--version", action="version", version=f"detectlite {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND", parser_class=_Parser)

    def rules_opt(p: argparse.ArgumentParser) -> None:
        p.add_argument("-r", "--rules", action="append", metavar="PATH",
                       help="rule file or directory (repeatable; default: the bundled starter rules)")

    def output_opt(p: argparse.ArgumentParser) -> None:
        p.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE (atomically) instead of stdout")

    def filters(p: argparse.ArgumentParser) -> None:
        p.add_argument("--min-level", choices=LEVELS, help="only rules at or above this level")
        p.add_argument("--tag", action="append", metavar="GLOB",
                       help="only rules with a tag matching GLOB, e.g. attack.t1110* (repeatable: any)")
        p.add_argument("--logsource", action="append", metavar="KEY=VALUE",
                       help="only rules whose logsource has KEY=VALUE, e.g. service=auth (repeatable: all)")

    run = sub.add_parser("run", help="run rules over log files")
    rules_opt(run)
    run.add_argument("logs", nargs="+", metavar="LOG", help="log files or directories ('-' for stdin); .gz is read transparently")
    run.add_argument("-f", "--format", choices=FORMATS, default="auto",
                     help="input format (default: auto, from file name/content)")
    filters(run)
    fmt = run.add_mutually_exclusive_group()
    fmt.add_argument("--text", dest="out_format", action="store_const", const="text", help="human-readable output (default)")
    fmt.add_argument("--json", dest="out_format", action="store_const", const="json", help="JSON output")
    fmt.add_argument("--sarif", dest="out_format", action="store_const", const="sarif", help="SARIF 2.1.0 output")
    run.add_argument("--max-alerts", type=_positive_int, metavar="N", help="stop after N alerts")
    run.add_argument("--year", type=int, metavar="YYYY", help="year for syslog timestamps without one (default: current year)")
    run.add_argument("--timestamp-field", metavar="FIELD", help="field holding the event time in JSON/CSV input")
    run.add_argument("--event-logsource", action="append", metavar="KEY=VALUE",
                     help="tag JSON/CSV events with a logsource, e.g. product=linux,category=process_creation")
    run.add_argument("--max-file-bytes", type=_positive_int, default=256 * 1024 * 1024, metavar="N",
                     help="stop reading a file after N bytes, decompressed (default 256 MiB)")
    run.add_argument("--max-line-bytes", type=_positive_int, default=64 * 1024, metavar="N",
                     help="skip lines longer than N bytes (default 64 KiB)")
    run.add_argument("--skip-invalid-rules", action="store_true", help="warn about invalid rules instead of failing")
    output_opt(run)
    run.set_defaults(out_format="text")

    val = sub.add_parser("validate", help="lint rules")
    val.add_argument("paths", nargs="*", metavar="PATH", help="rule files/directories (default: bundled rules)")
    val.add_argument("--json", action="store_true", help="JSON output")
    val.add_argument("-v", "--verbose", action="store_true", help="also show info-level hints")
    output_opt(val)

    lst = sub.add_parser("list", help="list rules with level and tags")
    rules_opt(lst)
    filters(lst)
    lst.add_argument("--json", action="store_true", help="JSON output")
    output_opt(lst)

    exp = sub.add_parser("explain", help="explain what a rule detects")
    exp.add_argument("rule", metavar="RULE", help="rule id, name, title (or unique part of it) or file path")
    rules_opt(exp)
    exp.add_argument("--json", action="store_true", help="JSON output")
    output_opt(exp)

    cov = sub.add_parser("attack-coverage", help="summarise ATT&CK tactics/techniques covered by rules")
    rules_opt(cov)
    cfmt = cov.add_mutually_exclusive_group()
    cfmt.add_argument("--json", action="store_true", help="JSON output")
    cfmt.add_argument("--markdown", action="store_true", help="Markdown table")
    output_opt(cov)

    tst = sub.add_parser("test", help="run the rules' embedded tests: examples")
    tst.add_argument("paths", nargs="*", metavar="PATH", help="rule files/directories (default: bundled rules)")
    tst.add_argument("--json", action="store_true", help="JSON output")
    tst.add_argument("--require-tests", action="store_true", help="fail when a rule has no tests")
    tst.add_argument("-v", "--verbose", action="store_true", help="show passing examples too")
    output_opt(tst)
    return parser


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _write(text: str, path: Optional[str]) -> None:
    if not path:
        sys.stdout.write(text)
        sys.stdout.flush()
        return
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".detectlite-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _err(msg: str) -> None:
    sys.stderr.write(f"detectlite: {sanitize(msg, 2000)}\n")


def _load(paths: Optional[Sequence[str]], strict: bool = True) -> List[Rule]:
    rule_paths = list(paths) if paths else [bundled_rules_dir()]
    rules, problems = load_rules(rule_paths)
    fatal = [p for p in problems if "skipped symlink" not in p.message]
    for p in problems:
        _err(("warning: " if (p not in fatal or not strict) else "") + str(p))
    if fatal and strict:
        raise UsageError(f"{len(fatal)} rule problem(s); fix them or use --skip-invalid-rules (see 'detectlite validate')")
    if not rules:
        raise UsageError("no usable rules found")
    return rules


def _filter_rules(rules: List[Rule], args: argparse.Namespace) -> List[Rule]:
    out = list(rules)
    if getattr(args, "min_level", None):
        floor = level_rank(args.min_level)
        out = [r for r in out if r.level_rank >= floor]
    if getattr(args, "tag", None):
        pats = [t.lower() for t in args.tag]
        out = [r for r in out if any(fnmatch.fnmatchcase(tag.lower(), p) for tag in r.tags for p in pats)]
    if getattr(args, "logsource", None):
        want = {k.lower(): v.lower() for k, v in _kv_list(args.logsource, "--logsource").items()}
        out = [r for r in out if all(str(r.logsource.get(k, "")).lower() == v for k, v in want.items())]
    return out


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def cmd_run(args: argparse.Namespace) -> int:
    rules = _load(args.rules, strict=not args.skip_invalid_rules)
    selected = _filter_rules(rules, args)
    if not selected:
        raise UsageError("no rules left after filtering")
    engine = Engine(with_dependencies(selected, rules), visible={r.key for r in selected})
    event_tags = _kv_list(args.event_logsource, "--event-logsource")
    stats = ReadStats()
    files = iter_log_files(args.logs, stats)
    if not files:
        raise UsageError("no log files found")
    alerts = []
    truncated = False
    for path in files:
        events = read_events(path, args.format, stats=stats, max_file_bytes=args.max_file_bytes,
                             max_line_bytes=args.max_line_bytes, year=args.year,
                             ts_field=args.timestamp_field, logsource=event_tags or None)
        try:
            for alert in engine.run(events):
                alerts.append(alert)
                if args.max_alerts and len(alerts) >= args.max_alerts:
                    truncated = True
                    break
        finally:
            events.close()
        if truncated:
            break
    if engine.groups_evicted:
        stats.warn(f"{engine.groups_evicted} aggregation/sequence group(s) evicted (memory cap)")
    summary = build_summary(alerts, stats.as_dict(), len(selected), truncated)
    if args.out_format == "json":
        text = render_json(alerts, summary, stats.warnings)
    elif args.out_format == "sarif":
        text = render_sarif(alerts, selected)
    else:
        text = render_text(alerts, summary, stats.warnings)
    _write(text, args.output)
    return EXIT_FINDINGS if alerts else EXIT_CLEAN


def cmd_validate(args: argparse.Namespace) -> int:
    paths = args.paths or [bundled_rules_dir()]
    messages, rules = lint_paths(paths)
    shown = [m for m in messages if args.verbose or m.severity != "info"]
    counts = {s: sum(1 for m in messages if m.severity == s) for s in ("error", "warning", "info")}
    if args.json:
        text = json.dumps({"rules": len(rules), "counts": counts, "messages": [m.as_dict() for m in shown]},
                          indent=2, sort_keys=True) + "\n"
    else:
        lines = []
        for m in shown:
            where = f"{m.path}:{m.line}" if m.line else m.path
            lines.append(f"{m.severity.upper():7} {m.code} {sanitize(where, 300)} [{sanitize(m.rule, 120)}] {sanitize(m.message, 500)}")
        lines.append(f"{len(rules)} rule(s) loaded: {counts['error']} error(s), {counts['warning']} warning(s), "
                     f"{counts['info']} hint(s){'' if args.verbose else ' (use -v to show hints)'}")
        text = "\n".join(lines) + "\n"
    _write(text, args.output)
    return EXIT_FINDINGS if counts["error"] or counts["warning"] else EXIT_CLEAN


def cmd_list(args: argparse.Namespace) -> int:
    rules = _filter_rules(_load(args.rules), args)
    if args.json:
        text = json.dumps([{
            "id": r.key, "title": r.title, "level": r.level, "status": r.status, "kind": r.kind,
            "tags": r.tags, "techniques": r.attack.techniques, "logsource": r.logsource,
            "generate": r.generate, "path": display_path(r.path),
        } for r in rules], indent=2, sort_keys=True) + "\n"
    else:
        lines = []
        for r in sorted(rules, key=lambda x: (-x.level_rank, x.title.lower())):
            techs = ",".join(r.attack.techniques) or "-"
            lines.append(f"{r.level:<13} {r.kind:<11} {sanitize(r.title, 70):<70} {techs}")
        lines.append(f"{len(rules)} rule(s)")
        text = "\n".join(lines) + "\n"
    _write(text, args.output)
    return EXIT_CLEAN


def cmd_explain(args: argparse.Namespace) -> int:
    rules = _load(args.rules)
    rule = find_rule(rules, args.rule)
    if rule is None:
        raise UsageError(f"no single rule matches {args.rule!r} (try 'detectlite list')")
    if args.json:
        text = json.dumps({
            "id": rule.key, "title": rule.title, "level": rule.level, "status": rule.status, "kind": rule.kind,
            "description": rule.description, "logsource": rule.logsource,
            "selections": {n: s.describe() for n, s in rule.selections.items()},
            "conditions": [c.source for c in rule.conditions],
            "attack": {"techniques": rule.attack.techniques, "tactics": rule.attack.tactics},
            "falsepositives": rule.falsepositives, "references": rule.references,
        }, indent=2, sort_keys=True) + "\n"
    else:
        text = explain_rule(rule, rules)
    _write(text, args.output)
    return EXIT_CLEAN


def cmd_coverage(args: argparse.Namespace) -> int:
    rules = [r for r in _load(args.rules) if r.generate]
    cov = coverage(rules)
    if args.json:
        text = json.dumps(cov, indent=2, sort_keys=True) + "\n"
    elif args.markdown:
        text = render_coverage_markdown(cov)
    else:
        text = render_coverage_text(cov)
    _write(text, args.output)
    return EXIT_CLEAN


def cmd_test(args: argparse.Namespace) -> int:
    rules = _load(args.paths or None)
    results = run_rule_tests(rules)
    untested = sorted(r.key for r in rules if not r.tests)
    failed = [r for r in results if not r.passed]
    if args.json:
        text = json.dumps({"results": [r.as_dict() for r in results], "untested_rules": untested,
                           "passed": len(results) - len(failed), "failed": len(failed)},
                          indent=2, sort_keys=True) + "\n"
    else:
        lines = []
        for r in results:
            if r.passed and not args.verbose:
                continue
            status = "PASS" if r.passed else "FAIL"
            lines.append(f"{status} {sanitize(r.title, 80)} [{r.kind} #{r.index}] {r.message}  ({sanitize(display_path(r.path), 200)})")
        if untested:
            lines.append(f"{len(untested)} rule(s) without tests: " + ", ".join(sanitize(u, 80) for u in untested))
        tested = len({r.rule for r in results})
        lines.append(f"{len(results) - len(failed)} passed, {len(failed)} failed ({len(results)} examples in {tested} rules)")
        text = "\n".join(lines) + "\n"
    _write(text, args.output)
    if failed or (args.require_tests and untested):
        return EXIT_FINDINGS
    return EXIT_CLEAN


_COMMANDS = {
    "run": cmd_run,
    "validate": cmd_validate,
    "list": cmd_list,
    "explain": cmd_explain,
    "attack-coverage": cmd_coverage,
    "test": cmd_test,
}


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Entry point; returns the process exit code."""
    try:
        sys.stdout.reconfigure(errors="replace")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):  # pragma: no cover - non-standard streams
        pass
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_ERROR
    if not args.command:
        parser.print_help(sys.stderr)
        return EXIT_ERROR
    try:
        return _COMMANDS[args.command](args)
    except (UsageError, LogInputError) as exc:
        _err(str(exc))
        return EXIT_ERROR
    except OSError as exc:
        _err(f"I/O error: {exc}")
        return EXIT_ERROR
    except KeyboardInterrupt:  # pragma: no cover - interactive
        _err("interrupted")
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
