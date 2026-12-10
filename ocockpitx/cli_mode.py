from __future__ import annotations

from .ansi_colour_system import set_no_color

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__, __website__
from .configuration import CONFIG
from .finding_model import RULES, SEVERITIES, sev_at_least
from .hardened_templates import HARDENED_TEMPLATES, explain_rule, run_demo, template_text
from .rendering import EXPORTERS, _md_esc, render_result
from .scoring_audit_orchestration import filter_min, run_audit, worst_severity

_EPILOG = """examples:
  OCockpitX --scan                                   audit this host (read-only)
  OCockpitX --root /mnt/image                        audit an offline tree / image
  OCockpitX --conf ./cockpit.conf                    audit a single cockpit.conf
  OCockpitX --root /mnt/img --sarif -o ocockpitx.sarif --min-severity medium --fail-on high
  OCockpitX --scan --md -o report.md
  OCockpitX --list-rules --format csv
  OCockpitX --explain OCK-002
  OCockpitX --template conf > cockpit.conf
  OCockpitX --demo                                   self-test (exit 3 if a detection is missed)
exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0


def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cwe"], r["mitre"],
                        r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(12) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    L.append("")
    L.append(str(len(rules)) + " rules")
    return "\n".join(L)


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OCockpitX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OCockpitX — offline, read-only Cockpit web console configuration auditor")
    parser.add_argument("-r", "--root", metavar="DIR", help="filesystem root to audit (offline image); default /")
    parser.add_argument("--scan", action="store_true", help="audit the Cockpit configuration (under --root or /)")
    parser.add_argument("--conf", metavar="FILE", help="audit a single cockpit.conf file")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--txt", action="store_true", help="shortcut for --format txt")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file permission checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OCK-002)")
    parser.add_argument("--template", nargs="?", const="all",
                        choices=["all"] + list(HARDENED_TEMPLATES),
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OCockpitX {__version__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt_flag = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
                "csv" if args.csv else "txt" if args.txt else args.format)
    fmt = fmt_flag or "txt"

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print("[ERROR] unknown rule: " + args.explain, file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=True)

    if args.root and not Path(args.root).expanduser().is_dir():
        print("[ERROR] --root is not a directory: " + args.root, file=sys.stderr)
        return 1
    if args.conf and not Path(args.conf).expanduser().is_file():
        print("[ERROR] --conf file not found: " + args.conf, file=sys.stderr)
        return 1
    try:
        result = run_audit(args.root, args.conf)
    except KeyboardInterrupt:
        return 1
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)
    if fmt_flag or args.output:
        fn, _ext = EXPORTERS[fmt]
        rc = _emit(fn(shown).rstrip("\n"), args.output)
        if rc:
            return rc
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none" and sev_at_least(worst_severity(result), fail_on):
        print("[!] fail-on " + fail_on + ": worst finding is " + worst_severity(result), file=sys.stderr)
        return 2
    return 0
