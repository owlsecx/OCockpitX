from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

from . import __author__, __version__, __website__
from .ansi_colour_system import C, color
from .configuration import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .finding_model import CATEGORIES, RULES, SEVERITIES, _SEV_COLOR, _SEV_PENALTY, sev_at_least, sev_label
from .hardened_templates import HARDENED_TEMPLATES, explain_rule, run_demo, template_text
from .path_helpers_root_aware import as_int
from .rendering import render_findings, render_result, top_actions
from .save_clipboard import _safe_name, offer_export, offer_save
from .scoring_audit_orchestration import filter_min, run_audit, worst_severity
from .ui_primitives import ask, err, hint, info, ok, print_header, section, spinner_run, table, warn, wrap_print

_LAST_RESULT: Dict[str, Any] = {}


def _show_result(res: Dict[str, Any], label: str) -> None:
    global _LAST_RESULT
    _LAST_RESULT = res
    shown = filter_min(res, CONFIG.get("min_severity", "info"))
    render_result(shown)
    acts = top_actions(res)
    if acts:
        section("Top remediation actions")
        for f in acts:
            print("  │ " + sev_label(f["severity"]) + " " + color(f["rule"], C.DIM) + "  " + f["title"])
            wrap_print("→ " + f["fix"], indent=8, clr=C.GREEN)
    fo = CONFIG.get("fail_on", "none")
    if fo != "none" and sev_at_least(worst_severity(res), fo):
        warn("Policy gate: findings at or above '" + fo + "' present.")
    offer_export(res, label)


def _ask_path(prompt: str, must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not p.exists():
        err("Not found: " + str(p))
        return None
    return p


def module_scan_local() -> None:
    print_header("Audit this host (read-only)")
    root = CONFIG.get("root", "/") or "/"
    info("Reading Cockpit configuration under " + root + " — nothing is executed or modified.")
    res = spinner_run(lambda: run_audit(root), "auditing")
    _show_result(res, "host")


def module_audit_root() -> None:
    print_header("Audit offline root / image")
    hint("Example: /mnt/image  (the directory that contains etc/cockpit)")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    res = spinner_run(lambda: run_audit(str(p)), "auditing")
    _show_result(res, _safe_name(str(p)))


def module_audit_conf() -> None:
    print_header("Audit a single cockpit.conf")
    p = _ask_path("Path to cockpit.conf")
    if not p or not p.is_file():
        return
    res = spinner_run(lambda: run_audit(None, str(p)), "auditing")
    _show_result(res, _safe_name(str(p)))


def module_category_view() -> None:
    print_header("Category view")
    if not _LAST_RESULT:
        warn("Run an audit first.")
        return
    cats = list(CATEGORIES)
    for i, c in enumerate(cats, 1):
        n = sum(1 for r in _LAST_RESULT["reports"] for f in r["findings"] if f["category"] == c)
        print("  " + color("[" + str(i).rjust(2) + "]", C.GREEN) + "  " + CATEGORIES[c].ljust(40) +
              color(str(n) + " finding(s)", C.DIM))
    ch = ask("Category number")
    try:
        cat = cats[int(ch) - 1]
    except (ValueError, IndexError):
        err("Invalid choice.")
        return
    for r in _LAST_RESULT["reports"]:
        print_header(r["target"] + " — " + CATEGORIES[cat])
        render_findings(r, verbose=True, categories=[cat])


def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    keys = list(HARDENED_TEMPLATES)
    for i, k in enumerate(keys, 1):
        print("  " + color("[" + str(i) + "]", C.GREEN) + "  " + k.ljust(12) +
              color(HARDENED_TEMPLATES[k][0], C.DIM))
    print("  " + color("[A]", C.GREEN) + "  all")
    ch = ask("Template", "A").upper()
    if ch == "A":
        name, text = "ocockpitx-hardened-all.txt", template_text("all")
    else:
        try:
            k = keys[int(ch) - 1]
        except (ValueError, IndexError):
            err("Invalid choice.")
            return
        name, text = "ocockpitx-" + k + ".txt", template_text(k)
    print()
    print(color(text, C.WHITE))
    offer_save(text, name)


def module_rules() -> None:
    print_header("Rule catalogue (" + str(len(RULES)) + " rules)")
    rows = []
    for rid in sorted(RULES):
        r = RULES[rid]
        rows.append([rid, color(r["severity"], _SEV_COLOR.get(r["severity"], C.WHITE)), r["category"],
                     r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Sev", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=54)


def module_explain() -> None:
    print_header("Explain rule")
    rid = ask("Rule ID (e.g. OCK-002 or 2)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule.")
        return
    print(color(txt, C.WHITE))


def module_demo() -> None:
    rc = run_demo(verbose=True)
    if rc == 0:
        ok("Demo finished.")
    else:
        err("Demo detected problems (exit code 3 in CLI mode).")


_SETTING_HELP: Dict[str, str] = {
    "min_severity": "hide findings below: " + "/".join(SEVERITIES),
    "fail_on": "policy gate: none/" + "/".join(SEVERITIES[:5]),
    "max_files": "cap on .pkla files scanned",
    "check_perms": "evaluate file permissions",
    "check_polkit": "audit polkit rules / pkla",
    "check_sudo": "audit sudoers escalation path",
    "check_firewalld": "audit firewalld zones",
    "cert_warn_days": "days before expiry to warn",
    "min_rsa_bits": "minimum RSA key size",
    "max_cert_days": "maximum certificate validity (days)",
    "max_idle_minutes": "maximum IdleTimeout (minutes)",
    "max_startups_full": "maximum MaxStartups 'full' value",
    "show_secrets": "show secrets unmasked (not recommended)",
    "save_dir": "default report directory",
    "root": "default root for 'Audit this host'",
}


def module_settings() -> None:
    while True:
        print_header("Settings  (" + str(_CONFIG_FILE) + ")")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print("  " + color("[" + str(i).rjust(2) + "]", C.GREEN) + "  " + k.ljust(20) +
                  color(str(CONFIG.get(k)).ljust(22), C.CYAN) + color(_SETTING_HELP.get(k, ""), C.DIM))
        print("  " + color("[ S]", C.YELLOW) + "  save   " + color("[ R]", C.YELLOW) + "  reset defaults   " +
              color("[ B]", C.YELLOW) + "  back")
        ch = ask("Choose", "B").upper()
        if ch == "B":
            return
        if ch == "S":
            if save_config(CONFIG):
                ok("Saved → " + str(_CONFIG_FILE))
            continue
        if ch == "R":
            CONFIG.clear()
            CONFIG.update(_DEFAULT_CONFIG)
            ok("Defaults restored (not yet saved).")
            continue
        try:
            k = keys[int(ch) - 1]
        except (ValueError, IndexError):
            err("Invalid choice.")
            continue
        cur = CONFIG.get(k)
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            ok(k + " = " + str(CONFIG[k]))
            continue
        v = ask("New value for " + k, str(cur))
        if isinstance(cur, int):
            n = as_int(v)
            if n is None or n < 0:
                err("Expected a non-negative integer.")
                continue
            CONFIG[k] = n
        else:
            if k == "min_severity" and v not in SEVERITIES:
                err("Expected one of " + ", ".join(SEVERITIES))
                continue
            if k == "fail_on" and v not in ["none"] + SEVERITIES[:5]:
                err("Expected none or a severity.")
                continue
            CONFIG[k] = v
        ok(k + " = " + str(CONFIG[k]))


def module_about() -> None:
    print_header("About OCockpitX")
    print("  " + color("OCockpitX", C.CYAN + C.BOLD) + " " + __version__ +
          " — Cockpit web console configuration auditor")
    print("  Author  : " + __author__ + "    Website : " + __website__)
    print("  Rules   : " + str(len(RULES)) + "    Categories : " + str(len(CATEGORIES)))
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print("  │ repeated findings of the same rule decay (p / n); any critical caps the grade at E")
    print()
    hint("Offline by design: files are only read — never modified, no commands, no network connections.")
    hint("Covers cockpit.conf, ws-certs.d, cockpit.socket/service drop-ins, PAM, disallowed-users,")
    hint("polkit rules / pkla, sudoers, machines.d and firewalld zones.")
    hint("Secrets are masked in every output unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
