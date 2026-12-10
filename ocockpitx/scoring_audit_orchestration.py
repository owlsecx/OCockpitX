from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from . import __version__
from .ansi_colour_system import C
from .auditor_registry import CHECKS, install_summary
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .misc import finding
from .path_helpers_root_aware import Ctx, Install
from .ui_primitives import stamp

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"


_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}


def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)


def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}


def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out


def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))


def audit_install(inst: Install) -> Dict[str, Any]:
    t0 = time.time()
    ff: List[Dict[str, Any]] = []
    for name, fn in CHECKS:
        try:
            ff.extend(fn(inst))
        except Exception as e:  # defensive: one check must never kill the audit
            ff.append(finding("OCK-151", file=name, evidence=type(e).__name__ + ": " + str(e)))
    summary: Dict[str, Any] = {}
    try:
        summary = install_summary(inst)
    except Exception as e:
        ff.append(finding("OCK-151", file="summary", evidence=type(e).__name__ + ": " + str(e)))
    if not inst.present and inst.conf_override is None:
        ff.append(finding("OCK-153", file=str(inst.ctx.root)))
    else:
        ff.append(finding("OCK-152", file=str(inst.ctx.root) if inst.conf_override is None else str(inst.conf_override),
                          evidence=str(inst.files_seen) + " file(s) analysed"))
    ff = sort_findings(dedupe(ff))
    target = str(inst.conf_override) if inst.conf_override is not None else (
        "cockpit@" + str(inst.ctx.root))
    return {
        "target": target, "path": str(inst.ctx.root), "kind": "cockpit",
        "role": summary.get("role", "cockpit"), "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }


def run_audit(root: Optional[str] = None, conf: Optional[str] = None) -> Dict[str, Any]:
    reports: List[Dict[str, Any]] = []
    if conf:
        ctx = Ctx(root or "/")
        reports.append(audit_install(Install(ctx, Path(conf).expanduser().resolve()).load()))
    else:
        ctx = Ctx(root or "/")
        reports.append(audit_install(Install(ctx).load()))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OCockpitX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root), "reports": reports, "overall": compute_score(allf)}


def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out


def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
