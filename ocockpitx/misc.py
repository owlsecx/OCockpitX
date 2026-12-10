from __future__ import annotations

import re
from typing import Any, Dict, Optional

from .configuration import CONFIG
from .finding_model import RULES, _SEV_PENALTY

_SECRET_KEY_RE = re.compile(
    r"(PASS(WORD|WD)?|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTH[_-]?KEY|PWD|BEARER)", re.I)


_INLINE_SECRET_RE = re.compile(
    r"(?i)\b([A-Za-z0-9_.-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|credential|pwd|bearer)[A-Za-z0-9_.-]*)"
    r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)")


def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]


def mask_inline(text: Any) -> str:
    """Mask key=value secrets and PEM key blobs inside free text."""
    t = "" if text is None else str(text)
    if CONFIG.get("show_secrets") or not t:
        return t
    t = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)",
               "<private key, masked>", t, flags=re.S)
    return _INLINE_SECRET_RE.sub(lambda m: m.group(1) + m.group(2) + mask_secret(m.group(3).strip("\"'")), t)


def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "hygiene", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": mask_inline(detail or r["description"]),
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": mask_inline(evidence), "file": file, "line": int(line or 0),
    }
