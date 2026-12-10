from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .configuration import CONFIG
from .knowledge_base import _AUTH_KEYS, _BROAD_GROUPS, _DISCLOSURE_RE, _KNOWN_SECTIONS, _LOCKOUT_MODULES, _MFA_MODULES, _SENSITIVE_ACTIONS, _STANDARD_AUTH_DIRS, _UNSAFE_DIRS
from .misc import _SECRET_KEY_RE, finding, mask_secret
from .path_helpers_root_aware import Install, as_int, host_scope, is_group_writable, is_world_readable, is_world_writable, listen_scope, mode_str, parse_x509_pem_or_der, read_text, tb

Findings = List[Dict[str, Any]]


def _conf_disp(inst: Install) -> str:
    return inst.disp(inst.conf_path) if inst.conf_path else "/etc/cockpit/cockpit.conf"


def check_conf_presence(inst: Install) -> Findings:
    ff: Findings = []
    if inst.conf is None and inst.present:
        ff.append(finding("OCK-001", file="/etc/cockpit/cockpit.conf",
                          evidence="file absent — vendor defaults apply"))
    return ff


def check_conf_hygiene(inst: Install) -> Findings:
    ff: Findings = []
    if inst.conf is None:
        return ff
    disp = _conf_disp(inst)
    for sec, key, ln in inst.conf.duplicates:
        ff.append(finding("OCK-015", file=disp, line=ln, evidence="[" + sec + "] " + key))
    known_lower = {k.lower(): k for k in _KNOWN_SECTIONS}
    for sec in inst.conf.order:
        sd = inst.conf.sections.get(sec, {})
        if sec in _KNOWN_SECTIONS:
            allowed = {k.lower() for k in _KNOWN_SECTIONS[sec]}
            for k in sd:
                if k.lower() not in allowed:
                    ff.append(finding("OCK-014", file=disp, line=inst.conf.lines.get((sec, k), 0),
                                      evidence="[" + sec + "] " + k + _suggest(k, _KNOWN_SECTIONS[sec])))
            continue
        if sec.lower() in known_lower:
            ff.append(finding("OCK-016", file=disp, line=inst.conf.section_lines.get(sec, 0),
                              evidence="[" + sec + "] — did you mean [" + known_lower[sec.lower()] + "]?"))
            continue
        if sd and all(k.lower() in _AUTH_KEYS for k in sd):
            continue  # auth scheme section e.g. [basic], [negotiate], [my-scheme]
        if not sd and sec.islower():
            continue
        ff.append(finding("OCK-016", file=disp, line=inst.conf.section_lines.get(sec, 0),
                          evidence="[" + sec + "]"))
    stray = inst.conf.sections.get("", {})
    for k in stray:
        ff.append(finding("OCK-014", file=disp, line=inst.conf.lines.get(("", k), 0),
                          evidence=k + " (outside any section)"))
    return ff


def _suggest(key: str, known: Set[str]) -> str:
    best, score = "", 0.0
    for k in known:
        a, b = key.lower(), k.lower()
        common = len(set(a) & set(b)) / max(len(set(a) | set(b)), 1)
        if a in b or b in a:
            common += 0.5
        if common > score:
            best, score = k, common
    return " — did you mean " + best + "?" if best and score >= 0.6 else ""


def check_unencrypted(inst: Install) -> Findings:
    ff: Findings = []
    v = inst.conf_get("WebService", "AllowUnencrypted")
    if tb(v):
        ln = inst.conf_line("WebService", "AllowUnencrypted")
        ff.append(finding("OCK-002", file=_conf_disp(inst), line=ln, evidence="AllowUnencrypted=" + str(v)))
        if inst.listeners and not inst.loopback_only():
            ff.append(finding("OCK-140", file=_conf_disp(inst), line=ln,
                              evidence="AllowUnencrypted=true + listener " + _listen_desc(inst.listeners[0])))
    return ff


def _listen_desc(l: Tuple[str, Optional[int], str, int]) -> str:
    h, p, _f, _ln = l
    if h.startswith("unix:"):
        return h
    hh = h if h else "*"
    if ":" in hh and not hh.startswith("["):
        hh = "[" + hh + "]"
    return hh + ":" + (str(p) if p is not None else "?")


def check_origins(inst: Install) -> Findings:
    ff: Findings = []
    v = inst.conf_get("WebService", "Origins")
    disp = _conf_disp(inst)
    if v is None:
        if inst.conf_get("WebService", "UrlRoot"):
            ff.append(finding("OCK-141", file=disp, line=inst.conf_line("WebService", "UrlRoot"),
                              evidence="UrlRoot=" + str(inst.conf_get("WebService", "UrlRoot")) + ", Origins unset"))
        return ff
    ln = inst.conf_line("WebService", "Origins")
    entries = [x for x in re.split(r"[\s,]+", v) if x]
    if len(entries) > 8:
        ff.append(finding("OCK-004", file=disp, line=ln, evidence=str(len(entries)) + " origins listed",
                          severity="medium"))
    for o in entries:
        if "*" in o or o.lower() in ("null", "all", "any"):
            ff.append(finding("OCK-004", file=disp, line=ln, evidence="Origins: " + o))
            continue
        m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://([^/:]+|\[[^\]]+\])(:\d+)?/?$", o)
        if not m:
            ff.append(finding("OCK-005", file=disp, line=ln, evidence="Origins: " + o))
            continue
        scheme, host = m.group(1).lower(), m.group(2)
        if scheme not in ("http", "https", "ws", "wss"):
            ff.append(finding("OCK-005", file=disp, line=ln, evidence="Origins: " + o + " (scheme " + scheme + ")"))
        elif scheme in ("http", "ws") and host_scope(host) != "loopback":
            ff.append(finding("OCK-003", file=disp, line=ln, evidence="Origins: " + o))
    return ff


def check_proxy_headers(inst: Install) -> Findings:
    ff: Findings = []
    disp = _conf_disp(inst)
    exposed = bool(inst.listeners) and not inst.loopback_only()
    ph = inst.conf_get("WebService", "ProtocolHeader")
    if ph and exposed:
        ff.append(finding("OCK-006", file=disp, line=inst.conf_line("WebService", "ProtocolHeader"),
                          evidence="ProtocolHeader=" + ph + " while listening on " +
                          ", ".join(_listen_desc(l) for l in inst.listeners)))
    fh = inst.conf_get("WebService", "ForwardedForHeader")
    if fh and exposed:
        ff.append(finding("OCK-007", file=disp, line=inst.conf_line("WebService", "ForwardedForHeader"),
                          evidence="ForwardedForHeader=" + fh))
    return ff


def check_login_to(inst: Install) -> Findings:
    ff: Findings = []
    if inst.conf is None and not inst.present:
        return ff
    disp = _conf_disp(inst)
    v = inst.conf_get("WebService", "LoginTo")
    login_to = tb(v)
    if login_to:
        ff.append(finding("OCK-008", file=disp, line=inst.conf_line("WebService", "LoginTo"),
                          evidence="LoginTo=" + str(v)))
    elif v is None:
        ff.append(finding("OCK-008", file=disp, severity="low",
                          title="LoginTo not explicitly disabled (enabled when cockpit-ssh is installed)",
                          evidence="LoginTo unset"))
    amh = inst.conf_get("WebService", "AllowMultiHost")
    if tb(amh):
        ff.append(finding("OCK-009", file=disp, line=inst.conf_line("WebService", "AllowMultiHost"),
                          evidence="AllowMultiHost=" + str(amh)))
    wbc = inst.conf_get("Session", "WarnBeforeConnecting")
    if wbc is not None and tb(wbc) is False and login_to is not False:
        ff.append(finding("OCK-026", file=disp, line=inst.conf_line("Session", "WarnBeforeConnecting"),
                          evidence="WarnBeforeConnecting=" + wbc))
    return ff


def parse_max_startups(v: str) -> Optional[Tuple[int, int, int]]:
    v = v.strip()
    if re.fullmatch(r"\d+", v):
        n = int(v)
        return n, 100, n
    m = re.fullmatch(r"(\d+):(\d+):(\d+)", v)
    if m:
        a, b, c = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if b > 100 or a > c:
            return None
        return a, b, c
    return None


def check_max_startups(inst: Install) -> Findings:
    ff: Findings = []
    if inst.conf is None:
        return ff
    disp = _conf_disp(inst)
    v = inst.conf_get("WebService", "MaxStartups")
    if v is None:
        ff.append(finding("OCK-010", file=disp, evidence="MaxStartups unset (default 10)"))
        return ff
    ln = inst.conf_line("WebService", "MaxStartups")
    parsed = parse_max_startups(v)
    if parsed is None:
        ff.append(finding("OCK-012", file=disp, line=ln, evidence="MaxStartups=" + v))
        return ff
    start, rate, full = parsed
    limit = int(CONFIG.get("max_startups_full", 30))
    if full > limit or start > 20:
        ff.append(finding("OCK-011", file=disp, line=ln,
                          evidence="MaxStartups=" + v + " (full=" + str(full) + " > " + str(limit) + ")"))
    elif rate == 0 and start == full and full > 10:
        ff.append(finding("OCK-011", file=disp, line=ln, severity="low",
                          evidence="MaxStartups=" + v + " (no random early drop)"))
    return ff


def check_login_title(inst: Install) -> Findings:
    ff: Findings = []
    v = inst.conf_get("WebService", "LoginTitle")
    if v and _DISCLOSURE_RE.search(v):
        ff.append(finding("OCK-013", file=_conf_disp(inst), line=inst.conf_line("WebService", "LoginTitle"),
                          evidence="LoginTitle=" + v))
    return ff


def check_client_cert(inst: Install) -> Findings:
    ff: Findings = []
    if inst.conf is None:
        return ff
    v = inst.conf_get("WebService", "ClientCertAuthentication")
    if not tb(v):
        ff.append(finding("OCK-017", file=_conf_disp(inst),
                          evidence="ClientCertAuthentication=" + (v if v is not None else "unset")))
    return ff


def check_conf_perms(inst: Install) -> Findings:
    ff: Findings = []
    if inst.conf_path is None or not CONFIG.get("check_perms", True):
        return ff
    disp = _conf_disp(inst)
    if is_world_writable(inst.conf_path):
        ff.append(finding("OCK-018", file=disp, evidence="mode " + mode_str(inst.conf_path)))
    elif is_group_writable(inst.conf_path):
        ff.append(finding("OCK-019", file=disp, evidence="mode " + mode_str(inst.conf_path)))
    return ff


def check_idle_timeout(inst: Install) -> Findings:
    ff: Findings = []
    if inst.conf is None:
        return ff
    disp = _conf_disp(inst)
    v = inst.conf_get("Session", "IdleTimeout")
    if v is None:
        ff.append(finding("OCK-022", file=disp, evidence="IdleTimeout unset"))
        return ff
    ln = inst.conf_line("Session", "IdleTimeout")
    n = as_int(v)
    if n is None:
        ff.append(finding("OCK-014", file=disp, line=ln, evidence="IdleTimeout=" + v + " (not an integer)",
                          title="IdleTimeout value is not numeric"))
    elif n <= 0:
        ff.append(finding("OCK-020", file=disp, line=ln, evidence="IdleTimeout=" + v))
    elif n > int(CONFIG.get("max_idle_minutes", 30)):
        ff.append(finding("OCK-021", file=disp, line=ln,
                          evidence="IdleTimeout=" + v + " min (policy ≤ " + str(CONFIG.get("max_idle_minutes")) + ")"))
    return ff


def check_banner(inst: Install) -> Findings:
    ff: Findings = []
    if inst.conf is None and not inst.present:
        return ff
    disp = _conf_disp(inst)
    v = inst.conf_get("Session", "Banner")
    if not v:
        ff.append(finding("OCK-023", file=disp, evidence="[Session] Banner unset"))
        return ff
    ln = inst.conf_line("Session", "Banner")
    bp = inst.ctx.real(v) if inst.conf_override is None else Path(v)
    if not bp.is_file():
        ff.append(finding("OCK-024", file=disp, line=ln, evidence="Banner=" + v))
        return ff
    txt, e = read_text(bp)
    if txt is None:
        ff.append(finding("OCK-150", file=v, evidence=str(e)))
        return ff
    if not txt.strip():
        ff.append(finding("OCK-024", file=v, evidence="banner file is empty",
                          title="Banner file is empty"))
        return ff
    m = _DISCLOSURE_RE.search(txt)
    if m:
        ff.append(finding("OCK-025", file=v, evidence="matched '" + m.group(0) + "'"))
    return ff


def check_auth_schemes(inst: Install) -> Findings:
    ff: Findings = []
    if inst.conf is None:
        return ff
    disp = _conf_disp(inst)
    strong = False
    basic_action = None
    for sec in inst.conf.order:
        sd = inst.conf.sections.get(sec, {})
        lsec = sec.lower()
        if sec in _KNOWN_SECTIONS and sec != "Ssh-Login":
            continue
        if lsec in ("negotiate", "gssapi") and (sd.get("action", "") or "").lower() != "none":
            strong = True
        if lsec == "basic":
            basic_action = (sd.get("action") or "").lower()
        cmd = sd.get("command")
        if not cmd:
            continue
        ln = inst.conf.lines.get((sec, "command"), 0)
        prog = cmd.split()[0]
        if not prog.startswith("/"):
            ff.append(finding("OCK-029", file=disp, line=ln, evidence="[" + sec + "] command=" + cmd))
            continue
        if any(prog.startswith(d) for d in _UNSAFE_DIRS):
            ff.append(finding("OCK-028", file=disp, line=ln, evidence="[" + sec + "] command=" + cmd))
            continue
        rp = inst.ctx.real(prog)
        if rp.exists() and (is_world_writable(rp) or is_group_writable(rp)):
            ff.append(finding("OCK-028", file=disp, line=ln,
                              evidence="[" + sec + "] command=" + prog + " mode " + mode_str(rp)))
            continue
        if not any(prog.startswith(d) for d in _STANDARD_AUTH_DIRS) or "cockpit" not in prog:
            ff.append(finding("OCK-027", file=disp, line=ln, evidence="[" + sec + "] command=" + cmd))
    if inst.conf_get("WebService", "ClientCertAuthentication") and tb(
            inst.conf_get("WebService", "ClientCertAuthentication")):
        strong = True
    if strong and basic_action is not None and basic_action != "none":
        ff.append(finding("OCK-032", file=disp, line=inst.conf.lines.get(("basic", "action"), 0),
                          evidence="[basic] action=" + basic_action))
    cu = inst.conf_get("Ssh-Login", "connectToUnknownHosts")
    if tb(cu):
        ff.append(finding("OCK-030", file=disp, line=inst.conf_line("Ssh-Login", "connectToUnknownHosts"),
                          evidence="connectToUnknownHosts=" + str(cu)))
    url = inst.conf_get("OAuth", "Url")
    if url and url.lower().startswith("http://") and host_scope(
            re.sub(r"^http://([^/:]+).*$", r"\1", url)) != "loopback":
        ff.append(finding("OCK-031", file=disp, line=inst.conf_line("OAuth", "Url"), evidence="Url=" + url))
    return ff


_PRIVKEY_RE = re.compile(rb"-----BEGIN ([A-Z ]*)PRIVATE KEY-----")


_GENERIC_CN = ("localhost", "localhost.localdomain", "127.0.0.1", "::1", "example.com", "cockpit")


def _cn(subject: str) -> str:
    m = re.search(r"CN=([^,]+)", subject or "")
    return m.group(1).strip() if m else ""


def cert_inventory(inst: Install) -> List[Dict[str, Any]]:
    inv: List[Dict[str, Any]] = []
    for c in inst.certs:
        try:
            raw = c.read_bytes()
        except OSError as e:
            inv.append({"path": c, "error": str(e)})
            continue
        km = _PRIVKEY_RE.search(raw)
        info = parse_x509_pem_or_der(raw)
        inv.append({"path": c, "info": info, "embedded_key": bool(km),
                    "encrypted": bool(km and (b"ENCRYPTED" in km.group(1) or b"Proc-Type: 4,ENCRYPTED" in raw)),
                    "error": ""})
    return inv


def check_tls(inst: Install) -> Findings:
    ff: Findings = []
    if not inst.present or inst.conf_override is not None:
        return ff
    ddisp = inst.ctx.display(inst.certs_dir)
    if inst.certs_dir.is_dir() and CONFIG.get("check_perms", True) and is_world_writable(inst.certs_dir):
        ff.append(finding("OCK-050", file=ddisp, evidence="mode " + mode_str(inst.certs_dir)))
    inv = cert_inventory(inst)
    usable = [x for x in inv if not x.get("error")]
    if not usable:
        ff.append(finding("OCK-040", file=ddisp, evidence="no .cert files"))
        return ff
    names = sorted(x["path"].name for x in usable)
    active_name = names[-1]
    now = datetime.now(timezone.utc)
    warn_days = int(CONFIG.get("cert_warn_days", 30))
    min_bits = int(CONFIG.get("min_rsa_bits", 2048))
    max_days = int(CONFIG.get("max_cert_days", 398))
    key_names = {k.name for k in inst.keys}
    for x in inv:
        p: Path = x["path"]
        disp = inst.ctx.display(p)
        if x.get("error"):
            ff.append(finding("OCK-150", file=disp, evidence=x["error"]))
            continue
        info = x["info"]
        is_active = p.name == active_name
        tag = " (active)" if is_active else ""
        if not info:
            ff.append(finding("OCK-057", file=disp))
        else:
            na, nb = info.get("not_after"), info.get("not_before")
            subj = info.get("subject", "")
            if is_active and (info.get("self_signed") or "self-signed" in p.name):
                ff.append(finding("OCK-041", file=disp, evidence="subject=" + subj + tag))
            if na is not None:
                days = (na - now).days
                if na < now:
                    ff.append(finding("OCK-042", file=disp, evidence="notAfter=" + na.strftime("%Y-%m-%d") + tag))
                elif days <= warn_days:
                    ff.append(finding("OCK-043", file=disp, evidence=str(days) + " days left" + tag))
                if nb is not None and (na - nb).days > max_days:
                    ff.append(finding("OCK-055", file=disp, evidence=str((na - nb).days) + " days validity"))
            if info.get("key_type") == "RSA" and int(info.get("key_bits", 0)) < min_bits:
                ff.append(finding("OCK-044", file=disp, evidence="RSA " + str(info.get("key_bits")) + " bits" + tag))
            sig = str(info.get("sig_alg", "")).lower()
            if "md5" in sig or "sha1" in sig:
                ff.append(finding("OCK-045", file=disp, evidence=str(info.get("sig_alg")) + tag))
            if info.get("key_oid") in ("1.2.840.10040.4.1",) or (
                    info.get("key_oid") and not info.get("key_type") and info.get("key_oid") != "1.3.101.112"):
                ff.append(finding("OCK-056", file=disp, evidence="key OID " + str(info.get("key_oid"))))
            cn = _cn(subj).lower()
            if cn in _GENERIC_CN and is_active:
                ff.append(finding("OCK-051", file=disp, evidence="CN=" + cn))
        stem = re.sub(r"\.(cert|crt)$", "", p.name)
        has_key = x["embedded_key"] or (stem + ".key") in key_names
        if not has_key:
            ff.append(finding("OCK-052", file=disp, evidence="no " + stem + ".key and no embedded key"))
        if x["encrypted"]:
            ff.append(finding("OCK-053", file=disp, evidence="embedded key is encrypted"))
        if CONFIG.get("check_perms", True):
            if is_world_writable(p):
                ff.append(finding("OCK-048", file=disp, evidence="mode " + mode_str(p)))
            if x["embedded_key"] and is_world_readable(p):
                ff.append(finding("OCK-049", file=disp, evidence="mode " + mode_str(p)))
    for k in inst.keys:
        disp = inst.ctx.display(k)
        try:
            raw = k.read_bytes()
        except OSError as e:
            ff.append(finding("OCK-150", file=disp, evidence=str(e)))
            continue
        if b"ENCRYPTED" in raw[:400]:
            ff.append(finding("OCK-053", file=disp, evidence="key is passphrase protected"))
        if CONFIG.get("check_perms", True):
            if is_world_readable(k):
                ff.append(finding("OCK-046", file=disp, evidence="mode " + mode_str(k)))
            if is_world_writable(k) or is_group_writable(k):
                ff.append(finding("OCK-047", file=disp, evidence="mode " + mode_str(k)))
    return ff


def check_socket(inst: Install) -> Findings:
    ff: Findings = []
    if not inst.present or inst.conf_override is not None:
        return ff
    allow_unenc = bool(tb(inst.conf_get("WebService", "AllowUnencrypted")))
    for l in inst.listeners:
        h, p, src, ln = l
        sc = listen_scope(h)
        if sc == "wildcard":
            ff.append(finding("OCK-060", file=src, line=ln, evidence="ListenStream " + _listen_desc(l)))
        elif sc == "public":
            ff.append(finding("OCK-061", file=src, line=ln, evidence="ListenStream " + _listen_desc(l)))
        if p in (80, 8080) or (p == 443 and sc != "loopback"):
            sev = "high" if (allow_unenc and p in (80, 8080)) else "low"
            ff.append(finding("OCK-062", file=src, line=ln, severity=sev, evidence="port " + str(p)))
    if len(inst.listeners) > 1:
        ff.append(finding("OCK-063", file=inst.listeners[-1][2],
                          evidence=", ".join(_listen_desc(l) for l in inst.listeners)))
    base = inst.admin_socket or inst.vendor_socket
    base_has = bool(base.values("Socket", "ListenStream")) if base else True
    for d in inst.socket_dropins:
        vals = d.values("Socket", "ListenStream")
        if vals and vals[0][0] != "" and base_has:
            ff.append(finding("OCK-064", file=d.display, line=vals[0][1],
                              evidence="first ListenStream=" + vals[0][0] + " (no reset line)"))
    if CONFIG.get("check_perms", True):
        for u in [x for x in (inst.admin_socket,) if x] + inst.socket_dropins:
            if is_world_writable(u.real) or is_group_writable(u.real):
                ff.append(finding("OCK-065", file=u.display, evidence="mode " + mode_str(u.real)))
    return ff


def check_firewalld(inst: Install) -> Findings:
    ff: Findings = []
    for p, txt in inst.zones:
        exposes = re.search(r"<service\s+name=[\"']cockpit[\"']", txt) or re.search(
            r"<port\s+[^>]*port=[\"']9090[\"']", txt)
        if not exposes:
            continue
        has_src = re.search(r"<source\s", txt) is not None
        zone = p.stem
        if zone in ("public", "external", "dmz") or not has_src:
            ln = 0
            for i, line in enumerate(txt.splitlines(), 1):
                if "cockpit" in line or "9090" in line:
                    ln = i
                    break
            ff.append(finding("OCK-066", file=inst.ctx.display(p), line=ln,
                              evidence="zone " + zone + (" (no <source> restriction)" if not has_src else "")))
    return ff


def check_service(inst: Install) -> Findings:
    ff: Findings = []
    exposed = bool(inst.listeners) and not inst.loopback_only()
    for u in inst.service_units:
        for s, k, v, ln in u.items:
            if k == "ExecStart" and v:
                if re.search(r"--local-session\b", v):
                    ff.append(finding("OCK-072", file=u.display, line=ln, evidence=v))
                if re.search(r"--no-tls\b|--for-tls-proxy\b", v) and exposed:
                    ff.append(finding("OCK-054", file=u.display, line=ln, evidence=v))
                am = re.search(r"(?:\s-a|--address)[=\s]+(\S+)", v)
                if am and host_scope(am.group(1)) in ("wildcard", "public"):
                    ff.append(finding("OCK-068", file=u.display, line=ln, evidence="--address " + am.group(1)))
            elif k == "User" and v.strip() in ("root", "0"):
                ff.append(finding("OCK-069", file=u.display, line=ln, evidence="User=" + v))
            elif k == "Environment":
                for m in re.finditer(r"\"?([A-Za-z_][A-Za-z0-9_]*)=([^\"\s]*)\"?", v):
                    name, val = m.group(1), m.group(2)
                    if name in ("G_MESSAGES_DEBUG", "COCKPIT_DEBUG", "G_DEBUG") and val:
                        ff.append(finding("OCK-071", file=u.display, line=ln, evidence=name + "=" + val))
                    elif _SECRET_KEY_RE.search(name) and val:
                        ff.append(finding("OCK-070", file=u.display, line=ln,
                                          evidence=name + "=" + mask_secret(val)))
        if CONFIG.get("check_perms", True) and (is_world_writable(u.real) or is_group_writable(u.real)):
            ff.append(finding("OCK-073", file=u.display, evidence="mode " + mode_str(u.real)))
    return ff


def check_pam(inst: Install) -> Findings:
    ff: Findings = []
    if not inst.present or inst.conf_override is not None:
        return ff
    disp = inst.ctx.display(inst.pam_path)
    if inst.pam is None:
        if not inst.pam_path.exists():
            ff.append(finding("OCK-080", file=disp, evidence="missing"))
        return ff
    if CONFIG.get("check_perms", True) and (is_world_writable(inst.pam_path) or is_group_writable(inst.pam_path)):
        ff.append(finding("OCK-090", file=disp, evidence="mode " + mode_str(inst.pam_path),
                          severity="critical" if is_world_writable(inst.pam_path) else "high"))
    own = inst.pam
    every = inst.all_pam_lines()
    mods_all = {pl.modname for pl in every}
    has_include = any(pl.control in ("include", "substack") or pl.ptype == "@include" for pl in own)
    auth_own = [pl for pl in own if pl.ptype == "auth"]
    for pl in own:
        if pl.ptype == "auth" and pl.modname == "pam_permit":
            ff.append(finding("OCK-081", file=disp, line=pl.line, evidence=pl.raw))
        if pl.ptype == "auth" and pl.modname == "pam_rootok" and "sufficient" in pl.control:
            ff.append(finding("OCK-087", file=disp, line=pl.line, evidence=pl.raw))
        if pl.ptype == "auth" and pl.modname == "pam_wheel" and "trust" in pl.args:
            ff.append(finding("OCK-087", file=disp, line=pl.line, evidence=pl.raw))
        if "debug" in pl.args:
            ff.append(finding("OCK-091", file=disp, line=pl.line, evidence=pl.raw))
        if pl.modname == "pam_exec":
            script = next((a for a in pl.args if a.startswith("/")), "")
            if script:
                rp = inst.ctx.real(script)
                if any(script.startswith(d) for d in _UNSAFE_DIRS) or (
                        rp.exists() and (is_world_writable(rp) or is_group_writable(rp))):
                    ff.append(finding("OCK-088", file=disp, line=pl.line, evidence=pl.raw))
    for pl in every:
        if pl.modname == "pam_unix" and "nullok" in pl.args:
            ff.append(finding("OCK-082", file=disp if pl in own else "(included stack)", line=pl.line if pl in own else 0,
                              evidence=pl.raw))
            break
    if not any(m in mods_all for m in _LOCKOUT_MODULES):
        ff.append(finding("OCK-083", file=disp, evidence="no " + "/".join(_LOCKOUT_MODULES[:2]) +
                          (" in stack or includes" if has_include else " in stack")))
    listfile = [pl for pl in own if pl.modname == "pam_listfile" and any(
        "disallowed-users" in a for a in pl.args)]
    if not listfile:
        ff.append(finding("OCK-084", file=disp, evidence="no pam_listfile … file=/etc/cockpit/disallowed-users"))
    else:
        pl = listfile[0]
        if "onerr=succeed" in pl.args and not inst.disallowed_path.exists():
            ff.append(finding("OCK-085", file=disp, line=pl.line, evidence=pl.raw))
    if not any(any(pl.modname.startswith(m) for m in _MFA_MODULES) for pl in every):
        ff.append(finding("OCK-086", file=disp, evidence="no MFA module (" + ", ".join(_MFA_MODULES[:3]) + "…)"))
    if "pam_nologin" not in mods_all:
        ff.append(finding("OCK-089", file=disp, evidence="pam_nologin absent"))
    strict = [pl for pl in auth_own if pl.control in ("required", "requisite", "include", "substack")
              or pl.control.startswith("[")]
    if auth_own and not strict and not has_include:
        ff.append(finding("OCK-092", file=disp, evidence=", ".join(pl.control + " " + pl.modname for pl in auth_own)))
    return ff


def check_disallowed(inst: Install) -> Findings:
    ff: Findings = []
    if not inst.present or inst.conf_override is not None:
        return ff
    disp = inst.ctx.display(inst.disallowed_path)
    if not inst.disallowed_path.exists():
        ff.append(finding("OCK-100", file=disp, evidence="missing"))
        ff.append(finding("OCK-101", file=disp, evidence="no deny list — root can log in"))
        return ff
    if inst.disallowed is not None and "root" not in inst.disallowed:
        ff.append(finding("OCK-101", file=disp,
                          evidence="entries: " + (", ".join(inst.disallowed[:6]) or "(empty)")))
    if CONFIG.get("check_perms", True) and (is_world_writable(inst.disallowed_path)
                                            or is_group_writable(inst.disallowed_path)):
        ff.append(finding("OCK-102", file=disp, evidence="mode " + mode_str(inst.disallowed_path)))
    return ff


def _js_blocks(text: str) -> List[Tuple[int, str]]:
    """Split a polkit .rules file into addRule()/addAdminRule() blocks with start line."""
    out: List[Tuple[int, str]] = []
    clean = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    clean = "\n".join(re.sub(r"(^|\s)//.*$", "", ln) for ln in clean.splitlines())
    for m in re.finditer(r"polkit\.add(Admin)?Rule\s*\(", clean):
        start = m.end()
        depth, i = 1, start
        while i < len(clean) and depth > 0:
            ch = clean[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            i += 1
        out.append((clean.count("\n", 0, m.start()) + 1, clean[m.start():i]))
    return out


def _mentions_sensitive(block: str) -> List[str]:
    hits = []
    for a in _SENSITIVE_ACTIONS:
        if a.lower() in block.lower():
            hits.append(a)
    return hits


def check_polkit(inst: Install) -> Findings:
    ff: Findings = []
    for p, txt in inst.polkit_rules:
        disp = inst.ctx.display(p)
        if CONFIG.get("check_perms", True) and (is_world_writable(p) or is_group_writable(p)):
            ff.append(finding("OCK-116", file=disp, evidence="mode " + mode_str(p)))
        for ln, blk in _js_blocks(txt):
            if "addAdminRule" in blk:
                continue
            grants_yes = "polkit.Result.YES" in blk
            auth_self = re.search(r"polkit\.Result\.AUTH_SELF", blk) is not None
            checks_action = re.search(r"action\.id|action\.lookup", blk) is not None
            checks_subject = re.search(r"subject\.(isInGroup|user)", blk) is not None
            checks_session = re.search(r"subject\.(active|local)", blk) is not None
            sens = _mentions_sensitive(blk)
            groups = re.findall(r"isInGroup\(\s*[\"']([^\"']+)[\"']", blk)
            if grants_yes:
                if not checks_action and not checks_subject:
                    ff.append(finding("OCK-110", file=disp, line=ln, evidence="return polkit.Result.YES (no conditions)"))
                elif not checks_action:
                    ff.append(finding("OCK-111", file=disp, line=ln,
                                      evidence="YES for " + (", ".join("group " + g for g in groups) or "subject.user")))
                elif sens and not checks_session:
                    ff.append(finding("OCK-113", file=disp, line=ln, evidence="YES for " + ", ".join(sens[:3])))
                for g in groups:
                    if g.lower() in _BROAD_GROUPS:
                        ff.append(finding("OCK-118", file=disp, line=ln, evidence="isInGroup(" + g + ")"))
            if auth_self and sens:
                ff.append(finding("OCK-112", file=disp, line=ln, evidence="AUTH_SELF for " + ", ".join(sens[:3])))
    for p, ini in inst.pkla:
        disp = inst.ctx.display(p)
        if CONFIG.get("check_perms", True) and (is_world_writable(p) or is_group_writable(p)):
            ff.append(finding("OCK-116", file=disp, evidence="mode " + mode_str(p)))
        for sec in ini.order:
            sd = ini.sections.get(sec, {})
            action = sd.get("Action", "")
            ident = sd.get("Identity", "")
            sens = _mentions_sensitive(action) or (["*"] if action.strip() in ("*", "org.*", "org.freedesktop.*") else [])
            if (sd.get("ResultAny", "") or "").strip().lower() == "yes":
                ff.append(finding("OCK-114", file=disp, line=ini.lines.get((sec, "ResultAny"), 0),
                                  evidence="[" + sec + "] Action=" + action))
            for k in ("ResultActive", "ResultInactive"):
                if (sd.get(k, "") or "").strip().lower() == "yes" and sens:
                    ff.append(finding("OCK-115", file=disp, line=ini.lines.get((sec, k), 0),
                                      evidence="[" + sec + "] " + k + "=yes Action=" + action))
            if re.search(r"unix-user:\*", ident):
                ff.append(finding("OCK-117", file=disp, line=ini.lines.get((sec, "Identity"), 0),
                                  evidence="Identity=" + ident))
            for g in re.findall(r"unix-group:([^;]+)", ident):
                if g.strip().lower() in _BROAD_GROUPS:
                    ff.append(finding("OCK-118", file=disp, line=ini.lines.get((sec, "Identity"), 0),
                                      evidence="Identity=" + ident))
    return ff


def check_sudo(inst: Install) -> Findings:
    ff: Findings = []
    for p, txt in inst.sudoers:
        disp = inst.ctx.display(p)
        if CONFIG.get("check_perms", True) and (is_world_writable(p) or is_group_writable(p)):
            ff.append(finding("OCK-121", file=disp, evidence="mode " + mode_str(p)))
        for i, raw in enumerate(txt.splitlines(), 1):
            s = raw.strip()
            if not s or s.startswith("#") and not s.startswith("#include"):
                continue
            if s.startswith("Defaults"):
                if re.search(r"!\s*authenticate\b", s):
                    ff.append(finding("OCK-122", file=disp, line=i, evidence=s))
                tm = re.search(r"timestamp_timeout\s*=\s*(-?\d+)", s)
                if tm and (int(tm.group(1)) < 0 or int(tm.group(1)) > 60):
                    ff.append(finding("OCK-123", file=disp, line=i, evidence=s))
                continue
            m = re.match(r"^(\S+)\s+([^=]+)=\s*(.*)$", s)
            if not m:
                continue
            who, rest = m.group(1), m.group(3)
            if who in ("Cmnd_Alias", "User_Alias", "Host_Alias", "Runas_Alias"):
                continue
            if who == "ALL":
                ff.append(finding("OCK-124", file=disp, line=i, evidence=s))
                continue
            if "NOPASSWD" in rest and re.search(r"(^|[\s:,])ALL\s*$", rest) and (
                    who.startswith("%") or who.lower() in ("admin", "cockpit")):
                ff.append(finding("OCK-120", file=disp, line=i, evidence=s))
    return ff


def check_machines(inst: Install) -> Findings:
    ff: Findings = []
    total = 0
    for p, txt in inst.machines:
        disp = inst.ctx.display(p)
        if CONFIG.get("check_perms", True) and (is_world_writable(p) or is_group_writable(p)):
            ff.append(finding("OCK-131", file=disp, evidence="mode " + mode_str(p)))
        try:
            data = json.loads(txt or "{}")
        except ValueError as e:
            ff.append(finding("OCK-132", file=disp, evidence=str(e)[:80]))
            continue
        if not isinstance(data, dict):
            ff.append(finding("OCK-132", file=disp, evidence="top level is not an object"))
            continue
        for host, spec in data.items():
            total += 1
            if isinstance(spec, dict) and str(spec.get("user", "")).strip() == "root":
                ff.append(finding("OCK-130", file=disp, evidence=host + " user=root"))
    if total:
        ff.append(finding("OCK-133", file="/etc/cockpit/machines.d", evidence=str(total) + " host(s)"))
    return ff


def check_stale(inst: Install) -> Findings:
    return [finding("OCK-142", file=inst.ctx.display(p), evidence=p.name) for p in inst.stale]


def check_read_errors(inst: Install) -> Findings:
    return [finding("OCK-150", file=d, evidence=e) for d, e in inst.read_errors]
