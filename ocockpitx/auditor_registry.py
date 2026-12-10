from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .loading import _listen_desc, check_auth_schemes, check_banner, check_client_cert, check_conf_hygiene, check_conf_perms, check_conf_presence, check_disallowed, check_firewalld, check_idle_timeout, check_login_title, check_login_to, check_machines, check_max_startups, check_origins, check_pam, check_polkit, check_proxy_headers, check_read_errors, check_service, check_socket, check_stale, check_sudo, check_tls, check_unencrypted
from .path_helpers_root_aware import Install

CHECKS: List[Tuple[str, Any]] = [
    ("conf-presence", check_conf_presence),
    ("conf-hygiene", check_conf_hygiene),
    ("unencrypted", check_unencrypted),
    ("origins", check_origins),
    ("proxy-headers", check_proxy_headers),
    ("login-to", check_login_to),
    ("max-startups", check_max_startups),
    ("login-title", check_login_title),
    ("client-cert", check_client_cert),
    ("conf-perms", check_conf_perms),
    ("idle-timeout", check_idle_timeout),
    ("banner", check_banner),
    ("auth-schemes", check_auth_schemes),
    ("tls", check_tls),
    ("socket", check_socket),
    ("firewalld", check_firewalld),
    ("service", check_service),
    ("pam", check_pam),
    ("disallowed-users", check_disallowed),
    ("polkit", check_polkit),
    ("sudo", check_sudo),
    ("machines", check_machines),
    ("stale", check_stale),
    ("read-errors", check_read_errors),
]


def install_summary(inst: Install) -> Dict[str, Any]:
    def g(sec: str, key: str, dflt: str) -> str:
        v = inst.conf_get(sec, key)
        return v if v is not None else dflt
    return {
        "role": "Cockpit web console" if inst.present else "not detected",
        "cockpit.conf": "present" if inst.conf is not None else "absent",
        "AllowUnencrypted": g("WebService", "AllowUnencrypted", "unset (false)"),
        "Origins": g("WebService", "Origins", "unset"),
        "LoginTo": g("WebService", "LoginTo", "unset (default)"),
        "AllowMultiHost": g("WebService", "AllowMultiHost", "unset (false)"),
        "MaxStartups": g("WebService", "MaxStartups", "unset (10)"),
        "IdleTimeout": g("Session", "IdleTimeout", "unset (15)"),
        "Banner": g("Session", "Banner", "unset"),
        "listeners": ", ".join(_listen_desc(l) for l in inst.listeners) or "none",
        "certificates": str(len(inst.certs)) + " cert / " + str(len(inst.keys)) + " key",
        "pam": "present" if inst.pam is not None else "absent",
        "disallowed-users": (", ".join(inst.disallowed) or "(empty)") if inst.disallowed is not None else "absent",
        "polkit": str(len(inst.polkit_rules)) + " rules / " + str(len(inst.pkla)) + " pkla",
        "sudoers": str(len(inst.sudoers)) + " file(s)",
        "files read": str(inst.files_seen),
    }
