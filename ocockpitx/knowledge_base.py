from __future__ import annotations

import re
from typing import Dict, Set

_KNOWN_SECTIONS: Dict[str, Set[str]] = {
    "WebService": {"Origins", "ProtocolHeader", "ForwardedForHeader", "LoginTitle", "LoginTo",
                   "RequireHost", "AllowMultiHost", "AllowUnencrypted", "MaxStartups", "UrlRoot",
                   "ClientCertAuthentication", "Shell"},
    "Session":    {"Banner", "IdleTimeout", "WarnBeforeConnecting"},
    "Log":        {"Fatal"},
    "Ssh-Login":  {"command", "host", "connectToUnknownHosts", "timeout", "response-timeout",
                   "action"},
    "OAuth":      {"Url", "ErrorParam", "TokenParam"},
}


_AUTH_KEYS: Set[str] = {"action", "command", "timeout", "response-timeout", "max-auth-tries"}


_STANDARD_AUTH_DIRS = ("/usr/libexec/", "/usr/lib/cockpit/", "/usr/lib/x86_64-linux-gnu/cockpit/",
                       "/usr/lib64/cockpit/", "/usr/bin/", "/usr/sbin/")


_UNSAFE_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/run/user/", "/root/")


_SENSITIVE_ACTIONS = ("org.freedesktop.systemd1", "org.freedesktop.packagekit", "org.freedesktop.accounts",
                      "org.freedesktop.NetworkManager", "org.freedesktop.udisks2", "org.freedesktop.login1",
                      "org.freedesktop.realmd", "org.freedesktop.timedate1", "org.freedesktop.hostname1",
                      "org.libvirt", "org.cockpit-project", "org.freedesktop.machine1",
                      "org.freedesktop.policykit.exec", "org.freedesktop.Flatpak", "org.fedoraproject.FirewallD1",
                      "org.freedesktop.tuned", "com.redhat.lvmdbus1", "org.storaged")


_MFA_MODULES = ("pam_google_authenticator", "pam_u2f", "pam_oath", "pam_yubico", "pam_duo",
                "pam_pkcs11", "pam_radius", "pam_totp", "pam_oauth2", "pam_privacyidea", "pam_sss_gss")


_LOCKOUT_MODULES = ("pam_faillock", "pam_tally2", "pam_tally", "pam_abl", "pam_shield")


_DISCLOSURE_RE = re.compile(
    r"(\\[rsnvmlo]|kernel|release|\b(ubuntu|debian|rhel|red hat|centos|rocky|alma|fedora|suse|sles)\b"
    r"|\b\d+\.\d+(\.\d+)?\b|\bprod(uction)?\b|\bstaging\b|\binternal\b|\bversion\b)", re.I)


_BROAD_GROUPS = ("users", "everyone", "staff", "domain users", "all")
