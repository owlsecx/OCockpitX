from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import tempfile
import textwrap
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .configuration import CONFIG
from .finding_model import CATEGORIES, RULES, sev_at_least, sev_label
from .rendering import EXPORTERS, render_score
from .scoring_audit_orchestration import run_audit
from .ui_primitives import err, info, ok, print_header, section

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "conf": ("/etc/cockpit/cockpit.conf", textwrap.dedent("""\
        # OCockpitX hardened cockpit.conf baseline — owlsec.org
        # See cockpit.conf(5). Restart: systemctl restart cockpit.socket
        [WebService]
        # Exact origin(s) users browse to — never wildcards, never http://
        Origins = https://cockpit.example.org
        # TLS is mandatory
        AllowUnencrypted = false
        # Do not turn the login page into an SSH jump host
        LoginTo = false
        AllowMultiHost = false
        # Throttle concurrent unauthenticated connections (start:rate:full)
        MaxStartups = 10:30:60
        # Neutral title, no hostnames or versions
        LoginTitle = Authorized access only
        # Only when cockpit.socket is bound to 127.0.0.1 behind a TLS proxy:
        ProtocolHeader = X-Forwarded-Proto
        ForwardedForHeader = X-Forwarded-For

        [Session]
        IdleTimeout = 15
        Banner = /etc/issue.cockpit
        WarnBeforeConnecting = true
        """)),
    "socket": ("/etc/systemd/system/cockpit.socket.d/listen.conf", textwrap.dedent("""\
        # OCockpitX hardened cockpit.socket drop-in — owlsec.org
        # The empty ListenStream= line resets the packaged wildcard :9090 listener.
        [Socket]
        ListenStream=
        ListenStream=127.0.0.1:9090
        FreeBind=yes
        """)),
    "pam": ("/etc/pam.d/cockpit", textwrap.dedent("""\
        #%PAM-1.0
        # OCockpitX hardened Cockpit PAM stack — owlsec.org (RHEL/Fedora layout;
        # on Debian/Ubuntu replace password-auth with common-auth etc.)
        auth       requisite    pam_nologin.so
        auth       required     pam_listfile.so item=user sense=deny file=/etc/cockpit/disallowed-users onerr=fail
        auth       required     pam_faillock.so preauth silent deny=5 unlock_time=900
        auth       substack     password-auth
        auth       required     pam_faillock.so authfail deny=5 unlock_time=900
        auth       required     pam_google_authenticator.so
        auth       include      postlogin
        account    required     pam_nologin.so
        account    required     pam_faillock.so
        account    include      password-auth
        password   include      password-auth
        session    required     pam_loginuid.so
        session    optional     pam_keyinit.so force revoke
        session    include      password-auth
        session    include      postlogin
        """)),
    "disallowed": ("/etc/cockpit/disallowed-users", textwrap.dedent("""\
        # OCockpitX — accounts that may never log in to Cockpit (one per line)
        root
        """)),
    "banner": ("/etc/issue.cockpit", textwrap.dedent("""\
        NOTICE: Authorized users only. All activity on this system is logged
        and monitored. Unauthorized access is prohibited and may be prosecuted.
        """)),
    "polkit": ("/etc/polkit-1/rules.d/49-cockpit-admins.rules", textwrap.dedent("""\
        // OCockpitX hardened polkit rule — owlsec.org
        // Cockpit admins must re-authenticate as administrator, only from active local sessions.
        polkit.addRule(function(action, subject) {
            if ((action.id == "org.freedesktop.systemd1.manage-units" ||
                 action.id.indexOf("org.freedesktop.packagekit.") == 0) &&
                subject.isInGroup("cockpit-admins") && subject.active && subject.local) {
                return polkit.Result.AUTH_ADMIN_KEEP;
            }
        });
        """)),
    "sudoers": ("/etc/sudoers.d/cockpit-admins", textwrap.dedent("""\
        # OCockpitX — Cockpit administrative access via sudo WITH password
        Defaults timestamp_timeout=5
        %wheel ALL=(ALL) ALL
        """)),
    "service": ("/etc/systemd/system/cockpit.service.d/hardening.conf", textwrap.dedent("""\
        # OCockpitX — optional cockpit.service hardening drop-in — owlsec.org
        # Never override User=, never add --local-session / --no-tls on exposed sockets.
        [Service]
        PrivateTmp=yes
        """)),
}


def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    parts = []
    for k, (path, body) in HARDENED_TEMPLATES.items():
        parts.append("# " + "=" * 66 + "\n# " + path + "\n# " + "=" * 66 + "\n" + body)
    return "\n".join(parts)


def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OCK-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _der_int(n: int) -> bytes:
    b = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big")
    return _der(0x02, b)


def _der_oid_enc(oid: str) -> bytes:
    parts = [int(x) for x in oid.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out.extend(reversed(chunk))
    return _der(0x06, bytes(out))


def _der_name(cn: str, org: str = "") -> bytes:
    rdns = b""
    if org:
        rdns += _der(0x31, _der(0x30, _der_oid_enc("2.5.4.10") + _der(0x0C, org.encode())))
    rdns += _der(0x31, _der(0x30, _der_oid_enc("2.5.4.3") + _der(0x0C, cn.encode())))
    return _der(0x30, rdns)


def _der_utc(dt: datetime) -> bytes:
    if dt.year >= 2050:
        return _der(0x18, dt.strftime("%Y%m%d%H%M%SZ").encode())
    return _der(0x17, dt.strftime("%y%m%d%H%M%SZ").encode())


def build_demo_cert(cn: str, issuer_cn: str, bits: int, sig_oid: str,
                    not_before: datetime, not_after: datetime) -> str:
    """Build a structurally valid (but unsigned) X.509 certificate PEM for fixtures."""
    seed = hashlib.sha256((cn + str(bits)).encode()).digest()
    mod_bytes = bytearray((seed * (bits // 256 + 2))[: bits // 8])
    mod_bytes[0] |= 0x80
    modulus = int.from_bytes(bytes(mod_bytes), "big")
    rsa_pub = _der(0x30, _der_int(modulus) + _der_int(65537))
    spki = _der(0x30, _der(0x30, _der_oid_enc("1.2.840.113549.1.1.1") + _der(0x05, b"")) +
                _der(0x03, b"\x00" + rsa_pub))
    alg = _der(0x30, _der_oid_enc(sig_oid) + _der(0x05, b""))
    tbs = _der(0x30, _der(0xA0, _der_int(2)) + _der_int(int.from_bytes(seed[:8], "big")) + alg +
               _der_name(issuer_cn, "OCockpitX Demo") + _der(0x30, _der_utc(not_before) + _der_utc(not_after)) +
               _der_name(cn, "OCockpitX Demo") + spki)
    cert = _der(0x30, tbs + alg + _der(0x03, b"\x00" + hashlib.sha512(tbs).digest()))
    b64 = base64.b64encode(cert).decode()
    body = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n"


def _demo_key(tag: str) -> str:
    blob = base64.b64encode(hashlib.sha512(tag.encode()).digest() * 4).decode()
    body = "\n".join(blob[i:i + 64] for i in range(0, len(blob), 64))
    return "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----\n"


_DEMO_WEAK_CONF = """[WebService]
AllowUnencrypted = true
Origins = http://cockpit.corp.example.com https://*.example.com nohost
ProtocolHeader = X-Forwarded-Proto
ForwardedForHeader = X-Forwarded-For
LoginTo = true
AllowMultiHost = true
MaxStartups = 100:0:100
LoginTitle = PROD db01 - RHEL 9.2
Origin = https://typo.example.com
AllowUnencrypted = yes

[Session]
IdleTimeout = 0
Banner = /etc/issue.cockpit
WarnBeforeConnecting = false

[webservice]
Shell = /cockpit/@localhost/system/index.html

[basic]
command = /tmp/auth-helper

[negotiate]
action = negotiate

[legacy-sso]
command = sso-helper --password=Hunter2Hunter2

[custom-auth]
command = /opt/auth/check-login

[Ssh-Login]
connectToUnknownHosts = true

[OAuth]
Url = http://idp.example.com/auth
"""


_DEMO_WEAK_PAM = """#%PAM-1.0
auth       sufficient   pam_rootok.so
auth       sufficient   pam_permit.so debug
auth       optional     pam_unix.so nullok
auth       optional     pam_exec.so /tmp/cockpit-hook.sh
account    optional     pam_unix.so
session    optional     pam_unix.so
"""


_DEMO_WEAK_POLKIT = """// demo: dangerous rules
polkit.addRule(function(action, subject) {
    return polkit.Result.YES;
});
polkit.addRule(function(action, subject) {
    if (subject.isInGroup("users")) {
        return polkit.Result.YES;
    }
});
polkit.addRule(function(action, subject) {
    if (action.id.indexOf("org.freedesktop.packagekit") == 0 && subject.isInGroup("wheel")) {
        return polkit.Result.YES;
    }
});
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units") {
        return polkit.Result.AUTH_SELF;
    }
});
"""


_DEMO_WEAK_PKLA = """[Allow everything storage]
Identity=unix-user:*
Action=org.freedesktop.udisks2.*
ResultAny=yes
ResultInactive=yes
ResultActive=yes
"""


_DEMO_WEAK_SUDO = """Defaults !authenticate
Defaults timestamp_timeout=-1
%wheel ALL=(ALL) NOPASSWD: ALL
ALL ALL=(ALL) ALL
"""


_DEMO_WEAK_SERVICE = """[Service]
ExecStart=
ExecStart=/usr/libexec/cockpit-ws --no-tls --local-session=cockpit-bridge --address 0.0.0.0
User=root
Environment=G_MESSAGES_DEBUG=all API_TOKEN=supersecretvalue123
"""


_DEMO_VENDOR_SOCKET = """[Unit]
Description=Cockpit Web Service Socket

[Socket]
ListenStream=9090
ExecStartPost=-/usr/share/cockpit/motd/update-motd '' localhost

[Install]
WantedBy=sockets.target
"""


_DEMO_EXPECT_WEAK: List[str] = [
    "OCK-002", "OCK-003", "OCK-004", "OCK-005", "OCK-006", "OCK-007", "OCK-008", "OCK-009",
    "OCK-011", "OCK-013", "OCK-014", "OCK-015", "OCK-016", "OCK-018", "OCK-020", "OCK-025",
    "OCK-026", "OCK-027", "OCK-028", "OCK-029", "OCK-030", "OCK-031", "OCK-032",
    "OCK-041", "OCK-042", "OCK-044", "OCK-045", "OCK-046", "OCK-047", "OCK-049", "OCK-050",
    "OCK-051", "OCK-052", "OCK-054", "OCK-060", "OCK-061", "OCK-062", "OCK-063", "OCK-064",
    "OCK-065", "OCK-066", "OCK-068", "OCK-069", "OCK-070", "OCK-071", "OCK-072", "OCK-073",
    "OCK-081", "OCK-082", "OCK-083", "OCK-084", "OCK-086", "OCK-087", "OCK-088", "OCK-089",
    "OCK-090", "OCK-091", "OCK-092", "OCK-100", "OCK-101", "OCK-110", "OCK-111", "OCK-112",
    "OCK-113", "OCK-114", "OCK-115", "OCK-116", "OCK-117", "OCK-118", "OCK-120", "OCK-121",
    "OCK-122", "OCK-123", "OCK-124", "OCK-130", "OCK-131", "OCK-132", "OCK-133", "OCK-140",
    "OCK-142",
]


_DEMO_SECRETS = ("supersecretvalue123", "Hunter2Hunter2")


def _demo_write(root: Path, rel: str, text: str, mode: int = 0o644) -> Path:
    p = root / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p


def _demo_build_weak(root: Path) -> None:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    _demo_write(root, "/etc/cockpit/cockpit.conf", _DEMO_WEAK_CONF, 0o666)
    _demo_write(root, "/etc/cockpit/cockpit.conf.bak", "[WebService]\nAllowUnencrypted=true\n")
    _demo_write(root, "/etc/issue.cockpit", "Welcome to \\S \\r on \\n\n")
    cert = build_demo_cert("localhost", "localhost", 1024, "1.2.840.113549.1.1.5",
                           now - timedelta(days=800), now - timedelta(days=5))
    _demo_write(root, "/etc/cockpit/ws-certs.d/0-self-signed.cert", cert + _demo_key("weak"), 0o644)
    _demo_write(root, "/etc/cockpit/ws-certs.d/0-self-signed.key", _demo_key("weak"), 0o666)
    orphan = build_demo_cert("orphan.example.org", "Demo CA", 2048, "1.2.840.113549.1.1.11",
                             now - timedelta(days=10), now + timedelta(days=200))
    _demo_write(root, "/etc/cockpit/ws-certs.d/0-a-orphan.cert", orphan, 0o644)
    os.chmod(root / "etc/cockpit/ws-certs.d", 0o777)
    _demo_write(root, "/usr/lib/systemd/system/cockpit.socket", _DEMO_VENDOR_SOCKET)
    _demo_write(root, "/etc/systemd/system/cockpit.socket.d/listen.conf",
                "[Socket]\nListenStream=80\nListenStream=93.184.216.34:9090\n", 0o666)
    _demo_write(root, "/etc/systemd/system/cockpit.service.d/override.conf", _DEMO_WEAK_SERVICE, 0o666)
    _demo_write(root, "/etc/firewalld/zones/public.xml",
                '<?xml version="1.0" encoding="utf-8"?>\n<zone>\n  <short>Public</short>\n'
                '  <service name="ssh"/>\n  <service name="cockpit"/>\n</zone>\n')
    _demo_write(root, "/etc/pam.d/cockpit", _DEMO_WEAK_PAM, 0o666)
    _demo_write(root, "/etc/polkit-1/rules.d/10-cockpit-open.rules", _DEMO_WEAK_POLKIT, 0o666)
    _demo_write(root, "/etc/polkit-1/localauthority/50-local.d/storage.pkla", _DEMO_WEAK_PKLA)
    _demo_write(root, "/etc/sudoers", "root ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n", 0o440)
    _demo_write(root, "/etc/sudoers.d/cockpit", _DEMO_WEAK_SUDO, 0o666)
    _demo_write(root, "/etc/cockpit/machines.d/hosts.json",
                json.dumps({"db1": {"address": "10.0.0.5", "user": "root", "visible": True}}), 0o666)
    _demo_write(root, "/etc/cockpit/machines.d/broken.json", "{ not json")


def _demo_build_hardened(root: Path) -> None:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    for key, (path, body) in HARDENED_TEMPLATES.items():
        mode = 0o440 if key == "sudoers" else 0o644
        _demo_write(root, path, body, mode)
    cert = build_demo_cert("cockpit.example.org", "Example Internal CA", 3072, "1.2.840.113549.1.1.11",
                           now - timedelta(days=30), now + timedelta(days=360))
    _demo_write(root, "/etc/cockpit/ws-certs.d/50-cockpit.cert", cert, 0o644)
    _demo_write(root, "/etc/cockpit/ws-certs.d/50-cockpit.key", _demo_key("hardened"), 0o640)
    os.chmod(root / "etc/cockpit/ws-certs.d", 0o755)
    _demo_write(root, "/usr/lib/systemd/system/cockpit.socket", _DEMO_VENDOR_SOCKET)
    _demo_write(root, "/etc/sudoers", "root ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n", 0o440)
    _demo_write(root, "/etc/firewalld/zones/mgmt.xml",
                '<?xml version="1.0" encoding="utf-8"?>\n<zone>\n  <source address="10.10.0.0/24"/>\n'
                '  <service name="cockpit"/>\n</zone>\n')


def run_demo(verbose: bool = True) -> int:
    """Build weak + hardened trees in a private temp dir; exit 3 on any miss."""
    tmp = Path(tempfile.mkdtemp(prefix="ocockpitx-demo-"))
    saved_secrets = CONFIG.get("show_secrets")
    CONFIG["show_secrets"] = False
    failures: List[str] = []
    try:
        weak_root, hard_root = tmp / "weak", tmp / "hardened"
        _demo_build_weak(weak_root)
        _demo_build_hardened(hard_root)
        weak = run_audit(str(weak_root))
        hard = run_audit(str(hard_root))
        got = {f["rule"] for r in weak["reports"] for f in r["findings"]}
        missed = [rid for rid in _DEMO_EXPECT_WEAK if rid not in got]
        failures += ["weak tree missed " + rid + " (" + RULES[rid]["title"] + ")" for rid in missed]
        bad_hard = [f for r in hard["reports"] for f in r["findings"] if sev_at_least(f["severity"], "medium")]
        failures += ["hardened tree raised " + f["rule"] + " " + f["severity"] + ": " + f["evidence"]
                     for f in bad_hard]
        for fmt, (fn, _ext) in EXPORTERS.items():
            try:
                blob = fn(weak)
            except Exception as e:
                failures.append("export " + fmt + " failed: " + type(e).__name__ + ": " + str(e))
                continue
            for s in _DEMO_SECRETS:
                if s in blob:
                    failures.append("secret leaked in " + fmt + " export")
            if fmt in ("json", "sarif"):
                try:
                    json.loads(blob)
                except ValueError:
                    failures.append(fmt + " export is not valid JSON")
        sw, sh = weak["overall"], hard["overall"]
        if sw["grade"] not in ("E", "F"):
            failures.append("weak tree graded " + sw["grade"] + " (expected E/F)")
        if sh["grade"] not in ("A+", "A"):
            failures.append("hardened tree graded " + sh["grade"] + " (expected A/A+)")
        if verbose:
            print_header("OCockpitX self-test")
            info("Scratch dir: " + str(tmp) + " (removed afterwards)")
            section("Weak tree")
            print("  │ findings: " + str(sum(len(r["findings"]) for r in weak["reports"])) +
                  "   distinct rules: " + str(len(got)) + "   expected: " + str(len(_DEMO_EXPECT_WEAK)) +
                  "   missed: " + str(len(missed)))
            render_score(sw, "Weak")
            section("Hardened tree")
            hh = [f for r in hard["reports"] for f in r["findings"] if f["severity"] not in ("info", "pass")]
            print("  │ non-info findings: " + str(len(hh)) + "   ≥medium: " + str(len(bad_hard)))
            for f in hh:
                print("  │   " + sev_label(f["severity"]) + " " + f["rule"] + " " + f["title"])
            render_score(sh, "Hardened")
            print()
            if failures:
                for x in failures:
                    err(x)
                err("Self-test FAILED (" + str(len(failures)) + " problem(s))")
            else:
                ok("Self-test passed: " + str(len(_DEMO_EXPECT_WEAK)) + " expected detections, hardened tree clean,"
                   " exports valid & secrets masked.")
    finally:
        CONFIG["show_secrets"] = saved_secrets
        shutil.rmtree(tmp, ignore_errors=True)
    return 3 if failures else 0
