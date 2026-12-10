from __future__ import annotations

from typing import Dict, List, Tuple

from .ansi_colour_system import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]


_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}


_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}


_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}


_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}


_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}


CATEGORIES: Dict[str, str] = {
    "webservice": "cockpit.conf [WebService]",
    "session":    "Session Policy (IdleTimeout / Banner)",
    "auth":       "Authentication Schemes & SSH Login",
    "tls":        "TLS Certificates (ws-certs.d)",
    "exposure":   "Listen Sockets & Network Exposure",
    "service":    "cockpit.service Overrides",
    "pam":        "PAM Stack (/etc/pam.d/cockpit)",
    "users":      "Disallowed Users",
    "polkit":     "polkit Authorization Rules",
    "sudo":       "sudo Escalation Path",
    "machines":   "Remote Machines (machines.d)",
    "perms":      "File Permissions",
    "hygiene":    "Configuration Hygiene",
}


def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))


def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)


def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str) -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix}


RULES: Dict[str, Dict[str, str]] = dict([
    # ── cockpit.conf [WebService] ─────────────────────────────
    _rule("OCK-001", "webservice", "low", "cockpit.conf not present (built-in defaults in use)", "CWE-1188", "T1133",
          "Cockpit is installed but /etc/cockpit/cockpit.conf does not exist. Every security-relevant knob"
          " (Origins, LoginTo, IdleTimeout, Banner, MaxStartups) is left at the vendor default.",
          "Create /etc/cockpit/cockpit.conf from the OCockpitX --template baseline and set each option explicitly."),
    _rule("OCK-002", "webservice", "high", "AllowUnencrypted=true permits plaintext HTTP logins", "CWE-319", "T1040",
          "With AllowUnencrypted=true cockpit-ws serves the login page and session over plain HTTP instead of"
          " redirecting to HTTPS. Credentials and session cookies can be sniffed on the wire.",
          "Remove AllowUnencrypted or set AllowUnencrypted=false. Terminate TLS in cockpit-ws or a reverse proxy."),
    _rule("OCK-003", "webservice", "medium", "Origins allows a plain-http origin", "CWE-319", "T1557",
          "An http:// entry in Origins lets a non-TLS page open the Cockpit WebSocket, so the session can be"
          " observed or driven from an unencrypted origin.",
          "Only list https:// origins (wss is derived automatically). Remove http:// entries for non-loopback hosts."),
    _rule("OCK-004", "webservice", "high", "Origins contains a wildcard / overly broad entry", "CWE-346", "T1185",
          "Origins is the cross-site WebSocket hijacking (CSWSH) defence. Wildcards or a large list of origins let"
          " attacker-controlled pages attach to an authenticated Cockpit WebSocket.",
          "List each exact https://host[:port] origin that legitimately fronts Cockpit; never use wildcards."),
    _rule("OCK-005", "webservice", "low", "Malformed Origins entry", "CWE-1286", "T1185",
          "An Origins value has no scheme or an unexpected scheme, so it never matches and may hide a misconfiguration"
          " where operators believe the origin is restricted.",
          "Write origins as scheme://host[:port], for example https://cockpit.example.org."),
    _rule("OCK-006", "webservice", "medium", "ProtocolHeader trusted on a directly reachable socket", "CWE-348", "T1557",
          "ProtocolHeader (e.g. X-Forwarded-Proto) tells cockpit-ws to trust a client-supplied header to decide if the"
          " connection is TLS. If cockpit.socket is reachable directly, clients can forge it and bypass TLS enforcement.",
          "Only set ProtocolHeader when cockpit.socket listens on loopback behind a trusted reverse proxy."),
    _rule("OCK-007", "webservice", "medium", "ForwardedForHeader trusted on a directly reachable socket", "CWE-348", "T1070",
          "ForwardedForHeader makes cockpit-ws log the client address from a header. On a directly exposed socket an"
          " attacker can spoof the source IP recorded in the journal and in pam_faillock / audit trails.",
          "Bind cockpit.socket to 127.0.0.1 when using a proxy, or remove ForwardedForHeader."),
    _rule("OCK-008", "webservice", "medium", "LoginTo enabled — login page can pivot to other SSH hosts", "CWE-441", "T1021.004",
          "LoginTo lets users type an arbitrary host on the login page; cockpit-ws then opens SSH from this server."
          " The web console becomes an SSH jump host / internal port-scanner reachable from the network.",
          "Set LoginTo=false in [WebService] unless the bastion use-case is required and network-restricted."),
    _rule("OCK-009", "webservice", "medium", "AllowMultiHost=true (cross-host session reuse)", "CWE-653", "T1021.004",
          "AllowMultiHost lets one browser session connect to several machines at once. A compromise of any connected"
          " host's pages can script actions against the others in the same origin.",
          "Leave AllowMultiHost unset/false; use separate Cockpit instances per trust zone."),
    _rule("OCK-010", "webservice", "low", "MaxStartups not configured", "CWE-770", "T1110",
          "MaxStartups limits concurrent unauthenticated connections (default 10). Leaving it implicit makes brute-force"
          " throttling depend on packaging defaults.",
          "Set MaxStartups=10:30:60 (start:rate:full) explicitly in [WebService]."),
    _rule("OCK-011", "webservice", "medium", "MaxStartups permits many concurrent unauthenticated sessions", "CWE-770", "T1110",
          "A high MaxStartups ceiling lets an attacker hold many pre-auth sessions, enabling parallel password guessing"
          " and resource exhaustion of cockpit-ws.",
          "Lower MaxStartups to 10:30:60 or stricter."),
    _rule("OCK-012", "webservice", "low", "MaxStartups value is malformed", "CWE-1286", "T1110",
          "MaxStartups must be N or start:rate:full. A malformed value is ignored and the default applies silently.",
          "Use the documented syntax, e.g. MaxStartups=10:30:60."),
    _rule("OCK-013", "webservice", "low", "LoginTitle discloses environment or version information", "CWE-200", "T1592",
          "LoginTitle is shown unauthenticated. Hostnames, OS versions or environment labels help attackers target"
          " the host.",
          "Use a neutral LoginTitle (e.g. 'Authorised access only') without versions or internal names."),
    _rule("OCK-014", "hygiene", "low", "Unknown option in cockpit.conf (possible typo)", "CWE-1286", "T1562",
          "cockpit-ws silently ignores unknown keys. A misspelt security option (e.g. 'Origin' instead of 'Origins')"
          " leaves the intended control disabled.",
          "Fix the spelling according to cockpit.conf(5)."),
    _rule("OCK-015", "hygiene", "low", "Duplicate key in cockpit.conf", "CWE-1286", "T1562",
          "The same key appears twice in a section; only one value wins and reviewers may read the wrong one.",
          "Keep a single definition per key."),
    _rule("OCK-016", "hygiene", "low", "Unknown section in cockpit.conf", "CWE-1286", "T1562",
          "A section name not recognised by cockpit.conf(5) (and not an auth scheme) is ignored, often due to case"
          " mistakes such as [webservice].",
          "Use the documented section names: WebService, Session, Log, Ssh-Login, OAuth, or an auth scheme."),
    _rule("OCK-017", "webservice", "info", "Client-certificate (smart-card) authentication not enabled", "CWE-308", "T1078",
          "ClientCertAuthentication is off, so only password / Kerberos logins are possible.",
          "Consider ClientCertAuthentication=yes with sssd certificate mapping for phishing-resistant logins."),
    _rule("OCK-018", "perms", "high", "cockpit.conf is world-writable", "CWE-732", "T1222.002",
          "Any local user can rewrite cockpit.conf, e.g. enable AllowUnencrypted or replace an auth command.",
          "chown root:root /etc/cockpit/cockpit.conf && chmod 0644 /etc/cockpit/cockpit.conf"),
    _rule("OCK-019", "perms", "medium", "cockpit.conf is group-writable", "CWE-732", "T1222.002",
          "Members of the owning group can alter Cockpit's security configuration.",
          "chmod 0644 /etc/cockpit/cockpit.conf"),
    # ── [Session] ─────────────────────────────────────────────
    _rule("OCK-020", "session", "medium", "IdleTimeout disabled (sessions never expire)", "CWE-613", "T1563",
          "IdleTimeout=0 disables automatic logout. An unattended browser keeps an administrative root-capable session"
          " open indefinitely.",
          "Set IdleTimeout=15 (minutes) in [Session]."),
    _rule("OCK-021", "session", "low", "IdleTimeout longer than policy", "CWE-613", "T1563",
          "The configured idle timeout exceeds the policy maximum, widening the window for session hijack on shared"
          " workstations.",
          "Reduce IdleTimeout to 15 minutes or less."),
    _rule("OCK-022", "session", "info", "IdleTimeout not set explicitly (default 15 min)", "CWE-613", "T1563",
          "The default 15 minute idle timeout applies.",
          "Pin IdleTimeout=15 explicitly so upgrades cannot change it."),
    _rule("OCK-023", "session", "low", "No pre-login legal banner configured", "CWE-1188", "T1078",
          "[Session] Banner is unset; no authorised-use / monitoring notice is shown before login, weakening legal"
          " standing and policy compliance (STIG / CIS).",
          "Set Banner=/etc/issue.cockpit in [Session] and write an approved notice into that file."),
    _rule("OCK-024", "session", "low", "Banner file referenced but missing", "CWE-1188", "T1078",
          "The Banner path does not exist, so no notice is displayed even though one was intended.",
          "Create the referenced banner file or correct the path."),
    _rule("OCK-025", "session", "low", "Banner discloses OS / version / hostname details", "CWE-200", "T1592",
          "The pre-login banner is visible unauthenticated and contains escape sequences or text such as the kernel,"
          " distribution release or hostname (e.g. copied from /etc/issue with \\r \\n \\s).",
          "Use a static legal notice with no system details."),
    _rule("OCK-026", "session", "low", "WarnBeforeConnecting disabled while LoginTo is active", "CWE-451", "T1021.004",
          "Users are not warned before Cockpit connects to an unfamiliar remote host, helping social-engineering pivots.",
          "Leave WarnBeforeConnecting=true, or disable LoginTo."),
    # ── Auth schemes / SSH login ─────────────────────────────
    _rule("OCK-027", "auth", "medium", "Auth scheme uses a non-standard command", "CWE-829", "T1556",
          "An authentication section ([basic], [negotiate], custom) overrides 'command' with a program outside the"
          " packaged cockpit helpers. Whatever that program accepts becomes a valid Cockpit login.",
          "Use the packaged helpers (cockpit-session, cockpit-ssh) or review the custom helper thoroughly."),
    _rule("OCK-028", "auth", "high", "Auth command lives in a writable / temporary location", "CWE-427", "T1556",
          "The auth command is in /tmp, /var/tmp, /home or a world-writable file. Any user who can replace it can"
          " authenticate as anyone or harvest passwords.",
          "Move the helper to a root-owned directory (e.g. /usr/local/libexec) with mode 0755 root:root."),
    _rule("OCK-029", "auth", "medium", "Auth command is not an absolute path", "CWE-426", "T1574.007",
          "A relative auth command is resolved through PATH by cockpit-ws, enabling search-path hijacking.",
          "Specify the full absolute path to the helper."),
    _rule("OCK-030", "auth", "high", "Ssh-Login connectToUnknownHosts=true", "CWE-322", "T1557",
          "Cockpit will SSH to hosts whose key is unknown without prompting, allowing MitM of every remote login and"
          " credential capture.",
          "Remove connectToUnknownHosts or set it to false; pre-seed /etc/ssh/ssh_known_hosts."),
    _rule("OCK-031", "auth", "medium", "OAuth / bearer auth endpoint uses plain http", "CWE-319", "T1528",
          "The [OAuth] Url or bearer configuration points at an http:// endpoint, exposing tokens in transit.",
          "Use an https:// identity provider URL."),
    _rule("OCK-032", "auth", "medium", "Password (basic) auth explicitly re-enabled alongside Kerberos/certs", "CWE-308", "T1110",
          "A stronger scheme is configured but [basic] action is not 'none', so password brute force remains possible.",
          "Set [basic] action=none when Kerberos or certificate login is the policy."),
    # ── TLS ───────────────────────────────────────────────────
    _rule("OCK-040", "tls", "medium", "No certificate in ws-certs.d (auto-generated self-signed)", "CWE-295", "T1557",
          "Without a certificate in /etc/cockpit/ws-certs.d cockpit generates 0-self-signed.cert at startup. Browsers"
          " show warnings and users learn to click through MitM certificates.",
          "Install a CA-issued certificate and key as /etc/cockpit/ws-certs.d/50-<name>.cert and .key."),
    _rule("OCK-041", "tls", "medium", "Active certificate is self-signed", "CWE-295", "T1557",
          "The certificate cockpit-ws will use (alphabetically last .cert) is self-signed, so clients cannot verify the"
          " server identity.",
          "Replace it with a certificate from your internal CA or ACME; remove 0-self-signed.cert."),
    _rule("OCK-042", "tls", "high", "Certificate has expired", "CWE-298", "T1557",
          "An expired certificate trains users to bypass browser errors and breaks automation trust.",
          "Renew the certificate and restart cockpit.socket."),
    _rule("OCK-043", "tls", "low", "Certificate expires soon", "CWE-298", "T1557",
          "The certificate is within the warning window and will expire shortly.",
          "Renew now; automate renewal (certmonger / ACME) with a cockpit restart hook."),
    _rule("OCK-044", "tls", "high", "Weak RSA key size", "CWE-326", "T1600",
          "The certificate's RSA key is below the configured minimum (default 2048 bits).",
          "Issue a new certificate with RSA ≥ 3072 or ECDSA P-256."),
    _rule("OCK-045", "tls", "high", "Weak certificate signature algorithm (MD5/SHA-1)", "CWE-328", "T1600",
          "MD5/SHA-1 signatures are collision-prone and rejected by modern browsers.",
          "Re-issue the certificate with SHA-256 or stronger."),
    _rule("OCK-046", "tls", "critical", "TLS private key is world-readable", "CWE-732", "T1552.004",
          "Any local user can read the Cockpit private key and impersonate the console or decrypt captured traffic"
          " (non-PFS suites).",
          "chown root:cockpit-ws <key> && chmod 0640 <key>"),
    _rule("OCK-047", "tls", "high", "TLS private key is writable by group/others", "CWE-732", "T1552.004",
          "A writable private key can be replaced, enabling server impersonation.",
          "chmod 0640 the key and keep it owned by root."),
    _rule("OCK-048", "tls", "high", "Certificate file is world-writable", "CWE-732", "T1553.004",
          "Anyone can swap the certificate (and embedded key) served by Cockpit.",
          "chmod 0644 (or 0640 if it embeds a key) and chown root."),
    _rule("OCK-049", "tls", "critical", "Certificate file embeds a private key and is world-readable", "CWE-312", "T1552.004",
          "Cockpit allows key and certificate in one .cert file. This one contains a private key and is readable by"
          " every local user.",
          "chmod 0640 the combined file (root:cockpit-ws) or split the key into a separate .key with mode 0640."),
    _rule("OCK-050", "tls", "high", "ws-certs.d directory is world-writable", "CWE-732", "T1553.004",
          "Any user can drop a new alphabetically-later .cert that cockpit-ws will prefer.",
          "chmod 0755 /etc/cockpit/ws-certs.d (owned by root)."),
    _rule("OCK-051", "tls", "medium", "Certificate subject is localhost / generic", "CWE-297", "T1557",
          "The certificate CN is localhost or similar and cannot match the name users browse to.",
          "Issue the certificate for the FQDN users connect to (with matching SAN)."),
    _rule("OCK-052", "tls", "high", "Certificate has no matching private key", "CWE-295", "T1499",
          "A .cert has neither an embedded key nor a sibling .key file; cockpit-ws will fail TLS or fall back to an"
          " auto-generated self-signed certificate.",
          "Place the key next to it as <same-name>.key with mode 0640."),
    _rule("OCK-053", "tls", "low", "Private key is passphrase-encrypted (unusable by cockpit-ws)", "CWE-1188", "T1499",
          "cockpit-ws cannot prompt for a passphrase; the key will not load and Cockpit falls back to self-signed.",
          "Store an unencrypted key protected by file permissions, or use a TPM/PKCS#11 based setup."),
    _rule("OCK-054", "service", "high", "TLS disabled in cockpit-ws (--no-tls / --for-tls-proxy) on exposed socket", "CWE-319", "T1040",
          "cockpit-ws is started without TLS while cockpit.socket is not bound to loopback, so the console is served"
          " in cleartext to the network.",
          "Only use --for-tls-proxy with a loopback-bound socket behind a TLS-terminating proxy."),
    _rule("OCK-055", "tls", "low", "Certificate validity period exceeds policy", "CWE-324", "T1557",
          "Very long validity windows (> 398 days) delay rotation and outlive key compromise.",
          "Issue certificates valid for 398 days or less and automate renewal."),
    _rule("OCK-056", "tls", "low", "Certificate uses DSA or an unknown key type", "CWE-327", "T1600",
          "DSA keys are deprecated and unsupported by modern TLS stacks.",
          "Use RSA ≥ 3072 or ECDSA P-256/P-384."),
    _rule("OCK-057", "tls", "low", "Certificate file could not be parsed", "CWE-1286", "T1499",
          "OCockpitX could not decode a certificate in ws-certs.d; cockpit-ws may also reject it.",
          "Verify the PEM file (one certificate chain, PEM armour intact)."),
    # ── Sockets / exposure ───────────────────────────────────
    _rule("OCK-060", "exposure", "medium", "cockpit.socket listens on all interfaces", "CWE-1327", "T1133",
          "ListenStream has no address (e.g. 9090) or a wildcard address, so the root-capable console is reachable from"
          " every network the host is attached to.",
          "Override with ListenStream= then ListenStream=<mgmt-ip>:9090 (or 127.0.0.1:9090 behind a proxy)."),
    _rule("OCK-061", "exposure", "medium", "cockpit.socket bound to a public IP address", "CWE-1327", "T1133",
          "Cockpit is explicitly bound to a publicly routable address.",
          "Bind to a management VLAN / VPN address and restrict with the firewall."),
    _rule("OCK-062", "exposure", "low", "Cockpit served on a standard web port (80/443)", "CWE-1327", "T1595",
          "Running Cockpit on 80/443 makes it trivially discoverable by mass scanners; on port 80 it often implies"
          " plaintext.",
          "Keep Cockpit on a non-standard management port or behind a hardened reverse proxy."),
    _rule("OCK-063", "exposure", "low", "Multiple ListenStream entries", "CWE-1327", "T1133",
          "Cockpit listens on several sockets, increasing exposure and review burden.",
          "Keep a single, intended ListenStream."),
    _rule("OCK-064", "exposure", "medium", "Socket drop-in adds a listener without resetting the default", "CWE-1188", "T1133",
          "systemd ListenStream is additive. A drop-in that adds an address without a preceding empty 'ListenStream='"
          " leaves the vendor wildcard :9090 listener active too.",
          "Start the [Socket] section of the drop-in with an empty 'ListenStream=' line."),
    _rule("OCK-065", "perms", "high", "cockpit.socket unit / drop-in is world-writable", "CWE-732", "T1543.002",
          "A writable socket unit lets any user re-expose Cockpit on another interface or port.",
          "chmod 0644 and chown root the socket unit and its drop-ins."),
    _rule("OCK-066", "exposure", "medium", "firewalld zone exposes cockpit broadly", "CWE-284", "T1133",
          "The cockpit service or port 9090 is enabled in a zone without source restrictions (e.g. public), so any"
          " network peer can reach the console.",
          "Remove the service from the public zone and allow it only in a zone bound to management sources."),
    # ── cockpit.service overrides ────────────────────────────
    _rule("OCK-068", "service", "medium", "cockpit-ws address override binds all interfaces", "CWE-1327", "T1133",
          "ExecStart passes --address 0.0.0.0 / :: to cockpit-ws, widening exposure independent of the socket unit.",
          "Remove the address override or bind to a specific management IP."),
    _rule("OCK-069", "service", "high", "cockpit-ws configured to run as root", "CWE-250", "T1068",
          "cockpit-ws normally runs as the unprivileged cockpit-ws / cockpit-wsinstance user. Running it as root turns"
          " any pre-auth bug into full compromise.",
          "Remove User=root from the override; keep packaged DynamicUser/cockpit-ws defaults."),
    _rule("OCK-070", "service", "high", "Secret stored in cockpit unit Environment=", "CWE-798", "T1552.001",
          "Unit files are world-readable via systemctl show; secrets placed in Environment= leak to every local user.",
          "Use systemd credentials (LoadCredential=) or a 0600 EnvironmentFile instead."),
    _rule("OCK-071", "service", "medium", "Debug logging enabled for Cockpit", "CWE-532", "T1005",
          "G_MESSAGES_DEBUG / COCKPIT_DEBUG makes cockpit-ws and bridges log protocol traffic, which can include"
          " sensitive data, to the journal.",
          "Remove debug environment variables from cockpit unit overrides."),
    _rule("OCK-072", "service", "critical", "cockpit-ws started with --local-session (authentication bypass)", "CWE-306", "T1190",
          "--local-session runs a bridge directly without any login; whoever reaches the socket gets the service"
          " user's privileges without authentication.",
          "Never use --local-session on a network-reachable instance; remove it from ExecStart."),
    _rule("OCK-073", "perms", "high", "cockpit.service drop-in is world-writable", "CWE-732", "T1543.002",
          "A writable service override allows arbitrary ExecStart replacement executed by systemd.",
          "chmod 0644 and chown root the drop-in."),
    # ── PAM ───────────────────────────────────────────────────
    _rule("OCK-080", "pam", "medium", "/etc/pam.d/cockpit missing", "CWE-287", "T1556.003",
          "Without a dedicated PAM service file cockpit-session falls back to the 'other' service, whose policy is"
          " distribution-specific and often not reviewed.",
          "Restore /etc/pam.d/cockpit from the package or the OCockpitX template."),
    _rule("OCK-081", "pam", "critical", "pam_permit.so in the cockpit auth stack", "CWE-287", "T1556.003",
          "pam_permit always succeeds. In the auth stack it lets anyone log in to Cockpit with any password.",
          "Remove pam_permit.so from the auth lines of /etc/pam.d/cockpit."),
    _rule("OCK-082", "pam", "medium", "nullok allows empty passwords", "CWE-258", "T1078.003",
          "pam_unix nullok accepts accounts with an empty password field for Cockpit logins.",
          "Remove nullok from pam_unix.so lines in the stack used by Cockpit."),
    _rule("OCK-083", "pam", "medium", "No account lockout (pam_faillock) for Cockpit", "CWE-307", "T1110.001",
          "Neither /etc/pam.d/cockpit nor its includes use pam_faillock / pam_tally2, so online password guessing is"
          " unthrottled beyond MaxStartups.",
          "Add pam_faillock.so preauth / authfail lines (or include a stack that has them)."),
    _rule("OCK-084", "pam", "medium", "disallowed-users not enforced via pam_listfile", "CWE-284", "T1078.003",
          "The packaged Cockpit PAM file uses pam_listfile with /etc/cockpit/disallowed-users to block root. This"
          " stack does not, so the deny list has no effect.",
          "Add: auth required pam_listfile.so item=user sense=deny file=/etc/cockpit/disallowed-users onerr=succeed"),
    _rule("OCK-085", "pam", "medium", "pam_listfile onerr=succeed with missing deny file", "CWE-636", "T1078.003",
          "onerr=succeed fails open: because the disallowed-users file is missing, no account is blocked.",
          "Create /etc/cockpit/disallowed-users (containing root) or use onerr=fail."),
    _rule("OCK-086", "pam", "low", "No multi-factor module in the Cockpit PAM stack", "CWE-308", "T1078",
          "Cockpit grants a full root-capable shell after a single password. No OTP / U2F / smart-card module is"
          " present.",
          "Add pam_google_authenticator, pam_u2f, pam_oath or sssd-based MFA to /etc/pam.d/cockpit."),
    _rule("OCK-087", "pam", "high", "pam_rootok / pam_wheel trust in auth stack", "CWE-287", "T1548",
          "pam_rootok sufficient or pam_wheel trust skips password checks for certain callers or group members.",
          "Remove pam_rootok/pam_wheel trust from /etc/pam.d/cockpit."),
    _rule("OCK-088", "pam", "high", "pam_exec runs a writable or temporary script", "CWE-427", "T1556.003",
          "pam_exec invokes a script that is in a temporary / user path or world-writable. Replacing it yields code"
          " execution as root on every Cockpit login.",
          "Place the script in a root-owned directory with mode 0755, or remove pam_exec."),
    _rule("OCK-089", "pam", "low", "pam_nologin not enforced", "CWE-284", "T1078",
          "/etc/nologin maintenance lockouts are not honoured for Cockpit logins.",
          "Add: auth requisite pam_nologin.so (or account required pam_nologin.so)."),
    _rule("OCK-090", "pam", "critical", "Cockpit PAM file is writable by non-root", "CWE-732", "T1556.003",
          "Anyone who can edit /etc/pam.d/cockpit can insert pam_permit and log in as root.",
          "chown root:root /etc/pam.d/cockpit && chmod 0644 /etc/pam.d/cockpit"),
    _rule("OCK-091", "pam", "low", "PAM debug option enabled", "CWE-532", "T1005",
          "debug on PAM modules writes verbose authentication data, sometimes including usernames typed as passwords,"
          " to logs.",
          "Remove the debug argument."),
    _rule("OCK-092", "pam", "high", "Auth stack has no required/requisite control", "CWE-287", "T1556.003",
          "All auth lines are optional/sufficient and nothing is included; a single failing module chain can still"
          " yield PAM_SUCCESS.",
          "Use 'auth required'/'requisite' or include the distribution's password-auth / common-auth."),
    # ── disallowed-users ─────────────────────────────────────
    _rule("OCK-100", "users", "medium", "/etc/cockpit/disallowed-users missing", "CWE-284", "T1078.003",
          "The deny list consulted by the packaged PAM stack does not exist; with onerr=succeed nobody is blocked.",
          "Create /etc/cockpit/disallowed-users with at least 'root'."),
    _rule("OCK-101", "users", "high", "root is not listed in disallowed-users", "CWE-250", "T1078.003",
          "Direct root logins to the web console are allowed, bypassing per-user accountability and sudo audit.",
          "Add 'root' (one per line) to /etc/cockpit/disallowed-users; administer via sudo-capable named accounts."),
    _rule("OCK-102", "perms", "high", "disallowed-users is writable by non-root", "CWE-732", "T1222.002",
          "Anyone able to write the deny list can remove root or other blocked accounts.",
          "chmod 0644 /etc/cockpit/disallowed-users (root:root)."),
    # ── polkit ───────────────────────────────────────────────
    _rule("OCK-110", "polkit", "critical", "polkit rule returns YES unconditionally", "CWE-862", "T1548",
          "A JavaScript polkit rule returns polkit.Result.YES without checking the action or subject. Every Cockpit"
          " user can manage units, packages, storage and accounts without authentication.",
          "Constrain the rule by action.id and subject.isInGroup(...) and prefer AUTH_ADMIN_KEEP over YES."),
    _rule("OCK-111", "polkit", "high", "polkit rule grants YES for any action to a group/user", "CWE-269", "T1548",
          "A rule returns YES for a group or user without restricting action.id, giving password-less root-equivalent"
          " control of every polkit action exposed by Cockpit pages.",
          "Limit the rule to the specific action IDs required, and require AUTH_ADMIN_KEEP for sensitive ones."),
    _rule("OCK-112", "polkit", "medium", "Sensitive action downgraded to AUTH_SELF", "CWE-287", "T1548",
          "systemd/packagekit/accounts/udisks2 actions only require the user's own password, not an administrator's.",
          "Use polkit.Result.AUTH_ADMIN_KEEP for administrative action IDs."),
    _rule("OCK-113", "polkit", "high", "Sensitive Cockpit-used action granted without authentication", "CWE-862", "T1548",
          "YES is returned for actions Cockpit uses for administration (systemd1, packagekit, accounts, NetworkManager,"
          " udisks2, login1, realmd, libvirt) without checking subject.active / subject.local.",
          "Require AUTH_ADMIN_KEEP or restrict to subject.active && subject.local and a dedicated group."),
    _rule("OCK-114", "polkit", "critical", ".pkla grants ResultAny=yes", "CWE-862", "T1548",
          "A localauthority .pkla allows the action for any session, including remote / inactive ones such as Cockpit"
          " bridges, without authentication.",
          "Set ResultAny=auth_admin_keep (or no) and restrict Identity."),
    _rule("OCK-115", "polkit", "high", ".pkla grants ResultActive/Inactive=yes for sensitive actions", "CWE-862", "T1548",
          "Administrative actions are allowed without authentication for active or inactive sessions.",
          "Use auth_admin_keep for administrative actions."),
    _rule("OCK-116", "perms", "critical", "polkit rules file is writable by non-root", "CWE-732", "T1548",
          "A writable polkit rule lets any user grant themselves every privilege.",
          "chmod 0644 (rules.d 0750 directory) owned by root/polkitd."),
    _rule("OCK-117", "polkit", "high", ".pkla Identity matches every user", "CWE-269", "T1548",
          "Identity=unix-user:* applies the grant to all local accounts, including service users.",
          "Restrict Identity to a dedicated admin group (unix-group:wheel)."),
    _rule("OCK-118", "polkit", "high", "polkit rule grants rights to a broad group (users)", "CWE-269", "T1548",
          "The rule targets the 'users' (or similar catch-all) group, which typically includes every human account.",
          "Create a dedicated, minimal admin group for Cockpit administration."),
    # ── sudo ─────────────────────────────────────────────────
    _rule("OCK-120", "sudo", "high", "Admin group has NOPASSWD: ALL (Cockpit admin without re-auth)", "CWE-250", "T1548.003",
          "Cockpit's 'Administrative access' uses sudo. With NOPASSWD: ALL any hijacked Cockpit session escalates to"
          " root silently.",
          "Remove NOPASSWD for broad ALL rules; let Cockpit prompt for the sudo password."),
    _rule("OCK-121", "perms", "critical", "sudoers file is writable by non-root", "CWE-732", "T1548.003",
          "A writable sudoers file allows trivial root escalation.",
          "chmod 0440 /etc/sudoers and /etc/sudoers.d/* (root:root)."),
    _rule("OCK-122", "sudo", "critical", "Defaults !authenticate disables sudo passwords", "CWE-306", "T1548.003",
          "sudo never asks for a password, so Cockpit admin elevation needs no credential.",
          "Remove '!authenticate' from Defaults."),
    _rule("OCK-123", "sudo", "medium", "sudo timestamp_timeout never expires", "CWE-613", "T1548.003",
          "timestamp_timeout=-1 (or very large) keeps sudo credentials cached forever across Cockpit sessions.",
          "Use timestamp_timeout=5 or less."),
    _rule("OCK-124", "sudo", "critical", "Every user may run sudo (ALL ALL=)", "CWE-269", "T1548.003",
          "A sudoers rule grants sudo to every user, so any Cockpit login becomes administrator.",
          "Restrict sudo to a dedicated group (e.g. %wheel)."),
    # ── machines.d ───────────────────────────────────────────
    _rule("OCK-130", "machines", "medium", "Remote machine configured to log in as root", "CWE-250", "T1021.004",
          "A machines.d entry connects to a remote host as root over SSH, bypassing named-account accountability.",
          "Use a named account with sudo on the remote host."),
    _rule("OCK-131", "perms", "high", "machines.d file is writable by non-root", "CWE-732", "T1021.004",
          "A writable machines.d file can redirect connections to attacker hosts to harvest credentials.",
          "chmod 0644 /etc/cockpit/machines.d/*.json (root:root)."),
    _rule("OCK-132", "machines", "low", "machines.d file is not valid JSON", "CWE-1286", "T1562",
          "Cockpit ignores invalid machines.d files; intended host restrictions are not applied.",
          "Fix the JSON syntax."),
    _rule("OCK-133", "machines", "info", "Remote machines reachable from this console", "CWE-653", "T1021.004",
          "Hosts defined in machines.d are reachable from this Cockpit instance; compromise here extends to them.",
          "Keep the list minimal and monitored."),
    # ── misc ─────────────────────────────────────────────────
    _rule("OCK-140", "exposure", "critical", "Plaintext Cockpit exposed on the network", "CWE-319", "T1040",
          "AllowUnencrypted=true combined with a non-loopback listener: credentials for a root-capable console cross"
          " the network unencrypted.",
          "Disable AllowUnencrypted and/or bind cockpit.socket to 127.0.0.1 behind a TLS proxy."),
    _rule("OCK-141", "webservice", "medium", "UrlRoot set without Origins (proxy CSWSH risk)", "CWE-346", "T1185",
          "UrlRoot indicates a reverse-proxy deployment, but Origins is unset; the proxy's public origin will not be"
          " validated explicitly and operators frequently widen checks to make it work.",
          "Set Origins to the exact https:// origin of the proxy."),
    _rule("OCK-142", "hygiene", "low", "Leftover backup / editor copy of a Cockpit config", "CWE-530", "T1005",
          "Files such as cockpit.conf.bak, ~ or .orig may contain old, weaker settings and are easily read.",
          "Delete stale copies from /etc/cockpit."),
    _rule("OCK-150", "hygiene", "low", "File could not be read", "CWE-1188", "T1562",
          "A relevant file exists but could not be read; checks depending on it were skipped.",
          "Re-run with sufficient read privileges (the audit is read-only)."),
    _rule("OCK-151", "hygiene", "info", "Internal check error", "CWE-0", "",
          "An auditor subroutine raised an unexpected exception; other findings remain valid.",
          "Report the stack to the maintainer if reproducible."),
    _rule("OCK-152", "hygiene", "info", "Audit summary", "CWE-0", "",
          "Summary of the Cockpit configuration files that were analysed.",
          "—"),
    _rule("OCK-153", "hygiene", "info", "No Cockpit configuration found", "CWE-0", "",
          "None of the expected Cockpit files were found under the audit root.",
          "Point --root at the filesystem image that contains /etc/cockpit."),
])
