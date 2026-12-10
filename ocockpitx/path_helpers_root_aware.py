from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .configuration import CONFIG

class Ctx:
    """Audit context: a filesystem root (live '/' or an offline image)."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Path = Path(root or "/").expanduser().resolve()

    def real(self, p: str) -> Path:
        p = (p or "").strip()
        if not p:
            return Path("")
        if p.startswith("/"):
            return self.root / p.lstrip("/")
        return self.root / p

    def display(self, real_path: Path) -> str:
        try:
            rel = real_path.relative_to(self.root)
            return "/" + str(rel)
        except ValueError:
            return str(real_path)


def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None


def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)


def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)


def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)


def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)


def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)


def host_scope(h: str) -> str:
    h = (h or "").strip().strip("[]")
    if "%" in h:
        h = h.split("%", 1)[0]
    if not h or h in ("0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0", "::0"):
        return "wildcard"
    if h.lower() in ("localhost", "localhost.localdomain", "ip6-localhost"):
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "hostname"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"


def tb(v: Any) -> Optional[bool]:
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in ("true", "1", "yes", "on", "enabled", "enable"):
        return True
    if s in ("false", "0", "no", "off", "disabled", "disable", "none", ""):
        return False
    return None


def as_int(v: Any, default: Optional[int] = None) -> Optional[int]:
    try:
        return int(str(v).strip().split()[0])
    except (ValueError, IndexError, TypeError):
        return default


def read_text(p: Path) -> Tuple[Optional[str], Optional[str]]:
    """Read a file as text; returns (text, error)."""
    try:
        raw = p.read_bytes()
    except OSError as e:
        return None, str(e)
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace"), None


def list_dir(p: Path, pattern: str = "*") -> List[Path]:
    try:
        if not p.is_dir():
            return []
        return sorted(x for x in p.glob(pattern) if x.is_file())
    except OSError:
        return []


_OID_NAMES = {
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.2.1": "ecPublicKey",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.3.14.3.2.29": "sha1WithRSA",
    "1.2.840.10040.4.3": "dsaWithSha1",
    "1.2.840.10040.4.1": "dsa",
    "1.3.101.112": "Ed25519",
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.10": "O", "2.5.4.11": "OU",
}


class DerCursor:
    def __init__(self, data: bytes, off: int = 0, end: Optional[int] = None) -> None:
        self.data = data
        self.off = off
        self.end = len(data) if end is None else end

    def remaining(self) -> int:
        return max(0, self.end - self.off)

    def read_tag_len(self) -> Tuple[int, int, int]:
        if self.off >= self.end:
            raise ValueError("DER truncated")
        start = self.off
        tag = self.data[self.off]; self.off += 1
        if tag & 0x1F == 0x1F:  # multi-byte tag — skip
            while self.off < self.end and self.data[self.off] & 0x80:
                self.off += 1
            if self.off < self.end:
                self.off += 1
        if self.off >= self.end:
            raise ValueError("DER length missing")
        lb = self.data[self.off]; self.off += 1
        if lb & 0x80:
            n = lb & 0x7F
            if n == 0 or self.off + n > self.end:
                raise ValueError("DER bad length")
            length = int.from_bytes(self.data[self.off:self.off + n], "big")
            self.off += n
        else:
            length = lb
        return tag, length, start

    def read_tlv(self) -> Tuple[int, bytes]:
        tag, length, _ = self.read_tag_len()
        if self.off + length > self.end:
            raise ValueError("DER overflow")
        val = self.data[self.off:self.off + length]
        self.off += length
        return tag, val

    def enter(self) -> "DerCursor":
        tag, length, _ = self.read_tag_len()
        if tag & 0x20 == 0:
            raise ValueError("expected constructed")
        sub = DerCursor(self.data, self.off, self.off + length)
        self.off += length
        return sub


def _der_oid(data: bytes) -> str:
    if not data:
        return ""
    first = data[0]
    parts = [str(first // 40), str(first % 40)]
    n = 0
    for b in data[1:]:
        n = (n << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(str(n)); n = 0
    return ".".join(parts)


def _der_time(data: bytes, tag: int) -> Optional[datetime]:
    try:
        s = data.decode("ascii")
        if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            yy = int(s[0:2]); year = 2000 + yy if yy < 50 else 1900 + yy
            return datetime(year, int(s[2:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]),
                            int(s[10:12]), tzinfo=timezone.utc)
        if tag == 0x18:  # GeneralizedTime
            return datetime(int(s[0:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]),
                            int(s[10:12]), int(s[12:14]), tzinfo=timezone.utc)
    except (ValueError, IndexError, UnicodeDecodeError):
        return None
    return None


def _dn_string(cur: DerCursor) -> str:
    parts = []
    while cur.remaining() > 0:
        try:
            rdn = cur.enter()
            while rdn.remaining() > 0:
                atv = rdn.enter()
                t, oid_b = atv.read_tlv()
                oid = _der_oid(oid_b) if t == 0x06 else ""
                t2, val = atv.read_tlv()
                name = _OID_NAMES.get(oid, oid)
                try:
                    s = val.decode("utf-8")
                except UnicodeDecodeError:
                    s = val.decode("latin-1", errors="replace")
                parts.append(name + "=" + s)
        except ValueError:
            break
    return ", ".join(parts)


def parse_x509_pem_or_der(raw: bytes) -> Dict[str, Any]:
    """Return cert metadata dict; empty on failure."""
    data = raw
    if b"-----BEGIN" in raw:
        m = re.search(br"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----",
                      raw, re.S)
        if not m:
            return {}
        try:
            data = base64.b64decode(re.sub(br"\s+", b"", m.group(1)))
        except binascii.Error:
            return {}
    info: Dict[str, Any] = {}
    try:
        top = DerCursor(data)
        cert = top.enter()          # Certificate SEQUENCE
        tbs = cert.enter()          # TBSCertificate
        if tbs.remaining() and tbs.data[tbs.off] == 0xA0:
            tbs.enter()
        # serial
        tbs.read_tlv()
        # signature algorithm
        sig = tbs.enter()
        t, oid_b = sig.read_tlv()
        info["sig_oid"] = _der_oid(oid_b) if t == 0x06 else ""
        info["sig_alg"] = _OID_NAMES.get(info["sig_oid"], info["sig_oid"])
        # issuer
        issuer_c = tbs.enter()
        info["issuer"] = _dn_string(issuer_c)
        # validity
        val = tbs.enter()
        t1, d1 = val.read_tlv(); t2, d2 = val.read_tlv()
        info["not_before"] = _der_time(d1, t1)
        info["not_after"] = _der_time(d2, t2)
        # subject
        sub_c = tbs.enter()
        info["subject"] = _dn_string(sub_c)
        # subjectPublicKeyInfo
        spki = tbs.enter()
        alg = spki.enter()
        t, aoid = alg.read_tlv()
        info["key_oid"] = _der_oid(aoid) if t == 0x06 else ""
        t, pkbits = spki.read_tlv()
        if t == 0x03 and len(pkbits) > 1:
            pk = pkbits[1:]  # skip unused-bits count
            if info["key_oid"] == "1.2.840.113549.1.1.1":  # RSA
                try:
                    pkc = DerCursor(pk).enter()
                    tt, mod = pkc.read_tlv()
                    if tt == 0x02:
                        mb = mod[1:] if mod and mod[0] == 0 else mod
                        info["key_bits"] = len(mb) * 8
                        info["key_type"] = "RSA"
                except ValueError:
                    pass
            elif info["key_oid"] == "1.2.840.10045.2.1":
                info["key_type"] = "EC"
                info["key_bits"] = max(0, (len(pk) - 1) * 4)  # rough
        info["self_signed"] = (info.get("issuer") or "") == (info.get("subject") or "") and bool(info.get("subject"))
    except (ValueError, IndexError):
        return {}
    return info


def load_cert_info(path: Path) -> Dict[str, Any]:
    try:
        return parse_x509_pem_or_der(path.read_bytes())
    except OSError:
        return {}


class IniFile:
    """Line-tracked INI document with duplicate detection (cockpit.conf, .pkla)."""

    def __init__(self, display: str = "") -> None:
        self.display = display
        self.sections: Dict[str, Dict[str, str]] = {}
        self.lines: Dict[Tuple[str, str], int] = {}
        self.section_lines: Dict[str, int] = {}
        self.duplicates: List[Tuple[str, str, int]] = []
        self.order: List[str] = []

    def section(self, name: str) -> Dict[str, str]:
        if name in self.sections:
            return self.sections[name]
        for sn, sd in self.sections.items():
            if sn.lower() == name.lower():
                return sd
        return {}

    def get(self, section: str, key: str, default: Optional[str] = None) -> Optional[str]:
        sec = self.section(section)
        if key in sec:
            return sec[key]
        for k, v in sec.items():
            if k.lower() == key.lower():
                return v
        return default

    def line(self, section: str, key: str) -> int:
        for (s, k), ln in self.lines.items():
            if s.lower() == section.lower() and k.lower() == key.lower():
                return ln
        return 0


def parse_ini(text: str, display: str = "") -> IniFile:
    doc = IniFile(display)
    cur = ""
    doc.sections[cur] = {}
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and "]" in line:
            cur = line[1:line.index("]")].strip()
            if cur not in doc.sections:
                doc.sections[cur] = {}
                doc.order.append(cur)
                doc.section_lines[cur] = i
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip()
            if k in doc.sections[cur]:
                doc.duplicates.append((cur, k, i))
            doc.sections[cur][k] = v
            doc.lines[(cur, k)] = i
    return doc


class UnitFile:
    """systemd unit / drop-in: ordered list of (section, key, value, line)."""

    def __init__(self, display: str, real: Path) -> None:
        self.display = display
        self.real = real
        self.items: List[Tuple[str, str, str, int]] = []

    def values(self, section: str, key: str) -> List[Tuple[str, int]]:
        return [(v, ln) for s, k, v, ln in self.items if s == section and k == key]


def parse_unit(text: str, display: str, real: Path) -> UnitFile:
    u = UnitFile(display, real)
    cur = ""
    pending = ""
    pending_ln = 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if pending:
            line = pending + " " + line.strip()
            i = pending_ln
            pending = ""
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        if s.endswith("\\"):
            pending = s[:-1].rstrip()
            pending_ln = i
            continue
        if s.startswith("[") and s.endswith("]"):
            cur = s[1:-1].strip()
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            u.items.append((cur, k.strip(), v.strip(), i))
    return u


class PamLine:
    def __init__(self, ptype: str, control: str, module: str, args: List[str], line: int, raw: str) -> None:
        self.ptype = ptype.lstrip("-")
        self.control = control
        self.module = module
        self.args = args
        self.line = line
        self.raw = raw

    @property
    def modname(self) -> str:
        return Path(self.module).name.replace(".so", "")


def parse_pam(text: str) -> List[PamLine]:
    out: List[PamLine] = []
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("@include"):
            parts = s.split()
            out.append(PamLine("@include", "include", parts[1] if len(parts) > 1 else "", [], i, s))
            continue
        ctrl_m = re.match(r"^(-?\w+)\s+(\[[^\]]*\]|\S+)\s+(\S+)\s*(.*)$", s)
        if not ctrl_m:
            continue
        out.append(PamLine(ctrl_m.group(1), ctrl_m.group(2), ctrl_m.group(3),
                           ctrl_m.group(4).split(), i, s))
    return out


def parse_listen(value: str) -> Tuple[str, Optional[int]]:
    """Return (host, port) for a systemd ListenStream value."""
    v = value.strip()
    if not v:
        return "", None
    if v.startswith("/") or v.startswith("@"):
        return "unix:" + v, None
    m = re.match(r"^\[([^\]]+)\]:(\d+)$", v)
    if m:
        return m.group(1), int(m.group(2))
    if re.fullmatch(r"\d+", v):
        return "", int(v)
    if v.count(":") == 1:
        h, p = v.rsplit(":", 1)
        return h, as_int(p)
    return v, None


def listen_scope(host: str) -> str:
    if host.startswith("unix:"):
        return "unix"
    if host == "":
        return "wildcard"
    return host_scope(host)


_VENDOR_SOCKETS = ("/usr/lib/systemd/system/cockpit.socket", "/lib/systemd/system/cockpit.socket")


_ADMIN_SOCKET = "/etc/systemd/system/cockpit.socket"


_SOCKET_DROPINS = ("/etc/systemd/system/cockpit.socket.d", "/run/systemd/system/cockpit.socket.d",
                   "/usr/lib/systemd/system/cockpit.socket.d")


_SERVICE_FILES = ("/etc/systemd/system/cockpit.service",)


_SERVICE_DROPINS = ("/etc/systemd/system/cockpit.service.d", "/run/systemd/system/cockpit.service.d")


class Install:
    """One Cockpit installation (live host or offline tree)."""

    def __init__(self, ctx: Ctx, conf_override: Optional[Path] = None) -> None:
        self.ctx = ctx
        self.conf_override = conf_override
        self.read_errors: List[Tuple[str, str]] = []
        self.conf: Optional[IniFile] = None
        self.conf_path: Optional[Path] = None
        self.conf_text: str = ""
        self.certs: List[Path] = []
        self.keys: List[Path] = []
        self.certs_dir: Path = ctx.real("/etc/cockpit/ws-certs.d")
        self.vendor_socket: Optional[UnitFile] = None
        self.admin_socket: Optional[UnitFile] = None
        self.socket_dropins: List[UnitFile] = []
        self.service_units: List[UnitFile] = []
        self.pam_path: Path = ctx.real("/etc/pam.d/cockpit")
        self.pam: Optional[List[PamLine]] = None
        self.pam_included: Dict[str, List[PamLine]] = {}
        self.disallowed_path: Path = ctx.real("/etc/cockpit/disallowed-users")
        self.disallowed: Optional[List[str]] = None
        self.polkit_rules: List[Tuple[Path, str]] = []
        self.pkla: List[Tuple[Path, IniFile]] = []
        self.sudoers: List[Tuple[Path, str]] = []
        self.machines: List[Tuple[Path, str]] = []
        self.zones: List[Tuple[Path, str]] = []
        self.stale: List[Path] = []
        self.listeners: List[Tuple[str, Optional[int], str, int]] = []
        self.files_seen: int = 0

    # -- helpers --------------------------------------------------
    def _read(self, p: Path) -> Optional[str]:
        txt, e = read_text(p)
        if e is not None:
            self.read_errors.append((self.ctx.display(p), e))
            return None
        self.files_seen += 1
        return txt

    def disp(self, p: Path) -> str:
        if self.conf_override is not None and p == self.conf_override:
            return str(p)
        return self.ctx.display(p)

    @property
    def present(self) -> bool:
        return bool(self.conf is not None or self.certs_dir.is_dir() or self.pam_path.exists()
                    or self.vendor_socket or self.admin_socket or self.socket_dropins
                    or self.ctx.real("/etc/cockpit").is_dir())

    def loopback_only(self) -> bool:
        if not self.listeners:
            return False
        return all(listen_scope(h) in ("loopback", "unix") for h, _p, _f, _l in self.listeners)

    def conf_get(self, section: str, key: str) -> Optional[str]:
        return self.conf.get(section, key) if self.conf else None

    def conf_line(self, section: str, key: str) -> int:
        return self.conf.line(section, key) if self.conf else 0

    # -- loading --------------------------------------------------
    def load(self) -> "Install":
        cp = self.conf_override or self.ctx.real("/etc/cockpit/cockpit.conf")
        if cp.is_file():
            t = self._read(cp)
            if t is not None:
                self.conf_path = cp
                self.conf_text = t
                self.conf = parse_ini(t, self.disp(cp))
        if self.conf_override is not None:
            return self
        cdir = self.ctx.real("/etc/cockpit")
        for p in list_dir(cdir):
            if re.search(r"(\.bak|\.orig|\.old|\.save|~|\.swp|\.rpmsave|\.dpkg-old)$", p.name):
                self.stale.append(p)
        for p in list_dir(self.certs_dir):
            if p.name.endswith(".cert") or p.name.endswith(".crt"):
                self.certs.append(p)
            elif p.name.endswith(".key"):
                self.keys.append(p)
        for vs in _VENDOR_SOCKETS:
            rp = self.ctx.real(vs)
            if rp.is_file() and self.vendor_socket is None:
                t = self._read(rp)
                if t is not None:
                    self.vendor_socket = parse_unit(t, vs, rp)
        rp = self.ctx.real(_ADMIN_SOCKET)
        if rp.is_file():
            t = self._read(rp)
            if t is not None:
                self.admin_socket = parse_unit(t, _ADMIN_SOCKET, rp)
        drop: Dict[str, Path] = {}
        for d in reversed(_SOCKET_DROPINS):
            for p in list_dir(self.ctx.real(d), "*.conf"):
                drop[p.name] = p
        for name in sorted(drop):
            t = self._read(drop[name])
            if t is not None:
                self.socket_dropins.append(parse_unit(t, self.ctx.display(drop[name]), drop[name]))
        for sf in _SERVICE_FILES:
            rp = self.ctx.real(sf)
            if rp.is_file():
                t = self._read(rp)
                if t is not None:
                    self.service_units.append(parse_unit(t, sf, rp))
        for d in _SERVICE_DROPINS:
            for p in list_dir(self.ctx.real(d), "*.conf"):
                t = self._read(p)
                if t is not None:
                    self.service_units.append(parse_unit(t, self.ctx.display(p), p))
        if not self.present:
            self._resolve_listeners()
            return self
        if self.pam_path.is_file():
            t = self._read(self.pam_path)
            if t is not None:
                self.pam = parse_pam(t)
                for pl in self.pam:
                    if pl.control in ("include", "substack") or pl.ptype == "@include":
                        name = pl.module if pl.ptype != "@include" else pl.module
                        self._load_pam_include(name, depth=0)
        if self.disallowed_path.is_file():
            t = self._read(self.disallowed_path)
            if t is not None:
                self.disallowed = [x.strip() for x in t.splitlines()
                                   if x.strip() and not x.strip().startswith("#")]
        if CONFIG.get("check_polkit", True):
            for d in ("/etc/polkit-1/rules.d", "/usr/share/polkit-1/rules.d"):
                for p in list_dir(self.ctx.real(d), "*.rules"):
                    t = self._read(p)
                    if t is not None:
                        self.polkit_rules.append((p, t))
            for d in ("/etc/polkit-1/localauthority", "/var/lib/polkit-1/localauthority"):
                base = self.ctx.real(d)
                if base.is_dir():
                    try:
                        found = sorted(base.rglob("*.pkla"))
                    except OSError:
                        found = []
                    for p in found[: int(CONFIG.get("max_files", 800))]:
                        t = self._read(p)
                        if t is not None:
                            self.pkla.append((p, parse_ini(t, self.ctx.display(p))))
        if CONFIG.get("check_sudo", True):
            sp = self.ctx.real("/etc/sudoers")
            if sp.is_file():
                t = self._read(sp)
                if t is not None:
                    self.sudoers.append((sp, t))
            for p in list_dir(self.ctx.real("/etc/sudoers.d")):
                if "." in p.name or p.name.endswith("~"):
                    continue
                t = self._read(p)
                if t is not None:
                    self.sudoers.append((p, t))
        for p in list_dir(self.ctx.real("/etc/cockpit/machines.d"), "*.json"):
            t = self._read(p)
            if t is not None:
                self.machines.append((p, t))
        if CONFIG.get("check_firewalld", True):
            for p in list_dir(self.ctx.real("/etc/firewalld/zones"), "*.xml"):
                t = self._read(p)
                if t is not None:
                    self.zones.append((p, t))
        self._resolve_listeners()
        return self

    def _load_pam_include(self, name: str, depth: int) -> None:
        if depth > 3 or not name or name in self.pam_included:
            return
        p = self.ctx.real("/etc/pam.d/" + Path(name).name)
        if not p.is_file():
            return
        txt, e = read_text(p)
        if txt is None:
            return
        lines = parse_pam(txt)
        self.pam_included[name] = lines
        for pl in lines:
            if pl.control in ("include", "substack") or pl.ptype == "@include":
                self._load_pam_include(pl.module, depth + 1)

    def _resolve_listeners(self) -> None:
        """Compute effective ListenStream set the way systemd merges units + drop-ins."""
        eff: List[Tuple[str, Optional[int], str, int]] = []
        base = self.admin_socket or self.vendor_socket
        if base is not None:
            for v, ln in base.values("Socket", "ListenStream"):
                if v == "":
                    eff = []
                    continue
                h, p = parse_listen(v)
                eff.append((h, p, base.display, ln))
        elif self.present:
            eff.append(("", 9090, "(packaged default cockpit.socket)", 0))
        for d in self.socket_dropins:
            for v, ln in d.values("Socket", "ListenStream"):
                if v == "":
                    eff = []
                    continue
                h, p = parse_listen(v)
                eff.append((h, p, d.display, ln))
        self.listeners = eff

    def all_pam_lines(self) -> List[PamLine]:
        out = list(self.pam or [])
        for lines in self.pam_included.values():
            out.extend(lines)
        return out
