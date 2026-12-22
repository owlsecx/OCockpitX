<h1 align="center">🦉 OCockpitX</h1>

<p align="center"><b>Cockpit Web Console Configuration Auditor</b><br/>
cockpit.conf · TLS certificates · socket exposure · PAM · polkit · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OWeb"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python%203.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCockpitX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only systems you own or are authorised to assess. OCockpitX is read-only and makes no network connections. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCockpitX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCockpitX audits a [Cockpit](https://cockpit-project.org/) web-console installation
**offline and read-only** — a live host or a mounted image via `--root`. It never runs
commands and never opens a network connection; it just reads the configuration and tells
you where the console is exposed or weakly configured. It even parses TLS certificates
with a built-in stdlib DER/X.509 parser. **Standard library only.**

---

## 💭 Why I built this

Cockpit is a lovely way to hand someone a web UI for a server — and a lovely way to
expose that server if the defaults aren't tightened. `AllowUnencrypted`, a wide-open
`Origins`, no idle timeout: each is a one-liner in `cockpit.conf` that quietly widens the
attack surface. I wanted to check those the way I'd check an SSH or TLS config, but
nothing existed that did it offline. The read-only, never-touch-the-network constraint is
deliberate: I run this against production hosts and mounted forensic images where
executing anything is out of the question. Writing my own DER parser was the stubborn
part — I didn't want a `cryptography` dependency just to read a cert's expiry on a box
that might not have it — and it means OCockpitX runs with nothing but Python.

---

## ✨ Features

- **cockpit.conf** — `AllowUnencrypted`, `Origins`, `LoginTo`, `AllowMultiHost`,
  `ProtocolHeader`, `ForwardedForHeader`, `MaxStartups`, `IdleTimeout`, `Banner`,
  auth schemes, and directive typos.
- **TLS (ws-certs.d)** — stdlib DER parser: expiry, key size, signature algorithm,
  self-signed detection, key-file permissions.
- **cockpit.socket / firewalld** — exposure checks.
- **cockpit.service overrides**, **PAM**, **polkit**, and the sudo "Administrative
  access" path.
- **machines.d**, stale files and read-error reporting.
- **Scoring** with CWE / ATT&CK references and remediation.
- **Reports** — TXT, Markdown, JSON, CSV, SARIF.
- **CI gates** — `--fail-on` / `--min-severity`.
- **`--list-rules`**, **`--explain RULE`**, and **`--template`** hardened baselines.
- **Self-test** — `--demo` (builds unsigned DER/X.509 fixtures).

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCockpitX` from the
[v1.0 release](https://github.com/owlsecx/OCockpitX/releases/tag/v1.0):

```bash
chmod +x OCockpitX
./OCockpitX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCockpitX.git
cd OCockpitX
python3 -m ocockpitx --help        # run in place
pip install .                  # or install the `ocockpitx` command
```

---

## 🚀 Usage

```bash
OCockpitX                                   # interactive menu
OCockpitX --scan                            # audit the local host
OCockpitX --root /mnt/image --scan          # audit a mounted image / offline root
OCockpitX --conf /etc/cockpit/cockpit.conf  # audit a single cockpit.conf
OCockpitX --scan -f sarif -o cockpit.sarif --fail-on high
OCockpitX --list-rules
OCockpitX --explain <RULE-ID>
OCockpitX --template conf                   # emit a hardened cockpit.conf
OCockpitX --demo                            # built-in self-test
OCockpitX --version
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`ocockpitx/`), standard library only:

```
LICENSE
README.md
pyproject.toml
.gitignore
OCockpitX.desktop
ocockpitx/
ocockpitx/__init__.py
ocockpitx/__main__.py
ocockpitx/ansi_colour_system.py
ocockpitx/auditor_registry.py
ocockpitx/cli_mode.py
ocockpitx/configuration.py
ocockpitx/entry_point.py
ocockpitx/finding_model.py
ocockpitx/hardened_templates.py
ocockpitx/interactive_modules.py
ocockpitx/knowledge_base.py
ocockpitx/loading.py
ocockpitx/menu.py
ocockpitx/misc.py
ocockpitx/path_helpers_root_aware.py
ocockpitx/rendering.py
ocockpitx/save_clipboard.py
ocockpitx/scoring_audit_orchestration.py
ocockpitx/ui_primitives.py
```

---

## 🔍 Transparency

OCockpitX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCockpitX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
