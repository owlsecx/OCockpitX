# OCockpitX — Cockpit Web Console Configuration Auditor
# Offline, read-only audit of a Cockpit installation (live host or a
# mounted image via --root): cockpit.conf, ws-certs.d, cockpit.socket,
# PAM and polkit. Checks TLS, Origins, LoginTo, IdleTimeout, banner,
# auth schemes and network exposure. Never runs commands or touches the
# network. Standard library only, with a built-in DER/X.509 parser.

__version__ = "1.0.1"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
