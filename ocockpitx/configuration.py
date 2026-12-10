from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .ui_primitives import err

_APP_DIR      = Path.home() / "OCockpitX"


_CONFIG_FILE  = _APP_DIR / "config.json"


_DEFAULT_CONFIG: Dict[str, Any] = {
    "min_severity":       "info",
    "fail_on":            "none",
    "max_files":          800,
    "check_perms":        True,
    "check_polkit":       True,
    "check_sudo":         True,
    "check_firewalld":    True,
    "cert_warn_days":     30,
    "min_rsa_bits":       2048,
    "max_cert_days":      398,
    "max_idle_minutes":   30,
    "max_startups_full":  60,
    "show_secrets":       False,
    "save_dir":           str(_APP_DIR),
    "root":               "/",
}


def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg


def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False


CONFIG: Dict[str, Any] = load_config()
