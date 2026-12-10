from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from .ansi_colour_system import C, color
from .configuration import CONFIG, _APP_DIR
from .rendering import EXPORTERS
from .ui_primitives import err, info, ok, warn

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        try:
            save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        except EOFError:
            return
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    try:
        loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    except EOFError:
        loc_ch = "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        try:
            custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        except EOFError:
            custom = ""
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    try:
        fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    except EOFError:
        fname_r = ""
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        try:
            ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        except EOFError:
            ow = "n"
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)


def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False


def offer_export(result: Dict[str, Any], label: str = "") -> None:
    if not result or not result.get("reports"):
        return
    print()
    try:
        if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
            return
    except EOFError:
        return
    print()
    keys = list(EXPORTERS)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k.upper()}")
    try:
        ch = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    except EOFError:
        ch = "1"
    try:
        fmt = keys[int(ch) - 1]
    except (ValueError, IndexError):
        warn("Invalid choice — using TXT.")
        fmt = "txt"
    fn, ext = EXPORTERS[fmt]
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = "ocockpitx-" + (label or "audit") + "-" + ts
    data = fn(result)
    offer_save(data, base + ext, ask_first=False)


def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(s).name or "audit")[:60]
