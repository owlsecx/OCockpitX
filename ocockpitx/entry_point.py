from __future__ import annotations

import sys

from . import __website__
from .ansi_colour_system import C, color
from .cli_mode import cli_main
from .menu import main_menu

def main() -> None:
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] interrupted", file=sys.stderr)
            sys.exit(130)
    try:
        main_menu()
    except KeyboardInterrupt:
        print(color(f"\n\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
        sys.exit(0)
