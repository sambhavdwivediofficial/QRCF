from __future__ import annotations

import platform
import sys


def _run(args) -> None:
    print(f"Python: {sys.version.split()[0]}")
    print(f"Implementation: {platform.python_implementation()}")
    print(f"Platform: {platform.platform()}")


def register(subparsers) -> None:
    parser = subparsers.add_parser("diagnostics", help="Run environment diagnostics")
    parser.set_defaults(handler=_run)
