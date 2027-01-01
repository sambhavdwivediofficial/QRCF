from __future__ import annotations

from qrcf.core.constants import LIBRARY_NAME, LIBRARY_VERSION


def _run(args) -> None:
    print(f"{LIBRARY_NAME} {LIBRARY_VERSION}")


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "version", help="Show QRCF version and environment information"
    )
    parser.set_defaults(handler=_run)
