from __future__ import annotations

import logging

_CONFIGURED = False


def _configure_once() -> None:
    global _CONFIGURED
    if _CONFIGURED:
        return
    handler = logging.StreamHandler()
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    root = logging.getLogger("qrcf")
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    root.propagate = False
    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    """Return a logger under the 'qrcf' namespace. Always use this instead
    of logging.getLogger() directly inside the package."""
    _configure_once()
    return logging.getLogger(f"qrcf.{name}")


def redact(_value: object) -> str:
    """Placeholder to use in place of any secret (key, plaintext, shared
    secret, password) that would otherwise appear in a log message.

    Usage: logger.info("derived session key: %s", redact(key))
    """
    return "<redacted>"
