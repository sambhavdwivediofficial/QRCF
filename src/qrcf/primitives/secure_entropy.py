from __future__ import annotations

import os

from qrcf.core.exceptions import InvalidParameterError


def random_bytes(length: int) -> bytes:
    if length < 0:
        raise InvalidParameterError("length must not be negative")
    return os.urandom(length)
