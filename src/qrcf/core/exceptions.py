from __future__ import annotations


class QRCFError(Exception):
    """Base class for every exception raised by QRCF."""


class InvalidParameterError(QRCFError):
    """Raised when a cryptographic parameter (key size, nonce size,
    parameter set, etc.) does not match what the operation requires."""


class InvalidKeyError(QRCFError):
    """Raised when a key is malformed, the wrong length, or otherwise not
    usable by the algorithm it is passed to."""


class AuthenticationError(QRCFError):
    """Raised when an authentication tag (GCM, Poly1305, or a signature)
    fails verification. Callers must treat this as 'reject the data',
    never as a partial or best-effort success."""


class TamperDetectedError(AuthenticationError):
    """Raised specifically when ciphertext or associated data has been
    modified after encryption. Subclasses AuthenticationError so existing
    handlers that catch that still work."""


class DecryptionError(QRCFError):
    """Raised when decryption cannot proceed or produce a trustworthy
    plaintext, for a reason other than authentication failure (e.g.
    malformed ciphertext framing)."""


class EncodingError(QRCFError):
    """Raised when serializing or deserializing keys, ciphertexts, or
    signatures fails (bad length, bad format, unknown version byte)."""


class UnsupportedAlgorithmError(QRCFError):
    """Raised when an algorithm or parameter-set identifier is requested
    that this build of QRCF does not implement."""


class InsecureOperationError(QRCFError):
    """Raised when an operation would otherwise have to silently fall back
    to a weaker or experimental implementation in place of the one the
    caller asked for. QRCF never does that silently; it raises instead."""
