from __future__ import annotations


class QRCFError(Exception):
    pass


class InvalidParameterError(QRCFError):
    pass


class InvalidKeyError(QRCFError):
    pass


class AuthenticationError(QRCFError):
    pass


class TamperDetectedError(AuthenticationError):
    pass


class DecryptionError(QRCFError):
    pass


class EncodingError(QRCFError):
    pass


class UnsupportedAlgorithmError(QRCFError):
    pass


class InsecureOperationError(QRCFError):
    pass
