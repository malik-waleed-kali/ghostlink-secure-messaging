"""Error hierarchy shared by core, security, and UI code.

Callers catch GhostLinkError to handle every expected failure; anything else is a bug.
"""


class GhostLinkError(Exception):
    """Base class for all expected GhostLink failures."""


class ValidationError(GhostLinkError):
    """User-supplied input failed a validation rule."""


class CertificateError(GhostLinkError):
    """A certificate is malformed, has the wrong type, or is outside its validity window."""


class KeyStorageError(GhostLinkError):
    """Sealed key material could not be written, read, or opened."""


class IdentityError(GhostLinkError):
    """An identity is missing, inconsistent, or could not be loaded."""


class ProtocolError(GhostLinkError):
    """A peer sent a frame that breaks the message schema or size rules."""


class ConnectionClosedError(GhostLinkError):
    """The connection ended, or was reset, while a message was being sent or read."""


class SecureConnectionError(GhostLinkError):
    """A connection could not be authenticated, or a verified session failed."""


class PairingError(GhostLinkError):
    """Pairing failed or was attempted against an invalid peer."""


class TrustStoreError(GhostLinkError):
    """The trusted-contact store rejected an operation."""


class FileTransferError(GhostLinkError):
    """A file could not be offered, sent, received, or verified."""
