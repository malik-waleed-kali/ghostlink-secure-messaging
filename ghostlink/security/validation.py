"""Validation for user-supplied text: display names and passphrases.

Both are normalized to Unicode NFC so the same visible text always produces the same
bytes, regardless of the keyboard or operating system that typed it.
"""

from __future__ import annotations

import unicodedata

from ghostlink.core.errors import ValidationError

MAX_DISPLAY_NAME_LENGTH = 32
MIN_PASSPHRASE_LENGTH = 12
MAX_PASSPHRASE_LENGTH = 1024


def normalize_display_name(raw: object) -> str:
    """Return a cleaned display name, or raise ValidationError.

    Leading and trailing whitespace is trimmed. Control and invisible characters anywhere
    inside the name are rejected rather than removed, so a name cannot hide content or
    imitate another name with invisible characters.
    """
    if not isinstance(raw, str):
        raise ValidationError("display name must be text")
    name = unicodedata.normalize("NFC", raw).strip()
    if not name:
        raise ValidationError("display name cannot be empty")
    if len(name) > MAX_DISPLAY_NAME_LENGTH:
        raise ValidationError(f"display name must be at most {MAX_DISPLAY_NAME_LENGTH} characters")
    for char in name:
        # Unicode categories Cc, Cf, Cs, Co, Cn: control, format, surrogate, private, unassigned.
        if unicodedata.category(char).startswith("C"):
            raise ValidationError("display name contains control or invisible characters")
    return name


MAX_MESSAGE_CHARS = 4000
_ALLOWED_CONTROL = frozenset({"\n", "\t"})
# Zero-width joiner and non-joiner are needed for some scripts and emoji sequences.
_ALLOWED_FORMAT = frozenset({"‌", "‍"})


def normalize_message_body(raw: object) -> str:
    """Return a cleaned chat message body, or raise ValidationError.

    Newlines and tabs are kept. Other control characters and all format characters are
    rejected, including bidirectional overrides, which can make text read differently from
    the order it is stored in.
    """
    if not isinstance(raw, str):
        raise ValidationError("message must be text")
    body = unicodedata.normalize("NFC", raw).strip()
    if not body:
        raise ValidationError("message cannot be empty")
    if len(body) > MAX_MESSAGE_CHARS:
        raise ValidationError(f"message must be at most {MAX_MESSAGE_CHARS} characters")
    for char in body:
        if char in _ALLOWED_CONTROL or char in _ALLOWED_FORMAT:
            continue
        if unicodedata.category(char) in {"Cc", "Cf", "Cs", "Co", "Cn"}:
            raise ValidationError("message contains control or hidden characters")
    return body


def validate_passphrase(raw: object) -> str:
    """Return the NFC-normalized passphrase, or raise ValidationError.

    Length is counted in characters after normalization. The passphrase is never logged
    or echoed back in error messages.
    """
    if not isinstance(raw, str):
        raise ValidationError("passphrase must be text")
    passphrase = unicodedata.normalize("NFC", raw)
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise ValidationError(f"passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters")
    if len(passphrase) > MAX_PASSPHRASE_LENGTH:
        raise ValidationError(f"passphrase must be at most {MAX_PASSPHRASE_LENGTH} characters")
    return passphrase
