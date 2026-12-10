import pytest

from ghostlink.core.errors import ValidationError
from ghostlink.security.validation import (
    MAX_DISPLAY_NAME_LENGTH,
    MAX_PASSPHRASE_LENGTH,
    MIN_PASSPHRASE_LENGTH,
    normalize_display_name,
    validate_passphrase,
)


def test_display_name_is_trimmed() -> None:
    assert normalize_display_name("  Alice  ") == "Alice"


def test_display_name_is_nfc_normalized() -> None:
    decomposed = "é"  # "e" followed by a combining acute accent
    assert normalize_display_name(decomposed) == "é"


@pytest.mark.parametrize("bad", ["", "   ", "\t\n"])
def test_empty_display_name_is_rejected(bad: str) -> None:
    with pytest.raises(ValidationError):
        normalize_display_name(bad)


def test_display_name_length_limit() -> None:
    assert normalize_display_name("a" * MAX_DISPLAY_NAME_LENGTH)
    with pytest.raises(ValidationError):
        normalize_display_name("a" * (MAX_DISPLAY_NAME_LENGTH + 1))


@pytest.mark.parametrize("bad", ["bob\x00", "bob​", "bo‮b", "bo\nb", "bo\tb"])
def test_control_and_invisible_characters_inside_a_name_are_rejected(bad: str) -> None:
    with pytest.raises(ValidationError):
        normalize_display_name(bad)


def test_outer_whitespace_is_trimmed_not_rejected() -> None:
    # Trimmed whitespace cannot hide content, so only inner control characters are refused.
    assert normalize_display_name("bob\n") == "bob"


def test_display_name_must_be_text() -> None:
    with pytest.raises(ValidationError):
        normalize_display_name(42)


def test_passphrase_minimum_length() -> None:
    assert validate_passphrase("x" * MIN_PASSPHRASE_LENGTH)
    with pytest.raises(ValidationError):
        validate_passphrase("x" * (MIN_PASSPHRASE_LENGTH - 1))


def test_passphrase_maximum_length() -> None:
    with pytest.raises(ValidationError):
        validate_passphrase("x" * (MAX_PASSPHRASE_LENGTH + 1))


def test_passphrase_is_nfc_normalized() -> None:
    composed = "café" + "x" * MIN_PASSPHRASE_LENGTH
    decomposed = "café" + "x" * MIN_PASSPHRASE_LENGTH
    assert validate_passphrase(decomposed) == composed


def test_passphrase_must_be_text() -> None:
    with pytest.raises(ValidationError):
        validate_passphrase(b"bytes are not accepted")  # type: ignore[arg-type]


from ghostlink.security.validation import MAX_MESSAGE_CHARS, normalize_message_body  # noqa: E402


def test_message_is_trimmed_and_kept_otherwise() -> None:
    assert normalize_message_body("  hi there  ") == "hi there"


def test_message_keeps_newlines_and_tabs() -> None:
    assert normalize_message_body("a\nb\tc") == "a\nb\tc"


def test_message_keeps_zero_width_joiner_for_emoji_sequences() -> None:
    family = "\U0001f468‍\U0001f469‍\U0001f467"
    assert normalize_message_body(family) == family


@pytest.mark.parametrize("bad", ["", "   ", "a\x00b", "rtl‮override", "a​b", "x﻿y"])
def test_message_refuses_control_and_hidden_characters(bad: str) -> None:
    with pytest.raises(ValidationError):
        normalize_message_body(bad)


def test_message_length_limit() -> None:
    assert normalize_message_body("x" * MAX_MESSAGE_CHARS)
    with pytest.raises(ValidationError):
        normalize_message_body("x" * (MAX_MESSAGE_CHARS + 1))


def test_message_must_be_text() -> None:
    with pytest.raises(ValidationError):
        normalize_message_body(b"bytes")  # type: ignore[arg-type]
