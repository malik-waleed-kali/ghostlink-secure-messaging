import asyncio
import json
import struct

import pytest

from ghostlink.core.errors import ConnectionClosedError, ProtocolError
from ghostlink.core.protocol import (
    MAX_FRAME_BYTES,
    Message,
    ack_message,
    bye,
    chat_message,
    decode,
    encode,
    hello,
    pair_card,
    pair_result,
    ping,
    pong,
    read_message,
)


def _body(obj: object) -> bytes:
    return json.dumps(obj).encode("utf-8")


def test_hello_round_trip() -> None:
    frame = encode(hello("Alice"))
    (length,) = struct.unpack(">I", frame[:4])
    assert length == len(frame) - 4
    message = decode(frame[4:])
    assert message.type == "hello"
    assert message.fields == {"version": 1, "display_name": "Alice"}


def test_bye_and_pair_result_round_trip() -> None:
    assert decode(encode(bye())[4:]).type == "bye"
    result = decode(encode(pair_result(True))[4:])
    assert result.fields == {"accepted": True}


def test_pair_card_round_trip() -> None:
    message = decode(encode(pair_card("Bob", "-----BEGIN CERTIFICATE-----"))[4:])
    assert message.fields["certificate"].startswith("-----BEGIN")


@pytest.mark.parametrize(
    "obj",
    [
        {"type": "chat", "text": "hi"},  # unknown type
        {"type": 7},
        {"version": 1, "display_name": "x"},  # missing type
        ["not", "an", "object"],
        {"type": "bye", "unexpected": 1},  # extra field
        {"type": "hello", "version": 1},  # missing field
        {"type": "hello", "version": 2, "display_name": "x"},  # wrong version
        {"type": "hello", "version": True, "display_name": "x"},  # bool is not a version
        {"type": "hello", "version": 1, "display_name": "bad​name"},
        {"type": "hello", "version": 1, "display_name": ""},
        {"type": "pair_result", "accepted": "yes"},  # not a bool
        {"type": "pair_card", "version": 1, "display_name": "x", "certificate": 5},
    ],
)
def test_malformed_messages_are_rejected(obj: object) -> None:
    with pytest.raises(ProtocolError):
        decode(_body(obj))


def test_non_utf8_body_is_rejected() -> None:
    with pytest.raises(ProtocolError):
        decode(b"\xff\xfe\xfd")


def test_non_json_body_is_rejected() -> None:
    with pytest.raises(ProtocolError):
        decode(b"{not json")


def test_oversized_body_is_rejected_on_decode() -> None:
    with pytest.raises(ProtocolError):
        decode(b"{" + b" " * MAX_FRAME_BYTES + b"}")


def test_oversized_message_is_rejected_on_encode() -> None:
    oversized = "A" * (MAX_FRAME_BYTES + 1)
    with pytest.raises(ProtocolError):
        encode(Message("pair_card", {"version": 1, "display_name": "x", "certificate": oversized}))


def test_unknown_type_is_rejected_on_encode() -> None:
    with pytest.raises(ProtocolError):
        encode(Message("file_drop", {}))


def _reader_with(data: bytes) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    return reader


def test_read_message_from_stream() -> None:
    async def scenario() -> Message:
        return await read_message(_reader_with(encode(hello("Carol"))))

    message = asyncio.run(scenario())
    assert message.fields["display_name"] == "Carol"


@pytest.mark.parametrize("length", [0, MAX_FRAME_BYTES + 1, 0xFFFFFFFF])
def test_read_rejects_out_of_bounds_length_before_reading_body(length: int) -> None:
    async def scenario() -> None:
        await read_message(_reader_with(struct.pack(">I", length)))

    with pytest.raises(ProtocolError, match="out of bounds"):
        asyncio.run(scenario())


def test_read_reports_truncated_stream_as_closed_connection() -> None:
    frame = encode(hello("Dave"))

    async def scenario() -> None:
        await read_message(_reader_with(frame[:-3]))

    with pytest.raises(ConnectionClosedError):
        asyncio.run(scenario())


def test_read_of_empty_stream_is_closed_connection() -> None:
    async def scenario() -> None:
        await read_message(_reader_with(b""))

    with pytest.raises(ConnectionClosedError):
        asyncio.run(scenario())


# --- Chat, ack, and keepalive messages ----------------------------------------------------

GOOD_ID = "ab" * 16
GOOD_TIME = "2026-12-10T10:00:00.000+00:00"


def _chat_obj(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "type": "chat",
        "id": GOOD_ID,
        "seq": 0,
        "sent_at": GOOD_TIME,
        "body": "hello",
    }
    base.update(overrides)
    return base


def test_chat_round_trip() -> None:
    message = decode(encode(chat_message(GOOD_ID, 3, GOOD_TIME, "hi there"))[4:])
    assert message.type == "chat"
    assert message.fields == {"id": GOOD_ID, "seq": 3, "sent_at": GOOD_TIME, "body": "hi there"}


def test_ack_ping_pong_round_trip() -> None:
    assert decode(encode(ack_message(GOOD_ID))[4:]).fields == {"id": GOOD_ID}
    assert decode(encode(ping())[4:]).type == "ping"
    assert decode(encode(pong())[4:]).type == "pong"


@pytest.mark.parametrize(
    "overrides",
    [
        {"id": "XYZ"},  # not 32 lowercase hex characters
        {"id": "AB" * 16},  # uppercase is not canonical
        {"id": 12},
        {"seq": -1},
        {"seq": 2**53},
        {"seq": True},  # bool is not a sequence number
        {"seq": "1"},
        {"sent_at": "yesterday"},
        {"sent_at": "2026-12-10T10:00:00"},  # no time zone
        {"sent_at": "2026-12-10T10:00:00+00:00" + "x" * 40},
        {"body": ""},
        {"body": "   "},
        {"body": "x" * 4001},
        {"body": "trick‮order"},
        {"body": 7},
    ],
)
def test_malformed_chat_fields_are_rejected(overrides: dict[str, object]) -> None:
    with pytest.raises(ProtocolError):
        decode(_body(_chat_obj(**overrides)))


def test_chat_with_extra_field_is_rejected() -> None:
    with pytest.raises(ProtocolError):
        decode(_body(_chat_obj(extra="smuggled")))


def test_hello_is_not_a_chat_message_type_for_chat_fields() -> None:
    with pytest.raises(ProtocolError):
        decode(_body({"type": "ack", "id": GOOD_ID, "body": "smuggled"}))
