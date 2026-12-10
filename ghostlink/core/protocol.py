"""Control-message framing: a 4-byte big-endian length, then a UTF-8 JSON object.

Each frame is size-checked before its body is read. Each message is checked against a
strict per-type schema before application code sees it. Unknown message types and unknown
or missing fields are rejected, never ignored.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import re
import struct
from dataclasses import dataclass, field
from typing import Any

from ghostlink.core.errors import ConnectionClosedError, ProtocolError, ValidationError
from ghostlink.security.validation import normalize_display_name, normalize_message_body

PROTOCOL_VERSION = 1
MAX_FRAME_BYTES = 16 * 1024
MAX_CERTIFICATE_CHARS = 8 * 1024
MAX_SEQUENCE = 2**53 - 1  # largest integer JSON readers handle exactly
_LENGTH = struct.Struct(">I")
_MESSAGE_ID = re.compile(r"[0-9a-f]{32}")

SCHEMAS: dict[str, frozenset[str]] = {
    "hello": frozenset({"version", "display_name"}),
    "pair_card": frozenset({"version", "display_name", "certificate"}),
    "pair_result": frozenset({"accepted"}),
    "chat": frozenset({"id", "seq", "sent_at", "body"}),
    "ack": frozenset({"id"}),
    "ping": frozenset(),
    "pong": frozenset(),
    "file_offer": frozenset({"id", "name", "size", "sha256"}),
    "file_response": frozenset({"id", "accepted"}),
    "file_chunk": frozenset({"id", "seq", "data"}),
    "file_end": frozenset({"id"}),
    "file_result": frozenset({"id", "ok", "reason"}),
    "file_abort": frozenset({"id", "reason"}),
    "bye": frozenset(),
}

MAX_FILE_BYTES = 2**40  # protocol ceiling; the receiver applies its own, lower limit
MAX_NAME_CHARS = 512
MAX_CHUNK_TEXT_CHARS = 12_000  # 8 KiB of data in base64, plus headroom
MAX_REASON_CHARS = 64
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Message:
    type: str
    fields: dict[str, Any] = field(default_factory=dict)


def hello(display_name: str) -> Message:
    return Message("hello", {"version": PROTOCOL_VERSION, "display_name": display_name})


def pair_card(display_name: str, certificate_pem: str) -> Message:
    return Message(
        "pair_card",
        {
            "version": PROTOCOL_VERSION,
            "display_name": display_name,
            "certificate": certificate_pem,
        },
    )


def pair_result(accepted: bool) -> Message:
    return Message("pair_result", {"accepted": accepted})


def bye() -> Message:
    return Message("bye", {})


def ping() -> Message:
    return Message("ping", {})


def pong() -> Message:
    return Message("pong", {})


def chat_message(message_id: str, seq: int, sent_at: str, body: str) -> Message:
    return Message("chat", {"id": message_id, "seq": seq, "sent_at": sent_at, "body": body})


def ack_message(message_id: str) -> Message:
    return Message("ack", {"id": message_id})


def file_offer(message_id: str, name: str, size: int, sha256: str) -> Message:
    return Message(
        "file_offer",
        {"id": message_id, "name": name, "size": size, "sha256": sha256},
    )


def file_response(message_id: str, accepted: bool) -> Message:
    return Message("file_response", {"id": message_id, "accepted": accepted})


def file_chunk(message_id: str, seq: int, data_b64: str) -> Message:
    return Message("file_chunk", {"id": message_id, "seq": seq, "data": data_b64})


def file_end(message_id: str) -> Message:
    return Message("file_end", {"id": message_id})


def file_result(message_id: str, ok: bool, reason: str) -> Message:
    return Message("file_result", {"id": message_id, "ok": ok, "reason": reason})


def file_abort(message_id: str, reason: str) -> Message:
    return Message("file_abort", {"id": message_id, "reason": reason})


def encode(message: Message) -> bytes:
    if message.type not in SCHEMAS:
        raise ProtocolError("unknown message type")
    body = json.dumps(
        {"type": message.type, **message.fields},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    if len(body) > MAX_FRAME_BYTES:
        raise ProtocolError("message is too large to send")
    return _LENGTH.pack(len(body)) + body


def decode(body: bytes) -> Message:
    if len(body) > MAX_FRAME_BYTES:
        raise ProtocolError("frame is too large")
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("frame is not UTF-8 JSON") from exc
    if not isinstance(parsed, dict):
        raise ProtocolError("frame must be a JSON object")

    msg_type = parsed.pop("type", None)
    if not isinstance(msg_type, str) or msg_type not in SCHEMAS:
        raise ProtocolError("unknown message type")
    if set(parsed) != SCHEMAS[msg_type]:
        raise ProtocolError(f"fields do not match the schema for '{msg_type}'")
    _check_values(parsed)
    return Message(msg_type, parsed)


def _check_values(fields_: dict[str, Any]) -> None:
    if "version" in fields_:
        version = fields_["version"]
        # type() is used so that True/False, which are ints in Python, are rejected.
        if type(version) is not int or version != PROTOCOL_VERSION:
            raise ProtocolError("unsupported protocol version")
    if "display_name" in fields_:
        try:
            fields_["display_name"] = normalize_display_name(fields_["display_name"])
        except ValidationError as exc:
            raise ProtocolError("invalid display name") from exc
    if "certificate" in fields_:
        certificate = fields_["certificate"]
        if not isinstance(certificate, str) or len(certificate) > MAX_CERTIFICATE_CHARS:
            raise ProtocolError("invalid certificate field")
    if "accepted" in fields_ and type(fields_["accepted"]) is not bool:
        raise ProtocolError("invalid accepted field")
    if "id" in fields_:
        if not isinstance(fields_["id"], str) or not _MESSAGE_ID.fullmatch(fields_["id"]):
            raise ProtocolError("invalid message id")
    if "seq" in fields_:
        seq = fields_["seq"]
        if type(seq) is not int or not 0 <= seq <= MAX_SEQUENCE:
            raise ProtocolError("invalid sequence number")
    if "sent_at" in fields_:
        fields_["sent_at"] = _check_timestamp(fields_["sent_at"])
    if "body" in fields_:
        try:
            fields_["body"] = normalize_message_body(fields_["body"])
        except ValidationError as exc:
            raise ProtocolError("invalid message body") from exc
    if "name" in fields_:
        name = fields_["name"]
        if not isinstance(name, str) or not name or len(name) > MAX_NAME_CHARS:
            raise ProtocolError("invalid file name")
    if "size" in fields_:
        size = fields_["size"]
        if type(size) is not int or not 0 <= size <= MAX_FILE_BYTES:
            raise ProtocolError("invalid file size")
    if "sha256" in fields_:
        digest = fields_["sha256"]
        if not isinstance(digest, str) or not _SHA256_HEX.fullmatch(digest):
            raise ProtocolError("invalid file digest")
    if "data" in fields_:
        data = fields_["data"]
        if not isinstance(data, str) or len(data) > MAX_CHUNK_TEXT_CHARS:
            raise ProtocolError("invalid chunk data")
    if "ok" in fields_ and type(fields_["ok"]) is not bool:
        raise ProtocolError("invalid ok field")
    if "reason" in fields_:
        reason = fields_["reason"]
        if not isinstance(reason, str) or len(reason) > MAX_REASON_CHARS:
            raise ProtocolError("invalid reason field")


def _check_timestamp(value: object) -> str:
    if not isinstance(value, str) or len(value) > 40:
        raise ProtocolError("invalid timestamp")
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError as exc:
        raise ProtocolError("invalid timestamp") from exc
    if parsed.tzinfo is None:
        raise ProtocolError("timestamp must include a time zone")
    return value


async def read_message(reader: asyncio.StreamReader) -> Message:
    try:
        header = await reader.readexactly(_LENGTH.size)
        (length,) = _LENGTH.unpack(header)
        if length == 0 or length > MAX_FRAME_BYTES:
            raise ProtocolError("frame length is out of bounds")
        body = await reader.readexactly(length)
    except asyncio.IncompleteReadError as exc:
        raise ConnectionClosedError("connection closed while reading") from exc
    except OSError as exc:
        raise ConnectionClosedError("connection failed while reading") from exc
    return decode(body)


async def write_message(writer: asyncio.StreamWriter, message: Message) -> None:
    data = encode(message)
    try:
        writer.write(data)
        await writer.drain()
    except OSError as exc:
        raise ConnectionClosedError("connection failed while sending") from exc
