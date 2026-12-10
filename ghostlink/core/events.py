"""Structured security events for the Security Center and the audit log.

Event details never contain message content, private keys, or full fingerprints.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from dataclasses import dataclass, field


@dataclass(frozen=True)
class SecurityEvent:
    code: str
    detail: str = ""
    occurred_at: dt.datetime = field(default_factory=lambda: dt.datetime.now(dt.UTC))


EventSink = Callable[[SecurityEvent], None]


def emit(sink: EventSink | None, code: str, detail: str = "") -> None:
    if sink is not None:
        sink(SecurityEvent(code=code, detail=detail))
