"""Event output. The command-line engine prints one JSON event per line."""

from __future__ import annotations

import json
import sys
from datetime import UTC, date, datetime
from typing import Any, Protocol, TextIO


class EventSink(Protocol):
    """Receives engine events; the Qt app passes its own implementation."""

    def emit(self, event_type: str, payload: dict[str, Any]) -> None: ...


class JsonLineEventSink:
    """Print each event as one JSON line (stdout by default) for any reading program."""

    def __init__(self, stream: TextIO | None = None) -> None:
        self._stream = stream or sys.stdout

    def emit(self, event_type: str, payload: dict[str, Any]) -> None:
        event = {
            "type": event_type,
            "timestamp": datetime.now(UTC).isoformat(),
            "payload": payload,
        }
        print(
            json.dumps(event, default=json_default, separators=(",", ":")),
            file=self._stream,
            flush=True,
        )


def json_default(value: object) -> str:
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")
