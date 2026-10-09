from __future__ import annotations

import json
import sys
from datetime import date, datetime, timezone
from typing import Any, Protocol, TextIO


class EventSink(Protocol):
    def emit(self, event_type: str, payload: dict[str, Any]) -> None: ...


class JsonLineEventSink:
    """Write one machine-readable event per line for the Electron process."""

    def __init__(self, stream: TextIO | None = None) -> None:
        self._stream = stream or sys.stdout

    def emit(self, event_type: str, payload: dict[str, Any]) -> None:
        event = {
            "type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "payload": payload,
        }
        print(
            json.dumps(event, default=_json_default, separators=(",", ":")),
            file=self._stream,
            flush=True,
        )


def _json_default(value: object) -> str:
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")
