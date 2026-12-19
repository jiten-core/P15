from __future__ import annotations

from abc import ABC, abstractmethod
from collections import deque
import json
import os
from pathlib import Path
from typing import Any, Iterator

from .schema import EventValidationError, normalize_event

QUEUE_STATE_VERSION = 1


class Broker(ABC):
    """Minimal durable queue / broker interface for passive metadata events."""

    @abstractmethod
    def publish(self, event: dict[str, Any]) -> bool:
        """Offer an event; return False when capacity rejected/dropped it."""

    @abstractmethod
    def consume(self, limit: int | None = None) -> list[dict[str, Any]]:
        """Remove and return up to ``limit`` pending events in FIFO order."""

    @abstractmethod
    def stats(self) -> dict[str, Any]:
        """Return bounded queue telemetry including drop accounting."""


class InMemoryBroker(Broker):
    """Bounded in-process broker for tests and embedded single-process workers."""

    def __init__(self, max_items: int = 10000):
        if int(max_items) < 1:
            raise ValueError("max_items must be >= 1")
        self.max_items = int(max_items)
        self._items: deque[dict[str, Any]] = deque()
        self.enqueued = 0
        self.consumed = 0
        self.dropped = 0

    def publish(self, event: dict[str, Any]) -> bool:
        if not isinstance(event, dict):
            raise TypeError("queue events must be JSON objects")
        self.enqueued += 1
        if len(self._items) >= self.max_items:
            self.dropped += 1
            return False
        self._items.append(event)
        return True

    def consume(self, limit: int | None = None) -> list[dict[str, Any]]:
        count = len(self._items) if limit is None else max(0, int(limit))
        items: list[dict[str, Any]] = []
        while self._items and len(items) < count:
            items.append(self._items.popleft())
        self.consumed += len(items)
        return items

    def stats(self) -> dict[str, Any]:
        return {
            "kind": "in_memory",
            "depth": len(self._items),
            "max_items": self.max_items,
            "enqueued": self.enqueued,
            "consumed": self.consumed,
            "dropped": self.dropped,
            "degraded": self.dropped > 0,
        }


class DurableLocalQueue(Broker):
    """Append-only local JSONL queue with an atomic state/offset sidecar.

    No sockets or external brokers are used. Records are append-only on disk;
    ``consume`` advances a persisted byte offset after reading complete lines.
    Capacity is bounded by item count and byte size, with explicit drop counts.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        max_items: int = 10000,
        max_bytes: int = 64 * 1024 * 1024,
    ):
        if int(max_items) < 1:
            raise ValueError("max_items must be >= 1")
        if int(max_bytes) < 1:
            raise ValueError("max_bytes must be >= 1")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path = self.path.with_name(self.path.name + ".state.json")
        self.max_items = int(max_items)
        self.max_bytes = int(max_bytes)
        self.head_offset = 0
        self.tail_offset = 0
        self.depth = 0
        self.enqueued = 0
        self.consumed = 0
        self.dropped = 0
        self.malformed = 0
        self.recovered_records = 0
        self.recovered_truncated_bytes = 0
        self._load_and_recover()

    # ---------------------------------------------------------------- recovery
    def _load_and_recover(self) -> None:
        file_size = self.path.stat().st_size if self.path.exists() else 0
        if self.state_path.exists():
            try:
                state = json.loads(self.state_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                state = {}
            if state.get("version") == QUEUE_STATE_VERSION:
                self.head_offset = int(state.get("head_offset", 0))
                self.tail_offset = int(state.get("tail_offset", 0))
                self.depth = int(state.get("depth", 0))
                self.enqueued = int(state.get("enqueued", 0))
                self.consumed = int(state.get("consumed", 0))
                self.dropped = int(state.get("dropped", 0))
                self.malformed = int(state.get("malformed", 0))
        self.head_offset = max(0, min(self.head_offset, file_size))
        self.tail_offset = max(self.head_offset, min(self.tail_offset, file_size))

        if not self.path.exists():
            if self.tail_offset or self.depth:
                self.tail_offset = 0
                self.head_offset = 0
                self.depth = 0
            self._save_state()
            return

        raw = self.path.read_bytes()
        complete_end = raw.rfind(b"\n")
        complete_end = complete_end + 1 if complete_end >= 0 else 0
        if complete_end < self.tail_offset:
            # The file was truncated externally; resynchronize offsets.
            self.tail_offset = complete_end
            self.head_offset = min(self.head_offset, self.tail_offset)
            self.depth = 0
        elif complete_end > self.tail_offset:
            pending = raw[self.tail_offset:complete_end]
            new_lines = pending.count(b"\n")
            self.depth += new_lines
            self.enqueued += new_lines
            self.recovered_records += new_lines
            self.tail_offset = complete_end
        if len(raw) > self.tail_offset:
            # Remove a partial trailing line left by an interrupted append so
            # subsequent appends start on a record boundary.
            self.recovered_truncated_bytes = len(raw) - self.tail_offset
            with self.path.open("r+b") as handle:
                handle.truncate(self.tail_offset)
        self._save_state()

    def _refresh(self) -> None:
        """Reload shared state and account for complete lines appended elsewhere."""
        if self.state_path.exists():
            try:
                state = json.loads(self.state_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                state = {}
            if state.get("version") == QUEUE_STATE_VERSION:
                self.head_offset = int(state.get("head_offset", self.head_offset))
                self.tail_offset = int(state.get("tail_offset", self.tail_offset))
                self.depth = int(state.get("depth", self.depth))
                self.enqueued = int(state.get("enqueued", self.enqueued))
                self.consumed = int(state.get("consumed", self.consumed))
                self.dropped = int(state.get("dropped", self.dropped))
                self.malformed = int(state.get("malformed", self.malformed))
        if not self.path.exists():
            return
        size = self.path.stat().st_size
        if size < self.head_offset:
            self.head_offset = 0
            self.tail_offset = 0
            self.depth = 0
        if self.tail_offset > size:
            self.tail_offset = size
        if size > self.tail_offset:
            with self.path.open("rb") as handle:
                handle.seek(self.tail_offset)
                pending = handle.read(size - self.tail_offset)
            complete_end = pending.rfind(b"\n") + 1
            if complete_end > 0:
                new_lines = pending[:complete_end].count(b"\n")
                self.depth += new_lines
                self.enqueued += new_lines
                self.recovered_records += new_lines
                self.tail_offset += complete_end

    def _save_state(self) -> None:
        state = {
            "version": QUEUE_STATE_VERSION,
            "head_offset": self.head_offset,
            "tail_offset": self.tail_offset,
            "depth": self.depth,
            "enqueued": self.enqueued,
            "consumed": self.consumed,
            "dropped": self.dropped,
            "malformed": self.malformed,
        }
        temp = self.state_path.with_name(self.state_path.name + ".tmp")
        temp.write_text(
            json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        os.replace(temp, self.state_path)

    # ------------------------------------------------------------------- API
    def publish(self, event: dict[str, Any]) -> bool:
        if not isinstance(event, dict):
            raise TypeError("queue events must be JSON objects")
        self._refresh()
        if self.path.exists() and self.path.stat().st_size > self.tail_offset:
            # Drop an incomplete trailing record before appending a new one.
            with self.path.open("r+b") as handle:
                handle.truncate(self.tail_offset)
        line = (json.dumps(event, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
        pending_bytes = self.tail_offset - self.head_offset
        if self.depth >= self.max_items or pending_bytes + len(line) > self.max_bytes:
            self.dropped += 1
            self._save_state()
            return False
        with self.path.open("ab") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
        self.depth += 1
        self.enqueued += 1
        self.tail_offset += len(line)
        self._save_state()
        return True

    def consume(self, limit: int | None = None) -> list[dict[str, Any]]:
        if limit is not None and int(limit) <= 0:
            return []
        self._refresh()
        max_records = None if limit is None else int(limit)
        events: list[dict[str, Any]] = []
        advanced = 0
        consumed_records = 0
        if self.tail_offset > self.head_offset and self.path.exists():
            with self.path.open("rb") as handle:
                handle.seek(self.head_offset)
                remaining = self.tail_offset - self.head_offset
                while remaining > 0:
                    if max_records is not None and consumed_records >= max_records:
                        break
                    line = handle.readline()
                    if not line:
                        break
                    remaining -= len(line)
                    advanced += len(line)
                    consumed_records += 1
                    if not line.endswith(b"\n"):
                        # Never consume a record that is not complete.
                        advanced -= len(line)
                        consumed_records -= 1
                        break
                    try:
                        decoded = json.loads(line.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        self.malformed += 1
                        continue
                    if not isinstance(decoded, dict):
                        self.malformed += 1
                        continue
                    events.append(decoded)
        if consumed_records:
            self.head_offset += advanced
            self.depth = max(0, self.depth - consumed_records)
            self.consumed += consumed_records
            self._save_state()
        return events

    def stats(self) -> dict[str, Any]:
        self._refresh()
        pending_bytes = max(0, self.tail_offset - self.head_offset)
        return {
            "kind": "durable_local_jsonl",
            "path": str(self.path),
            "depth": self.depth,
            "pending_bytes": pending_bytes,
            "max_items": self.max_items,
            "max_bytes": self.max_bytes,
            "enqueued": self.enqueued,
            "consumed": self.consumed,
            "dropped": self.dropped,
            "malformed": self.malformed,
            "recovered_records": self.recovered_records,
            "recovered_truncated_bytes": self.recovered_truncated_bytes,
            "head_offset": self.head_offset,
            "tail_offset": self.tail_offset,
            "degraded": self.dropped > 0,
        }


def drain_broker_into_pipeline(broker: Broker, pipeline: Any,
                               *, limit: int | None = None) -> Iterator[dict[str, Any]]:
    """Consume a batch from a broker and feed it through a StreamPipeline."""
    for event in broker.consume(limit=limit):
        yield from pipeline.process_safe(event)


def validate_queued_event(event: dict[str, Any]) -> bool:
    """Validate an event shape without processing it (useful for producers)."""
    try:
        normalize_event(event)
    except EventValidationError:
        return False
    return True
