from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Iterator

from .base import AdapterError, InputAdapter


class JSONLAdapter(InputAdapter):
    """Stream normalized JSONL records line by line (replay or local file)."""

    mode = "replay"

    def __init__(
        self,
        source: str | Path | Iterable[str],
        *,
        source_id: str = "jsonl-replay",
        mode: str = "replay",
    ):
        super().__init__(source_id=source_id)
        self.source = source
        self.mode = mode
        self.lines_read = 0

    def _lines(self) -> Iterator[str]:
        if isinstance(self.source, (str, Path)):
            path = Path(self.source)
            if not path.exists():
                raise AdapterError(f"input file does not exist: {path}")
            with path.open("rb") as handle:
                for raw_line in handle:
                    try:
                        yield raw_line.decode("utf-8")
                    except UnicodeDecodeError:
                        self.lines_read += 1
                        self.parse_errors += 1
                        continue
        else:
            for line in self.source:
                if isinstance(line, (bytes, bytearray)):
                    try:
                        yield bytes(line).decode("utf-8")
                    except UnicodeDecodeError:
                        self.lines_read += 1
                        self.parse_errors += 1
                        continue
                else:
                    yield line

    def iter_events(self) -> Iterator[dict[str, Any]]:
        for line in self._lines():
            self.lines_read += 1
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                self.parse_errors += 1
                continue
            if not isinstance(record, dict):
                self.parse_errors += 1
                continue
            yield record