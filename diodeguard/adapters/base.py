from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Iterator


class AdapterError(Exception):
    """Raised when a passive input adapter cannot parse its source."""


class InputAdapter(ABC):
    """Passive, read-only input adapter contract.

    Adapters only read local/diode-delivered metadata. They never open outbound
    connections, probe hosts, or decrypt payloads.
    """

    source_id: str = "adapter"
    mode: str = "replay"
    passive_only: bool = True

    def __init__(self, source_id: str | None = None):
        if source_id:
            self.source_id = source_id
        self.parse_errors = 0

    @abstractmethod
    def iter_events(self) -> Iterator[dict[str, Any]]:
        raise NotImplementedError
