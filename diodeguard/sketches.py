from __future__ import annotations

from array import array
import hashlib
from math import log
import zlib

DEFAULT_SKETCH_BITS = 16384
DEFAULT_SKETCH_THRESHOLD = 512


def _key_bytes(value: object) -> bytes:
    if isinstance(value, bytes):
        return value
    return str(value).encode("utf-8", errors="replace")


def _digest_int(value: object) -> int:
    return int.from_bytes(
        hashlib.blake2b(_key_bytes(value), digest_size=8).digest(), "big"
    )


class LinearCountingSketch:
    """Bounded-memory distinct-count sketch (linear counting over a bitmap).

    The bitmap size is fixed at construction so high-cardinality windows cannot
    grow memory without bound. Estimates are suitable for cardinality below the
    bitmap saturation point; callers should size ``bits`` for expected scale.
    """

    def __init__(self, bits: int = DEFAULT_SKETCH_BITS):
        if int(bits) < 64:
            raise ValueError("sketch bits must be >= 64")
        self.bits = int(bits)
        self._bytes = bytearray((self.bits + 7) // 8)
        self._occupied = 0
        self.added = 0

    def add(self, value: object) -> None:
        index = _digest_int(value) % self.bits
        byte_index = index >> 3
        mask = 1 << (index & 7)
        if not self._bytes[byte_index] & mask:
            self._bytes[byte_index] |= mask
            self._occupied += 1
        self.added += 1

    def update_many(self, values) -> None:
        for value in values:
            self.add(value)

    @property
    def occupied_bits(self) -> int:
        return self._occupied

    @property
    def zero_bits(self) -> int:
        return self.bits - self.occupied_bits

    def estimate(self) -> float:
        zero = self.zero_bits
        if zero <= 0:
            return float(self.bits)
        m = float(self.bits)
        return round(-m * log(zero / m), 4)

    def clear(self) -> None:
        self._bytes = bytearray((self.bits + 7) // 8)
        self._occupied = 0
        self.added = 0

    def memory_bytes(self) -> int:
        return len(self._bytes)

    def stats(self) -> dict[str, object]:
        return {
            "kind": "linear_counting",
            "bits": self.bits,
            "memory_bytes": self.memory_bytes(),
            "added": self.added,
            "estimate": self.estimate(),
        }


class CountMinSketch:
    """Bounded-memory frequency sketch for heavy-hitter / key-frequency estimates."""

    def __init__(self, width: int = 2048, depth: int = 4):
        if int(width) < 8 or int(depth) < 1:
            raise ValueError("count-min width must be >= 8 and depth >= 1")
        self.width = int(width)
        self.depth = int(depth)
        self._table = [array("I", [0]) * self.width for _ in range(self.depth)]
        self.added = 0

    def _positions(self, value: object) -> list[int]:
        raw = _key_bytes(value)
        return [
            zlib.crc32(raw, (row * 0x9E3779B1) & 0xFFFFFFFF) % self.width
            for row in range(self.depth)
        ]

    def add(self, value: object, count: int = 1) -> None:
        increment = max(0, int(count))
        for row, position in enumerate(self._positions(value)):
            self._table[row][position] += increment
        self.added += 1

    def estimate(self, value: object) -> int:
        return min(
            self._table[row][position]
            for row, position in enumerate(self._positions(value))
        )

    def memory_bytes(self) -> int:
        return self.width * self.depth * 4

    def stats(self) -> dict[str, object]:
        return {
            "kind": "count_min",
            "width": self.width,
            "depth": self.depth,
            "memory_bytes_estimate": self.memory_bytes(),
            "added": self.added,
        }


def estimate_unique(values, *, threshold: int = DEFAULT_SKETCH_THRESHOLD,
                    bits: int = DEFAULT_SKETCH_BITS) -> tuple[int | float, bool]:
    """Return (unique_count, is_estimate) using exact sets for small windows."""
    threshold = max(0, int(threshold))
    try:
        size = len(values)
    except TypeError:
        values = list(values)
        size = len(values)
    if size <= threshold:
        if None in values:
            return len({value for value in values if value is not None}), False
        return len(set(values)), False
    sketch = LinearCountingSketch(bits=bits)
    for value in values:
        if value is not None:
            sketch.add(value)
    return sketch.estimate(), True
