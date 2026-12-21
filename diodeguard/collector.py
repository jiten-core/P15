from __future__ import annotations

from datetime import datetime, timezone
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any, Iterator

from .adapters import AdapterError, create_adapter
from .adapters.zeek import ZeekLogParser, ZeekParseState

CHECKPOINT_VERSION = 1
DEFAULT_FILE_PATTERNS = (
    "*.jsonl", "*.ndjson", "*.log", "*.zeek", "*eve*.json",
    "*.pcap", "*.cap", "*.pcapng",
    "*.nf", "*.netflow", "*.nfv5", "*.nfv9", "*.nfv10",
    "*.ipfix", "*.sflow", "*.sf",
)
TEMP_SUFFIXES = (".tmp", ".part", ".swp", ".lock")
ZEEK_SUFFIXES = (".log", ".zeek")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temp, path)


def load_checkpoint(path: str | Path) -> dict[str, Any]:
    candidate = Path(path)
    if not candidate.exists():
        return {"version": CHECKPOINT_VERSION, "updated_at": None, "files": {}}
    try:
        payload = json.loads(candidate.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"version": CHECKPOINT_VERSION, "updated_at": None, "files": {}}
    if not isinstance(payload, dict) or not isinstance(payload.get("files"), dict):
        return {"version": CHECKPOINT_VERSION, "updated_at": None, "files": {}}
    payload.setdefault("version", CHECKPOINT_VERSION)
    return payload


def save_checkpoint(path: str | Path, state: dict[str, Any]) -> None:
    payload = dict(state)
    payload["version"] = CHECKPOINT_VERSION
    payload["updated_at"] = _utc_now()
    _atomic_write_json(Path(path), payload)


class SpoolCollector:
    """Read-only local spool/directory collector with durable checkpointing.

    The collector watches a local directory for dropped capture/export files,
    parses each file through the passive adapters, and records per-file progress
    in an atomic JSON checkpoint. JSONL spools are tailed by byte offset so a
    partially-written file can be resumed without duplicating already-ingested
    complete lines. No network sockets are opened and input files are never
    modified or deleted.
    """

    def __init__(
        self,
        spool_dir: str | Path,
        *,
        checkpoint_path: str | Path | None = None,
        source_prefix: str = "spool",
        file_patterns: tuple[str, ...] | None = None,
        base_epoch: float | None = None,
        max_files_per_scan: int | None = None,
    ):
        self.spool_dir = Path(spool_dir)
        self.source_prefix = source_prefix
        self.checkpoint_path = Path(
            checkpoint_path
            if checkpoint_path is not None
            else self.spool_dir / ".diodeguard-collector-checkpoint.json"
        )
        self.file_patterns = tuple(file_patterns or DEFAULT_FILE_PATTERNS)
        self.base_epoch = base_epoch
        self.max_files_per_scan = max_files_per_scan
        self.state = load_checkpoint(self.checkpoint_path)
        self.files_processed = 0
        self.events_yielded = 0
        self.parse_errors = 0
        self.last_error: str | None = None
        self._dirty = False

    def _matches(self, path: Path) -> bool:
        name = path.name
        if not path.is_file():
            return False
        if name.startswith("."):
            return False
        if name.lower().endswith(TEMP_SUFFIXES):
            return False
        if path.resolve() == self.checkpoint_path.resolve():
            return False
        return any(fnmatch.fnmatch(name.lower(), pattern.lower()) for pattern in self.file_patterns)

    def pending_files(self) -> list[Path]:
        if not self.spool_dir.exists():
            return []
        candidates = [path for path in self.spool_dir.iterdir() if self._matches(path)]
        candidates.sort(key=lambda p: (p.stat().st_mtime_ns, p.name))
        return candidates

    def _file_state(self, relative: str) -> dict[str, Any]:
        files = self.state.setdefault("files", {})
        entry = files.get(relative)
        if not isinstance(entry, dict):
            entry = {
                "offset": 0,
                "completed": False,
                "size": None,
                "sha256": None,
                "updated_at": None,
            }
            files[relative] = entry
        return entry

    def _is_completed_unchanged(self, path: Path, relative: str) -> bool:
        entry = self.state.get("files", {}).get(relative)
        if not isinstance(entry, dict) or not entry.get("completed"):
            return False
        stat = path.stat()
        if entry.get("size") != stat.st_size:
            return False
        recorded_sha = entry.get("sha256")
        if recorded_sha:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            return digest == recorded_sha
        return entry.get("mtime_ns") == stat.st_mtime_ns

    def _iter_jsonl_file(self, path: Path, relative: str) -> Iterator[dict[str, Any]]:
        entry = self._file_state(relative)
        stat = path.stat()
        offset = int(entry.get("offset") or 0)
        if offset > stat.st_size:
            # File was truncated/replaced; restart from the beginning.
            offset = 0
        source_id = f"{self.source_prefix}:{relative}"
        with path.open("rb") as handle:
            handle.seek(offset)
            while True:
                line_start = handle.tell()
                raw_line = handle.readline()
                if not raw_line:
                    break
                if not raw_line.endswith(b"\n"):
                    # Partial trailing line; wait for the writer to finish it.
                    handle.seek(line_start)
                    break
                offset = handle.tell()
                text = raw_line.decode("utf-8", errors="replace")
                if not text.strip():
                    entry["offset"] = offset
                    self._dirty = True
                    continue
                try:
                    record = json.loads(text)
                except json.JSONDecodeError:
                    self.parse_errors += 1
                    self.last_error = f"malformed JSONL record in {relative}"
                    entry["offset"] = offset
                    self._dirty = True
                    continue
                if not isinstance(record, dict):
                    self.parse_errors += 1
                    self.last_error = f"non-object JSONL record in {relative}"
                    entry["offset"] = offset
                    self._dirty = True
                    continue
                record.setdefault("source_id", source_id)
                entry["offset"] = offset
                entry["size"] = stat.st_size
                entry["updated_at"] = _utc_now()
                self._dirty = True
                self.events_yielded += 1
                yield record
        if offset >= path.stat().st_size:
            entry["completed"] = True
            entry["size"] = path.stat().st_size
            entry["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            entry["mtime_ns"] = path.stat().st_mtime_ns
            entry["offset"] = offset
            entry["updated_at"] = _utc_now()
            self.files_processed += 1
            self._dirty = True
        self.save()

    @staticmethod
    def _looks_like_zeek_json(path: Path) -> bool:
        try:
            with path.open("rb") as handle:
                prefix = handle.read(1024).decode("utf-8", errors="replace").lstrip()
        except OSError:
            return False
        return prefix.startswith("{")

    def _iter_zeek_file(self, path: Path, relative: str) -> Iterator[dict[str, Any]]:
        entry = self._file_state(relative)
        stat = path.stat()
        previous_offset = int(entry.get("offset") or 0)
        offset = previous_offset
        if offset > stat.st_size or (
            entry.get("completed") and offset >= stat.st_size
        ):
            # Truncated/rotated or same-size rewritten file: restart from byte 0.
            offset = 0
            entry.pop("zeek_state", None)
        state_payload = entry.get("zeek_state")
        if offset > 0 and not isinstance(state_payload, dict) and not self._looks_like_zeek_json(path):
            # A TSV tail cannot be interpreted safely without its #fields header.
            offset = 0
            entry.pop("zeek_state", None)
            self.last_error = f"{relative}: missing Zeek header state; restarted file"
        if offset != previous_offset:
            entry["sha256"] = None
        entry["completed"] = False
        parser = ZeekLogParser(
            source_id=f"{self.source_prefix}:{relative}",
            state=(
                ZeekParseState.from_dict(state_payload)
                if isinstance(state_payload, dict) else None
            ),
        )
        with path.open("rb") as handle:
            handle.seek(offset)
            while True:
                line_start = handle.tell()
                raw_line = handle.readline()
                if not raw_line:
                    break
                if not raw_line.endswith(b"\n"):
                    # Partial trailing line; wait for the writer to finish it.
                    handle.seek(line_start)
                    break
                offset = handle.tell()
                text = raw_line.decode("utf-8", errors="replace")
                if not text.strip():
                    entry["offset"] = offset
                    entry["zeek_state"] = parser.state_payload()
                    self._dirty = True
                    continue
                try:
                    events = parser.feed_line(text)
                except Exception as exc:  # noqa: BLE001 - keep the spool moving
                    parser.parse_errors += 1
                    parser.last_error = str(exc)
                    events = []
                entry["offset"] = offset
                entry["zeek_state"] = parser.state_payload()
                entry["size"] = stat.st_size
                entry["updated_at"] = _utc_now()
                self._dirty = True
                for event in events:
                    self.events_yielded += 1
                    yield event
        self.parse_errors += max(0, int(parser.parse_errors))
        if parser.last_error:
            self.last_error = f"{relative}: {parser.last_error}"
        if offset >= path.stat().st_size:
            entry["completed"] = True
            entry["size"] = path.stat().st_size
            entry["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            entry["mtime_ns"] = path.stat().st_mtime_ns
            entry["offset"] = offset
            entry["updated_at"] = _utc_now()
            self.files_processed += 1
            self._dirty = True
        self.save()

    def _iter_binary_file(self, path: Path, relative: str) -> Iterator[dict[str, Any]]:
        entry = self._file_state(relative)
        if self._is_completed_unchanged(path, relative):
            return
        stat = path.stat()
        source_id = f"{self.source_prefix}:{relative}"
        adapter = create_adapter(
            path, format="auto", source_id=source_id, base_epoch=self.base_epoch
        )
        try:
            for event in adapter.iter_events():
                self.events_yielded += 1
                yield event
        except AdapterError as exc:
            self.parse_errors += max(1, int(getattr(adapter, "parse_errors", 0) or 0))
            self.last_error = f"{relative}: {exc}"
            adapter_errors = int(getattr(adapter, "parse_errors", 0) or 0)
            self.state["files"][relative] = {
                "offset": 0,
                "completed": False,
                "size": stat.st_size,
                "sha256": None,
                "mtime_ns": stat.st_mtime_ns,
                "updated_at": _utc_now(),
                "last_error": str(exc),
            }
            self._dirty = True
            self.save()
            return
        adapter_errors = int(getattr(adapter, "parse_errors", 0) or 0)
        if adapter_errors:
            self.parse_errors += adapter_errors
            self.last_error = f"{relative}: {adapter_errors} malformed record(s)"
        entry.update({
            "offset": stat.st_size,
            "completed": True,
            "size": stat.st_size,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "mtime_ns": stat.st_mtime_ns,
            "updated_at": _utc_now(),
        })
        self.files_processed += 1
        self._dirty = True
        self.save()

    def iter_events(self) -> Iterator[dict[str, Any]]:
        if not self.spool_dir.exists():
            return
        files = self.pending_files()
        if self.max_files_per_scan is not None:
            files = files[:max(0, int(self.max_files_per_scan))]
        try:
            for path in files:
                relative = path.relative_to(self.spool_dir).as_posix()
                entry = self.state.get("files", {}).get(relative)
                if isinstance(entry, dict) and entry.get("completed"):
                    if self._is_completed_unchanged(path, relative):
                        continue
                if path.suffix.lower() in (".jsonl", ".ndjson"):
                    yield from self._iter_jsonl_file(path, relative)
                elif path.suffix.lower() in ZEEK_SUFFIXES:
                    yield from self._iter_zeek_file(path, relative)
                else:
                    yield from self._iter_binary_file(path, relative)
        finally:
            self.save()

    def save(self) -> None:
        save_checkpoint(self.checkpoint_path, self.state)
        self._dirty = False

    def summary(self) -> dict[str, Any]:
        files = self.state.get("files", {})
        return {
            "spool_dir": str(self.spool_dir),
            "checkpoint_path": str(self.checkpoint_path),
            "tracked_files": len(files),
            "completed_files": sum(
                1 for entry in files.values()
                if isinstance(entry, dict) and entry.get("completed")
            ),
            "files_processed": self.files_processed,
            "events_yielded": self.events_yielded,
            "parse_errors": self.parse_errors,
            "last_error": self.last_error,
            "passive_only": True,
            "read_only_ingest": True,
        }


def run_collector(
    collector: SpoolCollector,
    pipeline: Any | None = None,
) -> Iterator[dict[str, Any]]:
    """Stream new spool events into a pipeline and yield alerts."""
    from .pipeline import PipelineConfig, StreamPipeline

    if pipeline is None:
        pipeline = StreamPipeline(config=PipelineConfig(source_id=collector.source_prefix))
    before_errors = collector.parse_errors
    for raw in collector.iter_events():
        yield from pipeline.process_safe(raw)
    delta = max(0, collector.parse_errors - before_errors)
    for _ in range(delta):
        pipeline.metrics.record_error("collector skipped malformed input record", parse=True)


def poll_once(
    spool_dir: str | Path,
    *,
    checkpoint_path: str | Path | None = None,
    source_prefix: str = "spool",
    base_epoch: float | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Convenience one-shot collection returning alerts and collector metrics."""
    from .pipeline import PipelineConfig, StreamPipeline

    collector = SpoolCollector(
        spool_dir,
        checkpoint_path=checkpoint_path,
        source_prefix=source_prefix,
        base_epoch=base_epoch,
    )
    pipeline = StreamPipeline(config=PipelineConfig(source_id=source_prefix))
    alerts = list(run_collector(collector, pipeline))
    summary = collector.summary()
    summary["pipeline"] = pipeline.metrics_snapshot()
    summary["alerts"] = len(alerts)
    return alerts, summary


def watch_forever(
    spool_dir: str | Path,
    *,
    checkpoint_path: str | Path | None = None,
    source_prefix: str = "spool",
    base_epoch: float | None = None,
    poll_seconds: float = 1.0,
    max_cycles: int | None = None,
) -> Iterator[list[dict[str, Any]]]:
    """Yield alert batches per local poll cycle (blocking sleep, no network)."""
    from .pipeline import PipelineConfig, StreamPipeline

    collector = SpoolCollector(
        spool_dir,
        checkpoint_path=checkpoint_path,
        source_prefix=source_prefix,
        base_epoch=base_epoch,
    )
    pipeline = StreamPipeline(config=PipelineConfig(source_id=source_prefix))
    cycles = 0
    while max_cycles is None or cycles < max_cycles:
        alerts = list(run_collector(collector, pipeline))
        yield alerts
        cycles += 1
        if max_cycles is not None and cycles >= max_cycles:
            break
        if not alerts:
            time.sleep(max(0.0, poll_seconds))
