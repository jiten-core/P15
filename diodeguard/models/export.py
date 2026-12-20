from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Iterator

from ..adapters import InputAdapter, create_adapter
from ..pipeline import PipelineConfig, StreamPipeline

# Snapshot fields that are identifiers/timing metadata rather than model features.
EXCLUDED_FEATURE_FIELDS = {
    "missing_fields",
    "window_first_epoch",
    "window_last_epoch",
    "pair_first_seen_epoch",
    "tls_fingerprint_first_seen_epoch",
    "late_dropped",
    "late_accepted",
}


def flatten_feature_snapshot(
    snapshot: dict[str, Any],
    *,
    prefix: str = "",
    output: dict[str, float | None] | None = None,
) -> dict[str, float | None]:
    """Flatten a feature snapshot into numeric model-ready columns.

    Missing values remain ``None`` rather than being silently replaced with zero;
    the training/inference path imputes from training statistics and records that
    transformation. Nested window dictionaries are flattened with dot-separated
    names such as ``ddos_windows.1s.flows_per_sec``.
    """
    if output is None:
        output = {}
    for key, value in snapshot.items():
        path = f"{prefix}.{key}" if prefix else str(key)
        leaf = path.split(".")[-1]
        if not prefix and key in EXCLUDED_FEATURE_FIELDS:
            continue
        if isinstance(value, dict):
            if value:
                flatten_feature_snapshot(value, prefix=path, output=output)
            continue
        if isinstance(value, bool):
            if leaf in ("late_dropped", "late_accepted", "missing_fields"):
                continue
            output[path] = 1.0 if value else 0.0
            continue
        if value is None:
            output[path] = None
            continue
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            number = float(value)
            if number != number or number in (float("inf"), float("-inf")):
                output[path] = None
            else:
                output[path] = number
    return output


def export_feature_records(
    adapter: InputAdapter,
    *,
    source_id: str | None = None,
    suppression_seconds: float = 0.0,
) -> Iterator[dict[str, Any]]:
    """Yield per-event model-ready feature records from a passive adapter.

    Input labels (``label`` or binary ``target``) and ``threat_class``/``scenario_id``
    metadata are preserved when present. Raw payloads are never included.
    """
    config = PipelineConfig(
        source_id=source_id or adapter.source_id,
        suppression_seconds=suppression_seconds,
    )
    pipeline = StreamPipeline(config=config)
    for raw in adapter.iter_events():
        if not isinstance(raw, dict):
            continue
        processed_before = pipeline.metrics.processed
        late_before = pipeline.metrics.late_dropped
        pipeline.process_safe(raw)
        if pipeline.metrics.processed == processed_before:
            continue
        if pipeline.metrics.late_dropped > late_before:
            continue
        event = pipeline.last_event
        if event is None:
            continue
        snapshot = pipeline.last_features or {}
        record: dict[str, Any] = {
            "timestamp": event.timestamp,
            "flow_id": event.flow_id,
            "source_id": event.source_id,
            "event_type": event.event_type,
            "src_ip": event.src_ip,
            "dst_ip": event.dst_ip,
            "missing_fields": list(
                snapshot.get("missing_fields") or event.missing_fields
            ),
            "features": flatten_feature_snapshot(snapshot),
        }
        if raw.get("label") is not None:
            record["label"] = raw["label"]
        elif raw.get("target") is not None:
            record["label"] = raw["target"]
        for key in ("threat_class", "scenario_id"):
            if raw.get(key) is not None:
                record[key] = raw[key]
        yield record


def export_feature_file(
    input_path: str | Path,
    output_path: str | Path,
    *,
    input_format: str = "auto",
    source_id: str | None = None,
) -> dict[str, Any]:
    adapter = create_adapter(input_path, format=input_format, source_id=source_id)
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    records = 0
    feature_columns: set[str] = set()
    with output.open("w", encoding="utf-8") as handle:
        for record in export_feature_records(adapter, source_id=source_id):
            feature_columns.update(record["features"].keys())
            handle.write(json.dumps(record, sort_keys=True) + "\n")
            records += 1
    return {
        "input": str(input_path),
        "output": str(output),
        "records": records,
        "feature_columns": len(feature_columns),
        "adapter_parse_errors": adapter.parse_errors,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Export model-ready feature snapshots from passive metadata"
    )
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument(
        "--input-format",
        choices=("auto", "jsonl", "pcap", "netflow", "ipfix", "sflow", "zeek"),
        default="auto",
    )
    parser.add_argument("--source-id", default=None)
    args = parser.parse_args()
    summary = export_feature_file(
        args.input,
        args.output,
        input_format=args.input_format,
        source_id=args.source_id,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
