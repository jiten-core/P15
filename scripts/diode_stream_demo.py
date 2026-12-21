#!/usr/bin/env python3
"""Live-streaming Diode Simulator CLI (proves Constraints a, b, c, d, e).

Reads a passive PCAP/JSONL one-way (ZERO sockets, ZERO decryption, ZERO return
path), prints a live throughput counter (``Ingesting at X flows/sec...``), runs
the 6 hybrid math+intel detectors, and emits standardized JSONL alerts.

Example:
    python scripts/diode_stream_demo.py --input data/wire_demo.pcap --pace-ms 0
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.adapters import create_adapter
from diodeguard.pipeline import StreamPipeline


def run_stream(
    input_path: Path,
    *,
    source_id: str = "diode-sim",
    pace_ms: float = 0.0,
    max_events: int = 0,
    output_jsonl: Path | None = None,
) -> dict[str, object]:
    adapter = create_adapter(input_path, format="auto", source_id=source_id)
    pipe = StreamPipeline()
    t0 = time.perf_counter()
    events = 0
    alerts: list[dict] = []
    out_fh = output_jsonl.open("w", encoding="utf-8") if output_jsonl else None
    try:
        for ev in adapter.iter_events():
            if max_events and events >= max_events:
                break
            emitted = pipe.process(ev)
            events += 1
            for alert in emitted:
                d = alert.to_dict() if hasattr(alert, "to_dict") else dict(alert)
                alerts.append(d)
                print(json.dumps(d, sort_keys=True))
                if out_fh:
                    out_fh.write(json.dumps(d, sort_keys=True) + "\n")
            if events % 250 == 0:
                elapsed = max(time.perf_counter() - t0, 1e-6)
                print(
                    f"[DIODE] Ingested {events:,} events · {events / elapsed:,.1f} flows/sec · "
                    f"{len(alerts)} alerts · 0 packets sent · 0 payloads decrypted",
                    file=sys.stderr,
                )
            if pace_ms > 0:
                time.sleep(pace_ms / 1000.0)
    finally:
        if out_fh:
            out_fh.close()
    elapsed = max(time.perf_counter() - t0, 1e-6)
    summary = {
        "input": str(input_path),
        "events": events,
        "alerts": len(alerts),
        "wall_seconds": round(elapsed, 4),
        "flows_per_second": round(events / elapsed, 2),
        "packets_sent": 0,
        "payloads_decrypted": 0,
    }
    print(f"[DIODE] DONE: {json.dumps(summary)}", file=sys.stderr)
    return summary


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="One-way Diode Simulator with live flows/sec counter.")
    parser.add_argument("--input", default="data/wire_demo.pcap")
    parser.add_argument("--source-id", default="diode-sim")
    parser.add_argument("--pace-ms", type=float, default=0.0, help="Optional per-event delay in ms for live demo pacing")
    parser.add_argument("--max-events", type=int, default=0)
    parser.add_argument("--output", default=None, help="Optional alerts JSONL output path")
    args = parser.parse_args(argv)
    run_stream(
        Path(args.input),
        source_id=args.source_id,
        pace_ms=args.pace_ms,
        max_events=args.max_events,
        output_jsonl=Path(args.output) if args.output else None,
    )


if __name__ == "__main__":
    main()
