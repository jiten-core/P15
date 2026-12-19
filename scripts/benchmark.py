from __future__ import annotations
import argparse
import json
import time
from pathlib import Path
from diodeguard.pipeline import StreamPipeline

def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered)-1, max(0, int(round((len(ordered)-1)*p))))
    return ordered[index]

def main():
    parser = argparse.ArgumentParser(description="Measure local JSONL replay throughput")
    parser.add_argument("--input", required=True)
    args = parser.parse_args()
    pipeline = StreamPipeline()
    latencies = []
    events = alerts = bytes_total = 0
    capture_times = []
    start = time.perf_counter()
    with Path(args.input).open() as source:
        for line in source:
            if not line.strip():
                continue
            event = json.loads(line)
            event_bytes = int(event.get("bytes_out", 0)) + int(event.get("bytes_in", 0))
            bytes_total += event_bytes
            if "epoch" in event:
                capture_times.append(float(event["epoch"]))
            else:
                from datetime import datetime
                try:
                    capture_times.append(datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")).timestamp())
                except (KeyError, ValueError):
                    pass
            item_start = time.perf_counter()
            alerts += len(pipeline.process(event))
            latencies.append((time.perf_counter()-item_start)*1000)
            events += 1
    elapsed = time.perf_counter()-start
    capture_duration = max(capture_times)-min(capture_times) if len(capture_times) > 1 else 0
    print(json.dumps({
        "events": events,
        "alerts": alerts,
        "wall_seconds": round(elapsed, 6),
        "events_per_second": round(events/elapsed, 2) if elapsed else 0,
        "event_processing_latency_ms_p50": round(percentile(latencies, .50), 4),
        "event_processing_latency_ms_p95": round(percentile(latencies, .95), 4),
        "represented_mbps": round(bytes_total*8/capture_duration/1_000_000, 4) if capture_duration > 0 else None,
        "note": "Local replay benchmark, not a production throughput guarantee."
    }, indent=2))

if __name__ == "__main__":
    main()
