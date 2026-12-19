from __future__ import annotations
import json
from datetime import datetime
from typing import Any, Iterable
from .features import RollingFeatures
from .detectors import score_event

class StreamPipeline:
    def __init__(self, max_events: int = 5000): self.features = RollingFeatures(max_events)
    def process(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        if "timestamp" not in event or "flow_id" not in event:
            raise ValueError("Each event requires timestamp and flow_id")
        if "epoch" not in event:
            try: event = {**event, "epoch": datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")).timestamp()}
            except ValueError: event = {**event, "epoch": 0.0}
        features = self.features.add(event)
        return [a.to_dict() for a in score_event(event, features)]

def run_jsonl(lines: Iterable[str]) -> Iterable[dict[str, Any]]:
    pipeline = StreamPipeline()
    for line in lines:
        if not line.strip(): continue
        event = json.loads(line)
        yield from pipeline.process(event)
