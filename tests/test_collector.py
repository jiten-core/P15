from __future__ import annotations

import json
import struct

from diodeguard.collector import (
    SpoolCollector,
    load_checkpoint,
    poll_once,
    run_collector,
    watch_forever,
)
from diodeguard.pipeline import PipelineConfig, StreamPipeline


def _jsonl_line(event: dict) -> str:
    return json.dumps(event) + "\n"


def _exfil(flow_id: str = "f-exfil") -> dict:
    return {
        "timestamp": "2026-01-01T00:00:01Z",
        "flow_id": flow_id,
        "src_ip": "198.51.100.1",
        "dst_ip": "203.0.113.1",
        "dst_port": 443,
        "bytes_out": 200000,
        "bytes_in": 100,
        "event_type": "flow",
    }


def _benign(flow_id: str = "f-benign", second: int = 0) -> dict:
    return {
        "timestamp": f"2026-01-01T00:00:{second:02d}Z",
        "flow_id": flow_id,
        "src_ip": "198.51.100.5",
        "dst_ip": "203.0.113.5",
        "dst_port": 443,
        "bytes_out": 500,
        "bytes_in": 800,
        "event_type": "flow",
    }


def _netflow_v5_bytes() -> bytes:
    header = struct.pack("!HHIIIIBBH", 5, 1, 5000, 1700000000, 0, 7, 0, 0, 0)
    record = struct.pack(
        "!IIIHHIIIIHHBBBBHHBBH",
        int.from_bytes(bytes([198, 51, 100, 1]), "big"),
        int.from_bytes(bytes([203, 0, 113, 1]), "big"),
        0, 1, 1, 12, 4096, 1000, 2000, 40000, 443, 0, 0x02, 6, 0, 0, 0, 24, 24, 0,
    )
    return header + record


def test_spool_collector_checkpoints_and_ingests_new_jsonl(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    checkpoint = tmp_path / "collector-checkpoint.json"
    (spool / "001.jsonl").write_text(
        _jsonl_line(_benign("a1")) + _jsonl_line(_exfil("a2")), encoding="utf-8"
    )
    alerts, summary = poll_once(spool, checkpoint_path=checkpoint)
    assert len(alerts) == 1
    assert alerts[0]["threat_class"] == "data_exfiltration"
    assert summary["files_processed"] == 1
    assert summary["events_yielded"] == 2
    assert summary["pipeline"]["processed"] == 2
    assert summary["passive_only"] is True
    state = load_checkpoint(checkpoint)
    assert state["files"]["001.jsonl"]["completed"] is True
    assert state["files"]["001.jsonl"]["offset"] == (spool / "001.jsonl").stat().st_size

    # Re-polling without changes must not duplicate events.
    alerts2, summary2 = poll_once(spool, checkpoint_path=checkpoint)
    assert alerts2 == []
    assert summary2["events_yielded"] == 0
    assert summary2["files_processed"] == 0

    # Appending a new JSONL record resumes from the stored byte offset.
    with (spool / "001.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(_jsonl_line(_benign("a3", second=2)))
    (spool / "002.jsonl").write_text(_jsonl_line(_benign("b1", second=3)), encoding="utf-8")
    collector = SpoolCollector(spool, checkpoint_path=checkpoint, source_prefix="testspool")
    pipeline = StreamPipeline(config=PipelineConfig(source_id="testspool"))
    events = list(collector.iter_events())
    assert [event["flow_id"] for event in events] == ["a3", "b1"]
    assert all(event["source_id"].startswith("testspool:") for event in events)
    assert collector.files_processed == 2  # updated 001.jsonl plus new 002.jsonl
    for event in events:
        pipeline.process_safe(event)
    assert pipeline.metrics.processed == 2
    alerts3, summary3 = poll_once(spool, checkpoint_path=checkpoint)
    assert alerts3 == []
    assert summary3["events_yielded"] == 0


def test_spool_collector_waits_for_partial_jsonl_and_ingests_binary_exports(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    checkpoint = tmp_path / "cp.json"
    line1 = _jsonl_line(_benign("p1"))
    line2 = _jsonl_line(_benign("p2", second=4))
    partial = spool / "stream.jsonl"
    partial.write_bytes((line1 + line2[:15]).encode("utf-8"))
    collector = SpoolCollector(spool, checkpoint_path=checkpoint)
    first_events = list(collector.iter_events())
    assert [event["flow_id"] for event in first_events] == ["p1"]
    state = load_checkpoint(checkpoint)
    assert state["files"]["stream.jsonl"]["completed"] is False
    assert state["files"]["stream.jsonl"]["offset"] == len(line1.encode("utf-8"))

    # Finish the second line; next scan parses just that line.
    partial.write_bytes((line1 + line2).encode("utf-8"))
    collector2 = SpoolCollector(spool, checkpoint_path=checkpoint)
    second_events = list(collector2.iter_events())
    assert [event["flow_id"] for event in second_events] == ["p2"]
    assert load_checkpoint(checkpoint)["files"]["stream.jsonl"]["completed"] is True

    # Binary NetFlow files are parsed via the passive adapter factory and skipped once done.
    (spool / "flows.nf").write_bytes(_netflow_v5_bytes())
    collector3 = SpoolCollector(spool, checkpoint_path=checkpoint)
    binary_events = list(collector3.iter_events())
    assert len(binary_events) == 1
    assert binary_events[0]["src_ip"] == "198.51.100.1"
    assert binary_events[0]["source_id"] == "spool:flows.nf"
    collector4 = SpoolCollector(spool, checkpoint_path=checkpoint)
    assert list(collector4.iter_events()) == []


def test_spool_collector_handles_malformed_files_without_crashing(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    (spool / "bad.jsonl").write_text("{not-json}\n" + _jsonl_line(_benign("ok")), encoding="utf-8")
    (spool / "broken.pcap").write_bytes(b"not a pcap file")
    (spool / ".hidden.jsonl").write_text(_jsonl_line(_benign("hidden")), encoding="utf-8")
    (spool / "ignored.txt").write_text("ignored", encoding="utf-8")
    collector = SpoolCollector(spool, checkpoint_path=tmp_path / "cp.json")
    events = list(collector.iter_events())
    assert [event["flow_id"] for event in events] == ["ok"]
    assert collector.parse_errors >= 2
    assert collector.last_error is not None
    summary = collector.summary()
    assert summary["completed_files"] == 1  # bad.jsonl completed; broken.pcap not marked done
    assert summary["parse_errors"] >= 2


def test_watch_forever_polls_bounded_cycles(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    (spool / "a.jsonl").write_text(_jsonl_line(_exfil("w1")), encoding="utf-8")
    batches = list(watch_forever(
        spool,
        checkpoint_path=tmp_path / "cp.json",
        poll_seconds=0.0,
        max_cycles=2,
    ))
    assert len(batches) == 2
    assert len(batches[0]) == 1
    assert batches[1] == []
