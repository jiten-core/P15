from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys

import pytest

from diodeguard.adapters import (
    JSONLAdapter,
    ZeekAdapter,
    create_adapter,
    detect_adapter_format,
)
from diodeguard.adapters.zeek import KNOWN_LOG_TYPES, ZeekLogParser, ZeekParseState
from diodeguard.collector import SpoolCollector, load_checkpoint
from diodeguard.pipeline import StreamPipeline
from diodeguard.schema import normalize_event
from diodeguard.validation import (
    ValidationRun,
    expand_inputs,
    label_metrics,
    normalize_label,
    validate_file,
    validate_inputs,
)

ROOT = Path(__file__).resolve().parents[1]


def _zeek_tsv(path: Path, path_name: str, fields: list[str], types: list[str], rows: list[list[str]]):
    lines = [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        f"#path\t{path_name}",
        "#open\t2026-01-01-00-00-00",
        "#fields\t" + "\t".join(fields),
        "#types\t" + "\t".join(types),
    ]
    lines.extend("\t".join(row) for row in rows)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _conn_log(path: Path):
    fields = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "proto", "service", "duration", "orig_bytes", "resp_bytes",
        "conn_state", "orig_pkts", "resp_pkts",
    ]
    types = [
        "time", "string", "addr", "port", "addr", "port", "enum", "string",
        "interval", "count", "count", "string", "count", "count",
    ]
    rows = [
        [
            "1700000000.123456", "C1", "198.51.100.1", "40000", "203.0.113.5",
            "443", "tcp", "-", "1.5", "200000", "100", "SF", "10", "8",
        ],
        [
            "1700000001.000000", "C2", "198.51.100.2", "40001", "203.0.113.6",
            "22", "tcp", "-", "-", "-", "-", "S0", "1", "0",
        ],
    ]
    _zeek_tsv(path, "conn", fields, types, rows)


def _dns_log(path: Path, query: str, uid: str = "D1") -> None:
    fields = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "proto", "trans_id", "query", "qclass", "qclass_name", "qtype",
        "qtype_name", "rcode", "rcode_name", "AA", "TC", "RD", "RA", "Z",
        "answers", "TTLs", "rejected",
    ]
    types = [
        "time", "string", "addr", "port", "addr", "port", "enum", "count",
        "string", "count", "string", "count", "string", "count", "string",
        "bool", "bool", "bool", "bool", "count", "vector[string]",
        "vector[interval]", "bool",
    ]
    rows = [[
        "1700000002.000000", uid, "198.51.100.2", "53000", "203.0.113.53",
        "53", "udp", "1234", query, "1", "C_INTERNET", "16", "TXT", "0",
        "NOERROR", "F", "F", "T", "F", "0", "-", "-", "F",
    ]]
    _zeek_tsv(path, "dns", fields, types, rows)


def test_zeek_tsv_conn_dns_parsing_and_skip_unknown():
    parser = ZeekLogParser(source_id="zeek-test")
    conn_lines = [
        "#separator \\x09",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\torig_bytes\tresp_bytes\tconn_state\torig_pkts\tresp_pkts",
        "1700000000.123456\tC1\t198.51.100.1\t40000\t203.0.113.5\t443\ttcp\t1.5\t200000\t100\tSF\t10\t8",
        "1700000001.000000\tC2\t198.51.100.2\t-\t203.0.113.6\t22\tUDP\t-\t-\t-\tREJ\t1\t0",
        "1700000002.0\tC3\tbad-short-line",
    ]
    events = []
    for line in conn_lines:
        events.extend(parser.feed_line(line))
    assert parser.parse_errors == 1
    assert len(events) == 2
    conn, pending = events
    assert conn["timestamp"] == "2023-11-14T22:13:20.123Z"
    assert conn["flow_id"] == "C1"
    assert conn["src_ip"] == "198.51.100.1"
    assert conn["dst_ip"] == "203.0.113.5"
    assert conn["src_port"] == 40000
    assert conn["dst_port"] == 443
    assert conn["protocol"] == "TCP"
    assert conn["bytes_out"] == 200000.0
    assert conn["bytes_in"] == 100.0
    assert conn["duration_ms"] == 1500.0
    assert conn["packets"] == 18
    assert conn["connection_outcome"] == "success"
    assert conn["event_type"] == "flow"
    assert conn["source_id"] == "zeek-test"
    assert "payload" not in conn
    normalized = normalize_event(conn)
    assert normalized.event_type == "flow"
    assert normalized.dst_port == 443
    assert pending["src_port"] is None
    assert pending["duration_ms"] is None
    assert pending["bytes_out"] is None
    assert pending["bytes_in"] is None
    assert pending["connection_outcome"] == "rejected"
    assert pending["packets"] == 1
    assert parser.events_emitted == 2
    assert parser.records_seen == 2

    # TSV data before a header is rejected safely rather than guessed.
    bare = ZeekLogParser()
    assert bare.feed_line("1700000000.0\tC1\t198.51.100.1") == []
    assert bare.parse_errors == 1

    # Logs declaring a known but unsupported Zeek path are counted and skipped.
    skipped_state = ZeekParseState(path="http", fields=["ts", "uid", "method"])
    skipped = ZeekLogParser(state=skipped_state)
    assert skipped.feed_line("1700000000.0\tH1\tGET") == []
    assert skipped.skipped_records == 1
    # Extra raw separators produce an explicit parse error instead of shifted fields.
    assert parser.feed_line("1700000003.0\tC4\textra\tfields\t" + "\t".join(["x"] * 12)) == []
    assert parser.parse_errors == 2
    assert skipped.skipped_log_types == {"http": 1}


def test_zeek_json_ssl_dns_and_error_records():
    parser = ZeekLogParser(source_id="zeek-json")
    lines = [
        json.dumps({
            "_path": "ssl", "ts": 1700000010.25, "uid": "S1",
            "id.orig_h": "198.51.100.10", "id.orig_p": 44000,
            "id.resp_h": "203.0.113.10", "id.resp_p": 443,
            "version": "TLSv13", "server_name": "rare.example.test",
            "ja3": "ja3-0123456789abcdef0123456789abcdef",
            "orig_bytes": 500, "resp_bytes": 400, "duration": 0.5,
        }),
        json.dumps({
            "_path": "http", "ts": 1700000011.0, "uid": "H1",
            "id.orig_h": "198.51.100.10", "id.resp_h": "203.0.113.10",
        }),
        json.dumps({"_path": "ssl", "uid": "S2"}),
        "{not json",
        "[]",
        json.dumps({
            "ts": 1700000012.0, "uid": "D1", "id.orig_h": "198.51.100.11",
            "id.orig_p": 53000, "id.resp_h": "203.0.113.53", "id.resp_p": 53,
            "proto": "udp", "query": "rare.example.test", "qtype_name": "a",
            "answers": ["203.0.113.99"],
        }),
    ]
    events = []
    for line in lines:
        events.extend(parser.feed_line(line))
    assert len(events) == 2
    ssl_event, inferred_dns = events
    assert ssl_event["event_type"] == "flow"
    assert ssl_event["timestamp"] == "2023-11-14T22:13:30.250Z"
    assert ssl_event["flow_id"] == "S1"
    assert ssl_event["tls_fingerprint"].startswith("ja3-")
    assert ssl_event["tls_version"] == "TLS1.3"
    assert ssl_event["tls_sni"] == "rare.example.test"
    assert ssl_event["bytes_out"] == 500.0
    assert ssl_event["bytes_in"] == 400.0
    assert ssl_event["duration_ms"] == 500.0
    assert "query_name" not in ssl_event
    assert "payload" not in ssl_event
    assert inferred_dns["event_type"] == "dns"
    assert inferred_dns["query_name"] == "rare.example.test"
    assert inferred_dns["record_type"] == "A"
    assert parser.parse_errors == 3
    assert parser.skipped_records == 1
    assert parser.skipped_log_types == {"http": 1}
    assert parser.records_seen == 4

    adapter = ZeekAdapter([json.dumps({
        "_path": "ssl", "ts": 1700000013.0, "uid": "S3",
        "id.orig_h": "198.51.100.12", "id.resp_h": "203.0.113.12",
        "id.resp_p": 443, "version": "TLSv12", "ja3": "ja3-aa",
    }) + "\n"], source_id="adapter-json")
    events = list(adapter.iter_events())
    assert len(events) == 1
    assert events[0]["tls_version"] == "TLS1.2"
    assert adapter.parse_errors == 0
    assert adapter.events_emitted == 1


def test_zeek_auto_detection_and_pipeline_metadata_evidence(tmp_path):
    conn_log = tmp_path / "conn.log"
    _conn_log(conn_log)
    assert detect_adapter_format(conn_log) == "zeek"
    adapter = create_adapter(conn_log)
    assert isinstance(adapter, ZeekAdapter)
    assert adapter.source_id == "zeek-replay"

    # Extension-less / mislabeled files are sniffed from the Zeek text prefix.
    sniffed_tsv = tmp_path / "capture.dat"
    sniffed_tsv.write_text("#separator \\x09\n#fields\tts\tuid\n", encoding="utf-8")
    assert detect_adapter_format(sniffed_tsv) == "zeek"
    sniffed_json = tmp_path / "capture.jsonl"
    sniffed_json.write_text(json.dumps({"_path": "conn", "ts": 1.0}) + "\n", encoding="utf-8")
    assert detect_adapter_format(sniffed_json) == "zeek"
    plain_jsonl = tmp_path / "flows.jsonl"
    plain_jsonl.write_text(json.dumps({"timestamp": "2026-01-01T00:00:00Z", "flow_id": "x"}) + "\n", encoding="utf-8")
    assert detect_adapter_format(plain_jsonl) == "jsonl"
    assert isinstance(create_adapter(plain_jsonl), JSONLAdapter)
    assert isinstance(create_adapter(conn_log, format="zeek"), ZeekAdapter)
    with pytest.raises(ValueError):
        create_adapter(plain_jsonl, format="not-a-format")

    # DNS log query metadata triggers a metadata-only alert through the pipeline.
    dns_log = tmp_path / "dns.log"
    token = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4"
    _dns_log(dns_log, f"{token}.tunnel.example.test")
    pipeline = StreamPipeline()
    alerts = []
    for event in ZeekAdapter(dns_log, source_id="zeek-dns").iter_events():
        alerts.extend(pipeline.process(event))
    dns_alerts = [alert for alert in alerts if alert["threat_class"] == "dga_dns_tunnelling"]
    assert dns_alerts, alerts
    assert dns_alerts[0]["evidence_features"]["metadata_only"] is True
    assert "payload" not in dns_alerts[0]
    assert "payload" not in dns_alerts[0]["evidence_features"]


def test_zeek_collector_tails_tsv_and_json_with_checkpoint(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    checkpoint = tmp_path / "collector-checkpoint.json"
    conn_log = spool / "conn.log"
    header = (
        "#separator \\x09\n"
        "#set_separator\t,\n"
        "#empty_field\t(empty)\n"
        "#unset_field\t-\n"
        "#path\tconn\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_bytes\tresp_bytes\tconn_state\n"
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\tcount\tstring\n"
    )
    row1 = "1700000000.0\tC1\t198.51.100.1\t40000\t203.0.113.5\t443\ttcp\t500\t600\tSF\n"
    row2 = "1700000001.0\tC2\t198.51.100.2\t40001\t203.0.113.6\t22\ttcp\t-\t-\tS0\n"
    partial_row2 = row2[:20]
    conn_log.write_bytes((header + row1 + partial_row2).encode("utf-8"))

    collector = SpoolCollector(spool, checkpoint_path=checkpoint)
    first = list(collector.iter_events())
    assert [event["flow_id"] for event in first] == ["C1"]
    state = load_checkpoint(checkpoint)
    entry = state["files"]["conn.log"]
    assert entry["completed"] is False
    assert entry["offset"] == len((header + row1).encode("utf-8"))
    assert entry["zeek_state"]["fields"][1] == "uid"
    assert entry["zeek_state"]["path"] == "conn"

    # Complete the partial TSV record: persisted header state resumes tailing.
    conn_log.write_bytes((header + row1 + row2).encode("utf-8"))
    collector2 = SpoolCollector(spool, checkpoint_path=checkpoint)
    second = list(collector2.iter_events())
    assert [event["flow_id"] for event in second] == ["C2"]
    assert second[0]["event_type"] == "flow"
    assert load_checkpoint(checkpoint)["files"]["conn.log"]["completed"] is True
    collector3 = SpoolCollector(spool, checkpoint_path=checkpoint)
    assert list(collector3.iter_events()) == []

    # JSON Zeek logs also tail by byte offset without duplication.
    ssl_log = spool / "ssl.zeek"
    json_row1 = json.dumps({
        "_path": "ssl", "ts": 1700000010.0, "uid": "S1",
        "id.orig_h": "198.51.100.3", "id.resp_h": "203.0.113.3",
        "id.resp_p": 443, "version": "TLSv13", "ja3": "ja3-aa",
    })
    ssl_log.write_bytes((json_row1 + "\n").encode("utf-8"))
    collector4 = SpoolCollector(spool, checkpoint_path=checkpoint)
    json_first = list(collector4.iter_events())
    assert [event["flow_id"] for event in json_first] == ["S1"]
    json_row2 = json.dumps({
        "_path": "ssl", "ts": 1700000011.0, "uid": "S2",
        "id.orig_h": "198.51.100.4", "id.resp_h": "203.0.113.4",
        "id.resp_p": 443, "version": "TLSv12", "ja3": "ja3-bb",
    })
    with ssl_log.open("ab") as handle:
        handle.write((json_row2 + "\n").encode("utf-8"))
    collector5 = SpoolCollector(spool, checkpoint_path=checkpoint)
    json_second = list(collector5.iter_events())
    assert [event["flow_id"] for event in json_second] == ["S2"]
    assert json_second[0]["tls_version"] == "TLS1.2"
    assert collector5.parse_errors == 0
    assert {"conn", "dns", "ssl"} <= KNOWN_LOG_TYPES


def _benign_record(flow_id: str, second: int, **overrides) -> dict:
    record = {
        "timestamp": f"2026-01-01T00:00:{second:02d}Z",
        "flow_id": flow_id,
        "src_ip": "198.51.100.20",
        "dst_ip": "203.0.113.20",
        "src_port": 41000,
        "dst_port": 443,
        "protocol": "TCP",
        "packets": 4,
        "bytes_out": 500,
        "bytes_in": 800,
        "duration_ms": 50,
        "direction": "observed",
        "event_type": "flow",
    }
    record.update(overrides)
    return record


def _exfil_record(flow_id: str, second: int) -> dict:
    return _benign_record(
        flow_id, second, bytes_out=200000, bytes_in=100, duration_ms=4000,
    )


def test_validation_report_coverage_labels_and_missing_fields(tmp_path):
    source = tmp_path / "labeled.jsonl"
    events = [
        {**_benign_record("b1", 1), "label": "benign"},
        {**_exfil_record("e1", 2), "label": "exfil"},
    ]
    source.write_text(
        "\n".join(json.dumps(event) for event in events) + "\n", encoding="utf-8"
    )
    report = validate_file(source, include_hash=True)
    assert report["production_accuracy_claim"] is False
    assert "synthetic" in report["synthetic_notice"]
    assert report["strict_ok"] is True
    totals = report["totals"]
    assert totals["files"] == 1
    assert totals["records_seen"] == 2
    assert totals["valid_events"] == 2
    assert totals["invalid_events"] == 0
    assert totals["adapter_parse_errors"] == 0
    assert totals["alerts"] == 1
    assert totals["alerts_by_class"] == {"data_exfiltration": 1}
    file_report = report["inputs"][0]
    assert file_report["format"] == "jsonl"
    assert len(file_report["sha256"]) == 64
    assert file_report["label_metrics"]["binary"]["tp"] == 1
    assert file_report["label_metrics"]["binary"]["tn"] == 1
    assert file_report["label_metrics"]["binary"]["fp"] == 0
    assert file_report["label_metrics"]["binary"]["fn"] == 0
    assert file_report["label_metrics"]["binary"]["precision"] == 1.0
    assert file_report["label_metrics"]["binary"]["recall"] == 1.0
    assert file_report["label_metrics"]["binary"]["f1"] == 1.0
    assert file_report["label_metrics"]["per_class"]["data_exfiltration"]["recall"] == 1.0
    assert report["labels"] == file_report["label_metrics"]
    assert report["field_presence"]["src_ip"]["rate"] == 1.0
    assert report["field_presence"]["query_name"]["rate"] == 0.0
    assert report["missing_field_rates"]["query_name"]["rate"] == 1.0
    assert report["missing_field_rates"]["src_ip"]["rate"] == 0.0
    assert report["protocols"] == {"TCP": 2}
    assert report["top_dst_ports"] == {"443": 2}
    assert report["event_types"] == {"flow": 2}
    assert report["timestamp"]["out_of_order_events"] == 0
    assert report["timestamp"]["max_gap_seconds"] == 1.0
    assert report["bounded_state"]["within_limits"] is True
    assert report["error_samples"] == []


def test_validation_detects_malformed_invalid_and_out_of_order(tmp_path):
    source = tmp_path / "messy.jsonl"
    lines = [
        json.dumps(_exfil_record("ok1", 1)),
        "{not valid json",
        json.dumps({"flow_id": "missing-ts", "src_ip": "198.51.100.1"}),
        json.dumps(_benign_record("t1", 5)),
        json.dumps(_benign_record("t2", 3)),
    ]
    source.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = validate_file(source)
    assert report["strict_ok"] is False
    assert report["totals"]["valid_events"] == 3
    assert report["totals"]["invalid_events"] == 1
    assert report["totals"]["adapter_parse_errors"] == 1
    assert report["timestamp"]["out_of_order_events"] == 1
    assert report["timestamp"]["max_gap_seconds"] == 4.0
    assert report["timestamp"]["min_gap_seconds"] == -2.0
    assert any("missing-timestamp" in sample or "timestamp" in sample
               for sample in report["error_samples"])

    # Missing files report an error and fail strict mode.
    missing = validate_file(tmp_path / "missing.jsonl")
    assert missing["strict_ok"] is False
    assert missing["inputs"][0]["error"] == "input file does not exist"
    assert missing["totals"]["files_with_errors"] == [
        missing["inputs"][0]["path"]
    ]

    # Processing/parse truncation and directory expansion.
    data_dir = tmp_path / "corpus"
    data_dir.mkdir()
    (data_dir / "a.jsonl").write_text(
        json.dumps(_benign_record("a1", 1)) + "\n", encoding="utf-8"
    )
    (data_dir / "notes.txt").write_text("ignored", encoding="utf-8")
    assert [path.name for path in expand_inputs([data_dir])] == ["a.jsonl"]
    combined = validate_inputs([data_dir, source])
    assert combined["totals"]["files"] == 2
    assert combined["strict_ok"] is False

    truncated = validate_file(
        data_dir / "a.jsonl",
        max_events=0,
    )
    assert truncated["totals"]["truncated"] is True
    assert truncated["totals"]["valid_events"] == 0

    # Labels normalize across common spellings; invalid records do not feed metrics.
    assert normalize_label("DDoS") == "ddos"
    assert normalize_label("scanning") == "reconnaissance"
    assert normalize_label("BEACON") == "c2_beaconing"
    assert normalize_label("dns") == "dga_dns_tunnelling"
    assert normalize_label("TLS") == "encrypted_session_anomaly"
    assert normalize_label("exfil") == "data_exfiltration"
    assert normalize_label("benign") == "benign"
    assert normalize_label(True) == "threat"
    assert normalize_label(None) is None
    assert normalize_label("") is None
    assert normalize_label("mystery") == "unknown"
    metrics = label_metrics([
        ("benign", set()),
        ("data_exfiltration", {"data_exfiltration"}),
        ("benign", {"ddos"}),
        (None, {"ddos"}),
    ])
    assert metrics["labeled_events"] == 3
    assert metrics["unlabeled_events"] == 1
    assert metrics["binary"]["tp"] == 1
    assert metrics["binary"]["tn"] == 1
    assert metrics["binary"]["fp"] == 1
    assert metrics["binary"]["false_positive_rate"] == 0.5
    assert metrics["per_class"]["ddos"]["fp"] == 1


def test_validation_expands_pcapng_inputs(tmp_path):
    from diodeguard.validation import SUPPORTED_SUFFIXES

    assert ".pcapng" in SUPPORTED_SUFFIXES
    (tmp_path / "capture.pcapng").write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 20)
    (tmp_path / "notes.txt").write_text("ignored", encoding="utf-8")
    assert [path.name for path in expand_inputs([tmp_path])] == ["capture.pcapng"]


def test_validate_data_cli_strict_success_and_failure(tmp_path, monkeypatch, capsys):
    spec = importlib.util.spec_from_file_location(
        "validate_data_script", ROOT / "scripts" / "validate_data.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    good = tmp_path / "good.jsonl"
    good.write_text(json.dumps(_benign_record("g1", 1)) + "\n", encoding="utf-8")
    output = tmp_path / "report.json"
    monkeypatch.setattr(sys, "argv", [
        "validate_data.py", "--input", str(good), "--output", str(output), "--strict",
    ])
    module.main()
    captured = capsys.readouterr().out
    assert json.loads(captured)["strict_ok"] is True
    assert json.loads(output.read_text(encoding="utf-8"))["totals"]["valid_events"] == 1

    bad = tmp_path / "bad.jsonl"
    bad.write_text("{broken\n", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [
        "validate_data.py", "--input", str(bad), "--strict",
    ])
    with pytest.raises(SystemExit) as excinfo:
        module.main()
    assert excinfo.value.code == 1
    report = json.loads(capsys.readouterr().out)
    assert report["strict_ok"] is False
    assert report["totals"]["adapter_parse_errors"] == 1


def test_zeek_cli_replay_validation_and_collector_metadata_boundary(tmp_path, monkeypatch, capsys):
    token = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4"
    dns_log = tmp_path / "dns.log"
    _dns_log(dns_log, f"{token}.tunnel.example.test")

    # Validation auto-detects Zeek logs and reports zero parse errors.
    report = validate_file(dns_log)
    assert report["inputs"][0]["format"] == "zeek"
    assert report["totals"]["valid_events"] == 1
    assert report["totals"]["adapter_parse_errors"] == 0
    assert report["totals"]["alerts"] == 1
    assert report["totals"]["alerts_by_class"] == {"dga_dns_tunnelling": 1}
    assert report["strict_ok"] is True
    assert report["protocols"] == {"UDP": 1}
    assert report["field_presence"]["query_name"]["rate"] == 1.0

    # CLI replay with --input-format zeek emits a metadata-only alert.
    from diodeguard import cli

    alert_path = tmp_path / "alerts.jsonl"
    monkeypatch.setattr(sys, "argv", [
        "diodeguard.cli", "--input", str(dns_log), "--input-format", "zeek",
        "--output", str(alert_path), "--source-id", "cli-zeek",
    ])
    cli.main()
    out = capsys.readouterr().out
    summary = json.loads(out.splitlines()[-1])
    assert summary["input_format"] == "zeek"
    assert summary["source"] == "cli-zeek"
    assert summary["processed_events"] == 1
    assert summary["wrote_alerts"] == 1
    assert summary["parse_errors"] == 0
    alert = json.loads(alert_path.read_text(encoding="utf-8").splitlines()[0])
    assert alert["threat_class"] == "dga_dns_tunnelling"
    assert alert["evidence_features"]["metadata_only"] is True
    assert "payload" not in alert
    assert "payload" not in alert["evidence_features"]
