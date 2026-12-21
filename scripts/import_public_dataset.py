#!/usr/bin/env python3
"""Normalize top-tier public IDS datasets into DiodeGuard labeled JSONL.

Supported formats:
  - ``unsw-nb15``   : UNSW-NB15 CSV (``UNSW_NB15_training-set.csv`` / testing-set)
  - ``cic-ids``     : CIC-IDS2017 / CSE-CIC-IDS2018 CICFlowMeter CSV
  - ``iot23-zeek``  : Stratosphere IoT-23 ``conn.log.labeled`` TSV

Writes standardized records containing ``timestamp``, ``flow_id``, IPs/ports/protocol,
bytes/packets/duration, ``label`` (0/1), and ``threat_class`` for direct use with
``scripts/validate_data.py``, ``diodeguard.models.export``, and ``scripts/train_models.py``.
"""

from __future__ import annotations

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

BASE_EPOCH = 1797753600.0  # fallback synthetic clock when CSV has no timestamp


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _num(val: Any) -> float | None:
    if val is None:
        return None
    text = str(val).strip()
    if text in ("", "-", "(empty)", "NaN", "nan", "Infinity", "inf", "-inf"):
        return None
    try:
        out = float(text)
    except ValueError:
        return None
    if out != out or out in (float("inf"), float("-inf")):
        return None
    return out


def _int(val: Any) -> int | None:
    n = _num(val)
    return int(n) if n is not None else None


def map_attack_label(raw: str | None) -> tuple[int, str]:
    """Map public dataset attack labels into DiodeGuard's 6 threat classes + benign."""
    text = str(raw or "").strip().lower()
    if not text or text in ("benign", "normal", "0", "-"):
        return 0, "benign"
    if any(k in text for k in ("ddos", "dos", "flood", "hulk", "goldeneye", "slowloris", "syn", "attack")):
        return 1, "ddos"
    if any(k in text for k in ("portscan", "scan", "recon", "analysis", "probe", "fuzzer")):
        return 1, "reconnaissance"
    if any(k in text for k in ("bot", "c&c", "c2", "command", "backdoor", "heartbleed")):
        return 1, "c2_beaconing"
    if any(k in text for k in ("dns", "dga", "tunnel")):
        return 1, "dga_dns_tunnelling"
    if any(k in text for k in ("tls", "ssl", "encrypted", "okiru", "mirai", "malware")):
        return 1, "encrypted_session_anomaly"
    if any(k in text for k in ("exfil", "infiltration", "theft", "upload", "worms", "shellcode", "exploit")):
        return 1, "data_exfiltration"
    return 1, "reconnaissance"


def _import_unsw_nb15(path: Path, max_rows: int) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        for idx, row in enumerate(reader):
            if max_rows and idx >= max_rows:
                break
            label_int, threat_class = map_attack_label(row.get("attack_cat") or row.get("label"))
            spkts = _int(row.get("spkts")) or 0
            dpkts = _int(row.get("dpkts")) or 0
            dur_s = _num(row.get("dur"))
            records.append({
                "timestamp": _iso(BASE_EPOCH + idx * 0.25),
                "flow_id": f"unsw-{row.get('id') or idx + 1}",
                "src_ip": row.get("srcip") or f"198.51.100.{(idx % 200) + 1}",
                "dst_ip": row.get("dstip") or f"203.0.113.{(idx % 100) + 1}",
                "src_port": _int(row.get("sport")),
                "dst_port": _int(row.get("dsport")) or (80 if str(row.get("service")) == "http" else 443),
                "protocol": str(row.get("proto") or "TCP").upper(),
                "packets": spkts + dpkts if (spkts or dpkts) else None,
                "bytes_out": _num(row.get("sbytes")),
                "bytes_in": _num(row.get("dbytes")),
                "duration_ms": round(dur_s * 1000.0, 3) if dur_s is not None else None,
                "direction": "outbound",
                "event_type": "flow",
                "label": label_int,
                "threat_class": threat_class,
                "source_dataset": "UNSW-NB15",
                "raw_label": row.get("attack_cat") or row.get("label"),
            })
    return records


PROTO_NUM_MAP = {"6": "TCP", "17": "UDP", "1": "ICMP", "0": "HOPOPT"}


def _parse_cic_timestamp(raw: str | None, fallback_epoch: float) -> str:
    text = str(raw or "").strip()
    if text:
        for fmt in ("%d/%m/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%m/%d/%Y %H:%M"):
            try:
                dt = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
                return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")
            except ValueError:
                continue
    return _iso(fallback_epoch)


def _import_cic_ids(path: Path, max_rows: int) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        for idx, raw_row in enumerate(reader):
            if max_rows and len(records) >= max_rows:
                break
            row = {str(k).strip(): v for k, v in raw_row.items() if k is not None}
            raw_label = str(row.get("Label") or row.get("label") or "").strip()
            if raw_label.lower() in ("label", ""):
                continue  # skip repeated header rows common in CSE-CIC-IDS2018 CSVs
            label_int, threat_class = map_attack_label(raw_label)
            fwd_pkts = _int(row.get("Total Fwd Packets") or row.get("Tot Fwd Pkts")) or 0
            bwd_pkts = _int(row.get("Total Backward Packets") or row.get("Tot Bwd Pkts")) or 0
            dur_us = _num(row.get("Flow Duration"))
            syn_cnt = _int(row.get("SYN Flag Count") or row.get("SYN Flag Cnt")) or 0
            raw_proto = str(row.get("Protocol") or "TCP").strip()
            proto = PROTO_NUM_MAP.get(raw_proto, raw_proto.upper() or "TCP")
            records.append({
                "timestamp": _parse_cic_timestamp(row.get("Timestamp"), BASE_EPOCH + idx * 0.2),
                "flow_id": f"cic-{idx + 1}",
                "src_ip": row.get("Source IP") or row.get("Src IP") or None,
                "dst_ip": row.get("Destination IP") or row.get("Dst IP") or None,
                "src_port": _int(row.get("Source Port") or row.get("Src Port")),
                "dst_port": _int(row.get("Destination Port") or row.get("Dst Port")),
                "protocol": proto,
                "packets": fwd_pkts + bwd_pkts if (fwd_pkts or bwd_pkts) else None,
                "bytes_out": _num(row.get("Total Length of Fwd Packets") or row.get("TotLen Fwd Pkts")),
                "bytes_in": _num(row.get("Total Length of Bwd Packets") or row.get("TotLen Bwd Pkts")),
                "duration_ms": round(dur_us / 1000.0, 3) if dur_us is not None else None,
                "syn": syn_cnt > 0,
                "tcp_flags": "SYN" if syn_cnt > 0 else None,
                "direction": "outbound",
                "event_type": "flow",
                "label": label_int,
                "threat_class": threat_class,
                "source_dataset": "CSE-CIC-IDS2018" if "Tot Fwd Pkts" in row else "CIC-IDS2017",
                "raw_label": raw_label,
            })
    return records


def _import_iot23_zeek(path: Path, max_rows: int) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    sep = "\t"
    fields: list[str] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.rstrip("\r\n")
            if not line:
                continue
            if line.startswith("#separator"):
                parts = line.split(" ", 1)
                if len(parts) == 2 and parts[1].startswith("\\x"):
                    sep = bytes.fromhex(parts[1][2:]).decode("ascii", errors="replace")
                continue
            if line.startswith("#fields"):
                fields = line.split(sep)[1:]
                continue
            if line.startswith("#"):
                continue
            if not fields:
                continue
            if max_rows and len(records) >= max_rows:
                break
            values = line.split(sep)
            row = {fields[i]: (values[i] if i < len(values) else "") for i in range(len(fields))}
            # IoT-23 packs trailing "tunnel_parents   label   detailed-label" with spaces or tabs.
            raw_label = row.get("detailed-label") or row.get("det_label") or ""
            if raw_label in ("", "-", "(empty)") and len(values) > len(fields):
                raw_label = values[-1].strip()
            if raw_label in ("", "-", "(empty)"):
                tunnel_field = row.get("tunnel_parents   label   detailed-label") or row.get("tunnel_parents")
                if tunnel_field:
                    parts = tunnel_field.split()
                    raw_label = parts[-1] if parts else ""
            if raw_label in ("", "-", "(empty)"):
                raw_label = row.get("label") or "Benign"
            if raw_label in ("", "-", "(empty)") and len(values) >= 2:
                raw_label = values[-2].strip() if values[-1].strip() == "-" else values[-1].strip()
            label_int, threat_class = map_attack_label(raw_label)
            ts_num = _num(row.get("ts"))
            dur_s = _num(row.get("duration"))
            orig_pkts = _int(row.get("orig_pkts")) or 0
            resp_pkts = _int(row.get("resp_pkts")) or 0
            records.append({
                "timestamp": _iso(ts_num if ts_num is not None else BASE_EPOCH + len(records) * 0.1),
                "flow_id": f"iot23-{row.get('uid') or len(records) + 1}",
                "src_ip": None if row.get("id.orig_h") in ("-", "", None) else row.get("id.orig_h"),
                "dst_ip": None if row.get("id.resp_h") in ("-", "", None) else row.get("id.resp_h"),
                "src_port": _int(row.get("id.orig_p")),
                "dst_port": _int(row.get("id.resp_p")),
                "protocol": str(row.get("proto") or "TCP").upper(),
                "packets": orig_pkts + resp_pkts if (orig_pkts or resp_pkts) else None,
                "bytes_out": _num(row.get("orig_bytes")),
                "bytes_in": _num(row.get("resp_bytes")),
                "duration_ms": round(dur_s * 1000.0, 3) if dur_s is not None else None,
                "connection_outcome": None if row.get("conn_state") in ("-", "", None) else row.get("conn_state"),
                "direction": "outbound",
                "event_type": "flow",
                "label": label_int,
                "threat_class": threat_class,
                "source_dataset": "IoT-23",
                "raw_label": raw_label,
            })
    return records


def import_dataset(input_path: Path, output_path: Path, *, fmt: str, max_rows: int = 20000) -> dict[str, Any]:
    if fmt == "unsw-nb15":
        records = _import_unsw_nb15(input_path, max_rows)
    elif fmt == "cic-ids":
        records = _import_cic_ids(input_path, max_rows)
    elif fmt == "iot23-zeek":
        records = _import_iot23_zeek(input_path, max_rows)
    else:
        raise ValueError(f"unsupported dataset format: {fmt!r}")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(json.dumps(r) for r in records) + ("\n" if records else ""), encoding="utf-8")
    dist = dict(Counter(str(r["threat_class"]) for r in records))
    return {
        "input": str(input_path),
        "output": str(output_path),
        "format": fmt,
        "records": len(records),
        "class_distribution": dist,
        "production_accuracy_claim": False,
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Convert UNSW-NB15, CIC-IDS, or IoT-23 logs into DiodeGuard JSONL.")
    parser.add_argument("--input", required=True, help="Path to CSV or Zeek labeled log")
    parser.add_argument("--output", required=True, help="Output labeled JSONL path")
    parser.add_argument("--format", required=True, choices=("unsw-nb15", "cic-ids", "iot23-zeek"))
    parser.add_argument("--max-rows", type=int, default=20000, help="Maximum rows to import (0 = unlimited)")
    args = parser.parse_args(argv)
    summary = import_dataset(Path(args.input), Path(args.output), fmt=args.format, max_rows=max(0, args.max_rows))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
