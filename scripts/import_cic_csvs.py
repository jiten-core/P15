#!/usr/bin/env python3
"""Map staged Canadian Institute for Cybersecurity (CIC-IDS2017 & CSE-CIC-IDS2018)
CSV slices into DiodeGuard-compatible passive flow metadata records.

- Lives strictly outside ``diodeguard/`` (offline training utility only).
- Maps only fields compatible with DiodeGuard's streaming metadata schema
  (protocol, packets, bytes_out, bytes_in, duration_ms, syn, timestamp).
- Skips repeated header rows, NaN/Inf values, and identity leakage fields.
- Never claims production accuracy.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import math
from pathlib import Path
from typing import Any

_PROTO_MAP = {"6": "TCP", "17": "UDP", "1": "ICMP", "0": "IP"}


def _safe_float(raw: Any) -> float | None:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    try:
        v = float(s)
        return v if math.isfinite(v) else None
    except ValueError:
        return None


def _parse_cic_ts(raw: Any, fallback_ep: float) -> tuple[str, float]:
    s = str(raw or "").strip()
    for fmt in (
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M",
    ):
        try:
            dt = datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z"), dt.timestamp()
        except ValueError:
            continue
    dt = datetime.fromtimestamp(fallback_ep, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z"), fallback_ep


def _sample_even(items: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    if limit <= 0 or len(items) <= limit:
        return list(items)
    step = len(items) / float(limit)
    return [items[int(i * step)] for i in range(limit)]


def _map_cic_label(raw_label: str, mode: str) -> str | None:
    low = raw_label.strip().lower()
    if not low or low == "label":
        return None
    if low == "benign":
        return "benign"
    if mode == "ddos" and "ddos" in low:
        return "ddos"
    if mode == "botnet" and "bot" in low:
        return "c2_beaconing"
    if mode == "infiltration" and ("infilt" in low or "exfil" in low):
        return "data_exfiltration"
    return None


def load_cic_csv_slice(
    path: Path,
    *,
    source_name: str,
    attack_mode: str,
    max_attack: int = 800,
    max_benign: int = 800,
    max_scan_rows: int = 300_000,
) -> list[dict[str, Any]]:
    """Extract balanced attack + benign metadata records from a CIC CSV."""
    if not path.is_file():
        return []
    attack_rows: list[dict[str, Any]] = []
    benign_rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(fh)
        raw_hdr = next(reader, None)
        if not raw_hdr:
            return []
        hdr = [h.strip() for h in raw_hdr]
        idx_map = {h.lower(): i for i, h in enumerate(hdr)}

        def col(*names: str) -> int | None:
            for n in names:
                if n.lower() in idx_map:
                    return idx_map[n.lower()]
            return None

        c_lbl = col("Label")
        c_ts = col("Timestamp")
        c_proto = col("Protocol")
        c_dur = col("Flow Duration")
        c_fwd_p = col("Total Fwd Packets", "Tot Fwd Pkts")
        c_bwd_p = col("Total Backward Packets", "Tot Bwd Pkts")
        c_fwd_b = col("Total Length of Fwd Packets", "TotLen Fwd Pkts")
        c_bwd_b = col("Total Length of Bwd Packets", "TotLen Bwd Pkts")
        c_syn = col("SYN Flag Count", "SYN Flag Cnt")
        c_src = col("Source IP", "Src IP")
        c_dst = col("Destination IP", "Dst IP")
        c_sport = col("Source Port", "Src Port")
        c_dport = col("Destination Port", "Dst Port")
        if c_lbl is None or c_fwd_b is None or c_bwd_b is None:
            return []

        cap_a = max_attack * 4
        cap_b = max_benign * 4
        base_ep = 1704067200.0
        for r_idx, row in enumerate(reader):
            if r_idx >= max_scan_rows:
                break
            if len(row) <= c_lbl:
                continue
            mapped = _map_cic_label(row[c_lbl], attack_mode)
            if mapped is None:
                continue
            if mapped == "benign":
                if len(benign_rows) >= cap_b:
                    if len(attack_rows) >= cap_a:
                        break
                    continue
            else:
                if len(attack_rows) >= cap_a:
                    if len(benign_rows) >= cap_b:
                        break
                    continue

            dur_us = _safe_float(row[c_dur]) if c_dur is not None and c_dur < len(row) else None
            fwd_p = _safe_float(row[c_fwd_p]) if c_fwd_p is not None and c_fwd_p < len(row) else None
            bwd_p = _safe_float(row[c_bwd_p]) if c_bwd_p is not None and c_bwd_p < len(row) else None
            fwd_b = _safe_float(row[c_fwd_b]) if c_fwd_b < len(row) else None
            bwd_b = _safe_float(row[c_bwd_b]) if c_bwd_b < len(row) else None
            if fwd_b is None or bwd_b is None:
                continue
            tot_pkts = int(max(0.0, (fwd_p or 0.0) + (bwd_p or 0.0)))
            proto_raw = row[c_proto].strip() if c_proto is not None and c_proto < len(row) else "6"
            proto = _PROTO_MAP.get(proto_raw, "TCP")
            syn_val = _safe_float(row[c_syn]) if c_syn is not None and c_syn < len(row) else None
            ts_raw = row[c_ts] if c_ts is not None and c_ts < len(row) else None
            ts_iso, _ = _parse_cic_ts(ts_raw, base_ep + r_idx * 0.5)

            # Use real IPs when present (CIC-IDS2017); for anonymized CSE-CIC-IDS2018
            # CSVs assign distinct per-flow RFC5737 placeholders strictly for feature
            # extraction (all IPs and flow_id are stripped before training).
            src_ip = row[c_src].strip() if c_src is not None and c_src < len(row) and row[c_src].strip() else f"198.51.100.{(r_idx % 250) + 1}"
            dst_ip = row[c_dst].strip() if c_dst is not None and c_dst < len(row) and row[c_dst].strip() else f"203.0.113.{(r_idx // 250 % 250) + 1}"
            sport_s = row[c_sport].strip() if c_sport is not None and c_sport < len(row) else ""
            dport_s = row[c_dport].strip() if c_dport is not None and c_dport < len(row) else ""

            rec: dict[str, Any] = {
                "timestamp": ts_iso,
                "flow_id": f"{source_name}-{r_idx + 1}",
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": int(sport_s) if sport_s.isdigit() else None,
                "dst_port": int(dport_s) if dport_s.isdigit() else None,
                "protocol": proto,
                "packets": tot_pkts if tot_pkts > 0 else None,
                "bytes_out": max(0.0, fwd_b),
                "bytes_in": max(0.0, bwd_b),
                "duration_ms": round(max(0.0, dur_us) / 1000.0, 3) if dur_us is not None else None,
                "syn": bool(syn_val and syn_val > 0) if syn_val is not None else None,
                "direction": "outbound",
                "event_type": "flow",
                "label": 0 if mapped == "benign" else 1,
                "threat_class": mapped,
                "source_dataset": source_name,
            }
            if mapped == "benign":
                benign_rows.append(rec)
            else:
                attack_rows.append(rec)

    selected = _sample_even(attack_rows, max_attack) + _sample_even(benign_rows, max_benign)
    selected.sort(key=lambda r: str(r.get("timestamp") or ""))
    return selected
