#!/usr/bin/env python3
"""Build a unified, multi-source 6-class DiodeGuard ML bundle from real IoT-23
captures (DDoS, Port Scan, C2, Benign) plus the heavy wire-format corpus
(DGA/DNS tunnel, encrypted TLS anomaly, data exfiltration, benign).

Lives outside ``diodeguard/`` so the core detection enclave remains strictly
passive, offline, and read-only. Never claims production accuracy.
"""

from __future__ import annotations

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.adapters import create_adapter
from diodeguard.models.bundle import build_evaluation_report, train_per_class_bundle
from diodeguard.models.export import export_feature_records
from scripts.import_public_dataset import _import_iot23_zeek

IOT23_FILES = [
    "iot23_34_1_conn.log.labeled",
    "iot23_1_1_slice_conn.log.labeled",
    "iot23_8_1_conn.log.labeled",
    "iot23_20_1_conn.log.labeled",
    "iot23_21_1_conn.log.labeled",
    "iot23_42_1_conn.log.labeled",
]


def _sample_even(items: list[dict], limit: int) -> list[dict]:
    if len(items) <= limit:
        return list(items)
    step = len(items) / float(limit)
    return [items[int(i * step)] for i in range(limit)]


def _import_ctu13_slice(path: Path, *, max_ddos: int = 1000, max_normal: int = 1000) -> list[dict]:
    """Extract balanced real Rbot DDoS + Normal flows from CTU-13 S10 binetflow."""
    if not path.is_file():
        return []
    ddos_rows: list[dict] = []
    norm_rows: list[dict] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        reader = csv.DictReader(handle)
        for idx, row in enumerate(reader):
            lbl = str(row.get("Label") or "")
            is_ddos = "From-Botnet" in lbl and ("ICMP" in lbl or "UDP" in lbl or "DDOS" in lbl.upper())
            is_norm = "From-Normal" in lbl
            if not is_ddos and not is_norm:
                continue
            if is_ddos and len(ddos_rows) >= max_ddos * 4:
                if len(norm_rows) >= max_normal * 2:
                    break
                continue
            if is_norm and len(norm_rows) >= max_normal * 2:
                if len(ddos_rows) >= max_ddos * 4:
                    break
                continue
            try:
                dt = datetime.strptime(str(row.get("StartTime") or "")[:26], "%Y/%m/%d %H:%M:%S.%f")
                ts_iso = dt.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
            except Exception:
                ts_iso = "2011-08-18T10:00:00.000Z"
            try:
                dur_ms = round(float(row.get("Dur") or 0.0) * 1000.0, 3)
                pkts = int(float(row.get("TotPkts") or 0))
                tot_b = float(row.get("TotBytes") or 0.0)
                src_b = float(row.get("SrcBytes") or 0.0)
                dst_b = max(0.0, tot_b - src_b)
                sport = int(row["Sport"]) if str(row.get("Sport") or "").isdigit() else None
                dport = int(row["Dport"]) if str(row.get("Dport") or "").isdigit() else None
            except ValueError:
                continue
            rec = {
                "timestamp": ts_iso,
                "flow_id": f"ctu13-{idx + 1}",
                "src_ip": row.get("SrcAddr"),
                "dst_ip": row.get("DstAddr"),
                "src_port": sport,
                "dst_port": dport,
                "protocol": str(row.get("Proto") or "UDP").upper(),
                "packets": pkts if pkts > 0 else None,
                "bytes_out": src_b,
                "bytes_in": dst_b,
                "duration_ms": dur_ms,
                "direction": "outbound",
                "event_type": "flow",
                "label": 1 if is_ddos else 0,
                "threat_class": "ddos" if is_ddos else "benign",
                "source_dataset": "CTU-13-S10",
                "raw_label": lbl,
            }
            if is_ddos:
                ddos_rows.append(rec)
            else:
                norm_rows.append(rec)
    return _sample_even(ddos_rows, max_ddos) + _sample_even(norm_rows, max_normal)


def build_bundle(
    datasets_dir: Path,
    heavy_features_path: Path,
    output_dir: Path,
    *,
    per_class_real: int = 1000,
    benign_real: int = 1600,
    benign_heavy: int = 800,
    epochs: int = 350,
) -> dict:
    by_class: dict[str, list[dict]] = {}
    for fn in IOT23_FILES:
        path = datasets_dir / fn
        if not path.is_file():
            continue
        recs = _import_iot23_zeek(path, max_rows=0)
        for r in recs:
            tc = str(r.get("threat_class") or "benign")
            by_class.setdefault(tc, []).append(r)

    selected_real: list[dict] = []
    for tc, rows in by_class.items():
        if tc == "benign":
            selected_real.extend(_sample_even(rows, benign_real))
        elif tc in ("ddos", "reconnaissance", "c2_beaconing"):
            selected_real.extend(_sample_even(rows, per_class_real))

    # Sort chronologically so temporal train/validation split stays honest.
    selected_real.sort(key=lambda r: str(r.get("timestamp") or ""))
    tmp_jsonl = datasets_dir / "_real_iot23_balanced.jsonl"
    tmp_jsonl.write_text(
        "\n".join(json.dumps(r) for r in selected_real) + "\n", encoding="utf-8"
    )

    real_adapter = create_adapter(tmp_jsonl, format="jsonl", source_id="iot23-multi")
    real_features = list(export_feature_records(real_adapter, source_id="iot23-multi"))
    for row, src in zip(real_features, selected_real):
        row["label"] = int(src.get("label") or 0)
        row["threat_class"] = str(src.get("threat_class") or "benign")
        row["source_dataset"] = "IoT-23"

    # Add real CTU-13 Scenario 10 Rbot ICMP DDoS + Normal university flows.
    ctu_rows = _import_ctu13_slice(
        datasets_dir / "ctu13_s10_full.binetflow", max_ddos=800, max_normal=800
    )
    ctu_features: list[dict] = []
    if ctu_rows:
        ctu_rows.sort(key=lambda r: str(r.get("timestamp") or ""))
        ctu_tmp = datasets_dir / "_real_ctu13_balanced.jsonl"
        ctu_tmp.write_text("\n".join(json.dumps(r) for r in ctu_rows) + "\n", encoding="utf-8")
        ctu_adapter = create_adapter(ctu_tmp, format="jsonl", source_id="ctu13-s10")
        ctu_features = list(export_feature_records(ctu_adapter, source_id="ctu13-s10"))
        for row, src in zip(ctu_features, ctu_rows):
            row["label"] = int(src.get("label") or 0)
            row["threat_class"] = str(src.get("threat_class") or "benign")
            row["source_dataset"] = "CTU-13-S10"

    # Supplement the 3 classes absent from IoT-23/CTU-13 conn logs using the heavy wire PCAP corpus.
    heavy_by_class: dict[str, list[dict]] = {}
    if heavy_features_path.is_file():
        with heavy_features_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                rec = json.loads(line)
                tc = str(rec.get("threat_class") or "benign")
                if tc in ("dga_dns_tunnelling", "encrypted_session_anomaly", "data_exfiltration", "benign"):
                    heavy_by_class.setdefault(tc, []).append(rec)

    heavy_selected: list[dict] = []
    for tc, rows in heavy_by_class.items():
        if tc == "benign":
            heavy_selected.extend(_sample_even(rows, benign_heavy))
        else:
            heavy_selected.extend(rows)

    # Per-class chronological 70/30 split WITHIN each dataset source (no cross-source
    # timestamp collision, no random leakage): first 70% -> train, last 30% -> val.
    def _split_temporal(rows_by_cls: dict[str, list[dict]], frac: float = 0.7) -> tuple[list[dict], list[dict]]:
        tr: list[dict] = []
        va: list[dict] = []
        for cls_rows in rows_by_cls.values():
            cls_sorted = sorted(cls_rows, key=lambda r: str(r.get("timestamp") or ""))
            cut = max(1, int(len(cls_sorted) * frac)) if len(cls_sorted) >= 2 else len(cls_sorted)
            tr.extend(cls_sorted[:cut])
            va.extend(cls_sorted[cut:])
        return tr, va

    real_by_cls: dict[str, list[dict]] = {}
    for r in real_features:
        real_by_cls.setdefault(str(r.get("threat_class") or "benign"), []).append(r)
    ctu_by_cls: dict[str, list[dict]] = {}
    for r in ctu_features:
        ctu_by_cls.setdefault(str(r.get("threat_class") or "benign"), []).append(r)
    heavy_sel_by_cls: dict[str, list[dict]] = {}
    for r in heavy_selected:
        heavy_sel_by_cls.setdefault(str(r.get("threat_class") or "benign"), []).append(r)

    real_tr, real_va = _split_temporal(real_by_cls, 0.7)
    ctu_tr, ctu_va = _split_temporal(ctu_by_cls, 0.7)
    heavy_tr, heavy_va = _split_temporal(heavy_sel_by_cls, 0.7)
    # Place train records strictly before validation records so train_per_class_bundle's
    # timestamp/order split preserves exact per-source temporal separation.
    train_part = real_tr + ctu_tr + heavy_tr
    val_part = real_va + ctu_va + heavy_va
    combined = train_part + val_part
    train_frac = len(train_part) / float(max(1, len(combined)))
    # Preserve original timestamps in raw_timestamp and give monotonic timestamps
    # solely so train_per_class_bundle respects our per-source temporal split.
    base_ep = 1704067200.0
    for idx, r in enumerate(combined):
        if "raw_timestamp" not in r and r.get("timestamp"):
            r["raw_timestamp"] = r["timestamp"]
        r["timestamp"] = datetime.fromtimestamp(base_ep + idx * 0.1, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    dist = dict(Counter(str(r.get("threat_class") or "benign") for r in combined))
    origin = dict(Counter(str(r.get("source_dataset") or "heavy_wire_corpus") for r in combined))

    bundle = train_per_class_bundle(
        combined,
        model_type="auto",
        train_fraction=train_frac,
        calibrate=True,
        epochs=epochs,
    )
    out = bundle.save(output_dir)
    report = build_evaluation_report(bundle)
    report["dataset_source"] = (
        "Stratosphere IoT-23 (6 captures: 34-1, 1-1, 8-1, 20-1, 21-1, 42-1) "
        "+ CTU-13 S10 (Rbot DDoS + Normal) "
        "+ heavy labeled wire PCAP corpus (DGA/DNS, TLS anomaly, exfil)"
    )
    report["class_distribution"] = dist
    report["source_distribution"] = origin
    report["production_accuracy_claim"] = False
    report_path = out / "evaluation_report.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "output_dir": str(out),
        "samples": len(combined),
        "class_distribution": dist,
        "source_distribution": origin,
        "macro_average": report.get("macro_average"),
        "classes": {
            k: {
                "model": v.get("model_type"),
                "f1": (v.get("candidates") or [{}])[0].get("validation_metrics", {}).get("f1"),
                "selected_metrics": next(
                    (c.get("validation_metrics") for c in (v.get("candidates") or []) if c.get("selected")),
                    {},
                ),
            }
            for k, v in (report.get("classes") or {}).items()
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Build unified real-world + wire-corpus DiodeGuard ML bundle.")
    parser.add_argument("--datasets-dir", default="var/datasets")
    parser.add_argument("--heavy-features", default="var/corpus/heavy_features.jsonl")
    parser.add_argument("--output-dir", default="models_bundle")
    parser.add_argument("--epochs", type=int, default=350)
    args = parser.parse_args()
    res = build_bundle(
        Path(args.datasets_dir),
        Path(args.heavy_features),
        Path(args.output_dir),
        epochs=args.epochs,
    )
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
