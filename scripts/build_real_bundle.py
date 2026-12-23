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
from scripts.import_cic_csvs import load_cic_csv_slice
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


def _strip_identity_fields(rec: dict) -> dict:
    out = dict(rec)
    for k in ("src_ip", "dst_ip", "flow_id"):
        out.pop(k, None)
    if isinstance(out.get("features"), dict):
        feats = dict(out["features"])
        for k in ("src_ip", "dst_ip", "flow_id"):
            feats.pop(k, None)
        out["features"] = feats
    return out


def compute_provenance(rows: list[dict]) -> dict[str, object]:
    real_rows = sum(1 for r in rows if str(r.get("source_dataset") or "") != "heavy_wire_corpus")
    synth_rows = len(rows) - real_rows
    return {
        "total_rows": len(rows),
        "real_rows": real_rows,
        "synthetic_rows": synth_rows,
        "real_pct": round((real_rows * 100.0 / len(rows)), 2) if rows else 0.0,
    }


def _load_real_benign_pcap(
    pcap_path: Path,
    *,
    source_name: str,
    max_events: int = 1200,
) -> list[dict]:
    """Load real benign traffic metadata (e.g. Wi-Fi HTTPS or MAWI backbone)
    strictly as negative training examples so models stop flagging fast
    single-source HTTPS downloads as DDoS. Strips all host identity fields."""
    if not pcap_path.is_file():
        return []
    adapter = create_adapter(pcap_path, format="auto", source_id=source_name)
    out: list[dict] = []
    for rec in export_feature_records(adapter, source_id=source_name):
        rec = _strip_identity_fields(rec)
        rec["label"] = 0
        rec["threat_class"] = "benign"
        rec["source_dataset"] = source_name
        out.append(rec)
        if max_events > 0 and len(out) >= max_events:
            break
    return out


def _load_ingested_real_pcaps(ingested_dir: Path) -> list[dict]:
    """Load any real CIC/CESNET/MAWI JSONLs produced by scripts/ingest_cic_pcap.py."""
    if not ingested_dir.is_dir():
        return []
    rows: list[dict] = []
    for path in sorted(ingested_dir.glob("*.jsonl")):
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.strip():
                    rows.append(_strip_identity_fields(json.loads(line)))
    return rows


def build_bundle(
    datasets_dir: Path,
    heavy_features_path: Path,
    output_dir: Path,
    *,
    per_class_real: int = 1000,
    benign_real: int = 1600,
    benign_heavy: int = 800,
    epochs: int = 350,
    holdout_source: str = "",
    include_cic_csvs: bool = False,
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

    # Opt-in only (--include-cic-csvs): anonymized CICFlowMeter batch CSVs lack real src_ip/dst_ip
    # and degrade streaming pair/window features (verified: 0.00% -> 22.34% Wi-Fi FPR, Macro F1 0.90 -> 0.76).
    cic_features: list[dict] = []
    if include_cic_csvs:
        cic_specs = [
            ("cic2017/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv", "CIC-IDS2017-DDoS", "ddos"),
            ("cse2018/Wednesday-21-02-2018_DDoS.csv", "CSE-CIC-2018-DDoS", "ddos"),
            ("cse2018/Friday-02-03-2018_Botnet.csv", "CSE-CIC-2018-Botnet", "botnet"),
            ("cse2018/Thursday-01-03-2018_Infiltration.csv", "CSE-CIC-2018-Infiltration", "infiltration"),
        ]
        for rel_path, src_name, mode in cic_specs:
            fp = datasets_dir / rel_path
            if not fp.is_file():
                continue
            cic_rows = load_cic_csv_slice(fp, source_name=src_name, attack_mode=mode, max_attack=800, max_benign=800)
            if not cic_rows:
                continue
            cic_tmp = datasets_dir / f"_real_{src_name.lower().replace('-', '_')}.jsonl"
            cic_tmp.write_text("\n".join(json.dumps(r) for r in cic_rows) + "\n", encoding="utf-8")
            cic_adapter = create_adapter(cic_tmp, format="jsonl", source_id=src_name.lower())
            extracted = list(export_feature_records(cic_adapter, source_id=src_name.lower()))
            for row, src in zip(extracted, cic_rows):
                row = _strip_identity_fields(row)
                row["label"] = int(src.get("label") or 0)
                row["threat_class"] = str(src.get("threat_class") or "benign")
                row["source_dataset"] = src_name
                cic_features.append(row)

    # Auto-load any real raw-PCAP features ingested via scripts/ingest_cic_pcap.py.
    ingested_real = _load_ingested_real_pcaps(datasets_dir / "ingested")
    ingested_classes = {str(r.get("threat_class") or "") for r in ingested_real}

    # Include real benign high-rate traffic slices (chronologically split inside
    # the 70/30 per-source temporal split below) so the linear DDoS model sees
    # genuine single-source HTTPS downloads and backbone bursts as benign.
    benign_extra_real: list[dict] = []
    live_wifi_path = ROOT / "var" / "spool" / "live_wifi.pcapng"
    if live_wifi_path.is_file():
        benign_extra_real.extend(
            _load_real_benign_pcap(live_wifi_path, source_name="live-wifi-benign", max_events=676)
        )
    mawi_path = datasets_dir / "mawi_2025_slice.pcap"
    if mawi_path.is_file():
        benign_extra_real.extend(
            _load_real_benign_pcap(mawi_path, source_name="MAWI-2025-benign", max_events=1200)
        )

    # Supplement only threat classes NOT yet covered by real ingested PCAPs.
    heavy_by_class: dict[str, list[dict]] = {}
    if heavy_features_path.is_file():
        with heavy_features_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                rec = json.loads(line)
                tc = str(rec.get("threat_class") or "benign")
                if tc in ("dga_dns_tunnelling", "encrypted_session_anomaly", "data_exfiltration", "benign"):
                    if tc != "benign" and tc in ingested_classes:
                        continue
                    heavy_by_class.setdefault(tc, []).append(rec)

    heavy_selected: list[dict] = []
    heavy_has_attacks = any(tc != "benign" and rows for tc, rows in heavy_by_class.items())
    for tc, rows in heavy_by_class.items():
        if tc == "benign":
            # Always keep same-source benign rows when heavy_wire_corpus still supplies
            # attack classes, preventing cross-source shortcut bias (fake F1 = 1.000).
            if not heavy_has_attacks and "benign" in ingested_classes and len(ingested_real) >= benign_heavy:
                continue
            heavy_selected.extend(_sample_even(rows, benign_heavy))
        else:
            heavy_selected.extend(rows)

    for r in heavy_selected:
        r.setdefault("source_dataset", "heavy_wire_corpus")

    # Strip host-identity fields from all records before fitting.
    real_features = [_strip_identity_fields(r) for r in real_features]
    ctu_features = [_strip_identity_fields(r) for r in ctu_features]
    heavy_selected = [_strip_identity_fields(r) for r in heavy_selected]

    # Per-class chronological 70/30 split WITHIN each dataset source (or strict
    # leave-one-scenario-out when --holdout-source is given).
    def _split_temporal(rows_by_cls: dict[str, list[dict]], frac: float = 0.7) -> tuple[list[dict], list[dict]]:
        tr: list[dict] = []
        va: list[dict] = []
        for cls_rows in rows_by_cls.values():
            cls_sorted = sorted(cls_rows, key=lambda r: str(r.get("timestamp") or ""))
            cut = max(1, int(len(cls_sorted) * frac)) if len(cls_sorted) >= 2 else len(cls_sorted)
            tr.extend(cls_sorted[:cut])
            va.extend(cls_sorted[cut:])
        return tr, va

    all_rows = real_features + ctu_features + cic_features + ingested_real + benign_extra_real + heavy_selected
    if holdout_source:
        train_part = [r for r in all_rows if str(r.get("source_dataset") or "") != holdout_source]
        val_part = [r for r in all_rows if str(r.get("source_dataset") or "") == holdout_source]
        split_mode = f"leave_one_scenario_out:{holdout_source}"
    else:
        grouped: dict[tuple[str, str], list[dict]] = {}
        for r in all_rows:
            key = (str(r.get("source_dataset") or "heavy_wire_corpus"), str(r.get("threat_class") or "benign"))
            grouped.setdefault(key, []).append(r)
        train_part = []
        val_part = []
        for rows in grouped.values():
            tr, va = _split_temporal({"_": rows}, 0.7)
            train_part.extend(tr)
            val_part.extend(va)
        split_mode = "per_source_temporal_70_30"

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
    provenance = compute_provenance(combined)

    bundle = train_per_class_bundle(
        combined,
        model_type="auto",
        domain_invariant_features=True,
        train_fraction=train_frac,
        calibrate=True,
        epochs=epochs,
    )
    out = bundle.save(output_dir)
    report = build_evaluation_report(bundle)
    report["dataset_source"] = (
        "Stratosphere IoT-23 (6 captures) + CTU-13 S10 (Rbot DDoS + Normal)"
        + (f" + CIC-IDS2017/CSE-CIC-IDS2018 ({len(cic_features)} rows)" if cic_features else "")
        + (f" + real benign Wi-Fi/MAWI ({len(benign_extra_real)} rows)" if benign_extra_real else "")
        + (f" + ingested real PCAPs ({len(ingested_real)} rows)" if ingested_real else "")
        + (" + heavy labeled wire PCAP corpus" if heavy_selected else "")
    )
    report["split_mode"] = split_mode
    report["provenance"] = provenance
    report["identity_fields_stripped"] = ["src_ip", "dst_ip", "flow_id"]
    report["feature_selection"] = "per_class_domain_invariant"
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
    parser.add_argument("--holdout-source", default="", help="Optional source_dataset held out for validation")
    parser.add_argument("--include-cic-csvs", action="store_true", help="Opt-in: include staged CIC batch CSV slices (experimental)")
    args = parser.parse_args()
    res = build_bundle(
        Path(args.datasets_dir),
        Path(args.heavy_features),
        Path(args.output_dir),
        epochs=args.epochs,
        holdout_source=args.holdout_source,
        include_cic_csvs=args.include_cic_csvs,
    )
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
