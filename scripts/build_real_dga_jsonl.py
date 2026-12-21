#!/usr/bin/env python3
"""Convert a balanced slice of real DGA/legit domains (var/datasets/dga_domains_full.csv)
into DiodeGuard feature snapshots via the exact streaming DNS feature pipeline.

Writes ``var/datasets/ingested/real_dga_domains.jsonl`` with identity fields stripped
so ``scripts/build_real_bundle.py`` automatically replaces synthetic DGA/DNS rows
with real-world DGA families (Gozi, Corebot, Conficker, Cryptolocker, etc.).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.adapters import create_adapter
from diodeguard.models.export import export_feature_records


def _sample_even(items: list[tuple[str, str, str]], limit: int) -> list[tuple[str, str, str]]:
    if len(items) <= limit:
        return list(items)
    step = len(items) / float(limit)
    return [items[int(i * step)] for i in range(limit)]


def build_real_dga_features(
    csv_path: Path,
    output_path: Path,
    *,
    per_class: int = 800,
) -> dict[str, object]:
    dga_rows: list[tuple[str, str, str]] = []
    legit_rows: list[tuple[str, str, str]] = []
    with csv_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.strip().split(",")
            if len(parts) < 3:
                continue
            cls_name, family, domain = parts[0].strip().lower(), parts[1].strip(), parts[2].strip().lower()
            if not domain or "." not in domain:
                continue
            if cls_name == "dga":
                dga_rows.append(("dga_dns_tunnelling", family, domain))
            elif cls_name == "legit":
                legit_rows.append(("benign", family, domain))

    selected = _sample_even(dga_rows, per_class) + _sample_even(legit_rows, per_class)
    base_ep = 1710000000.0
    tmp_events = output_path.parent / "_tmp_real_dga_events.jsonl"
    tmp_events.parent.mkdir(parents=True, exist_ok=True)
    with tmp_events.open("w", encoding="utf-8") as fh:
        for idx, (tc, family, domain) in enumerate(selected):
            ts = datetime.fromtimestamp(base_ep + idx * 0.5, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            # Rotate synthetic RFC-5737 client IDs so DNS client rolling stats stay realistic
            # (client IP is stripped right after feature export).
            client = f"198.51.100.{(idx % 120) + 1}"
            ev = {
                "timestamp": ts,
                "flow_id": f"dga-{idx + 1}",
                "src_ip": client,
                "dst_ip": "203.0.113.53",
                "src_port": 50000 + (idx % 10000),
                "dst_port": 53,
                "protocol": "UDP",
                "event_type": "dns",
                "query_name": domain,
                "record_type": "A",
                "bytes_out": 40 + len(domain),
                "bytes_in": 90 if tc == "benign" else 60,
                "packets": 2,
                "direction": "outbound",
            }
            fh.write(json.dumps(ev) + "\n")

    adapter = create_adapter(tmp_events, format="jsonl", source_id="real-dga-674k")
    features = list(export_feature_records(adapter, source_id="real-dga-674k"))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with output_path.open("w", encoding="utf-8") as out_fh:
        for rec, (tc, family, _domain) in zip(features, selected):
            out = dict(rec)
            for k in ("src_ip", "dst_ip", "flow_id"):
                out.pop(k, None)
            if isinstance(out.get("features"), dict):
                feats = dict(out["features"])
                for k in ("src_ip", "dst_ip", "flow_id"):
                    feats.pop(k, None)
                out["features"] = feats
            out["threat_class"] = tc
            out["label"] = 0 if tc == "benign" else 1
            out["source_dataset"] = "real-dga-674k"
            out["dga_family"] = family
            out["raw_pipeline_parity"] = True
            out_fh.write(json.dumps(out, sort_keys=True) + "\n")
            written += 1

    tmp_events.unlink(missing_ok=True)
    return {
        "input": str(csv_path),
        "output": str(output_path),
        "records": written,
        "dga_pool": len(dga_rows),
        "legit_pool": len(legit_rows),
        "per_class": per_class,
        "families_sampled": len({f for tc, f, _ in selected if tc != "benign"}),
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Build real DGA DNS feature JSONL from dga_domains_full.csv.")
    parser.add_argument("--input", default="var/datasets/dga_domains_full.csv")
    parser.add_argument("--output", default="var/datasets/ingested/real_dga_domains.jsonl")
    parser.add_argument("--per-class", type=int, default=800)
    args = parser.parse_args(argv)
    print(json.dumps(build_real_dga_features(Path(args.input), Path(args.output), per_class=args.per_class), indent=2))


if __name__ == "__main__":
    main()
