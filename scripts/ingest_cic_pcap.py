#!/usr/bin/env python3
"""Unified PCAP slice & feature-export pipeline for CIC / CESNET / MAWI captures.

Runs raw ``.pcap`` / ``.pcapng`` files through DiodeGuard's own passive
``PCAPAdapter -> StreamPipeline -> export_feature_records()`` so training
features match live inference 1:1 (NO prebuilt CICFlowMeter CSVs).

Strips host-identity fields (``src_ip``, ``dst_ip``, ``flow_id``) from the
exported training records to prevent IP memorization/leakage.

Optionally slices huge PCAPs first using ``D:\\Wireshark\\editcap.exe`` (or
``editcap`` on PATH) so disk usage stays small.

Examples:
    python scripts/ingest_cic_pcap.py \\
        --input var/datasets/raw/cic_ddos2019_ntp.pcap \\
        --label ddos --source-name cic-ddos2019-ntp \\
        --max-packets 50000 \\
        --output var/datasets/ingested/cic_ddos2019_ntp.jsonl
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.adapters import create_adapter
from diodeguard.models.export import export_feature_records

IDENTITY_FIELDS = ("src_ip", "dst_ip", "flow_id")
VALID_CLASSES = (
    "benign",
    "ddos",
    "reconnaissance",
    "c2_beaconing",
    "dga_dns_tunnelling",
    "encrypted_session_anomaly",
    "data_exfiltration",
)


def find_editcap() -> str | None:
    found = shutil.which("editcap")
    if found:
        return found
    for candidate in (
        Path(r"D:\Wireshark\editcap.exe"),
        Path(r"C:\Program Files\Wireshark\editcap.exe"),
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def slice_pcap(src: Path, dest: Path, *, max_packets: int) -> Path:
    """Slice first ``max_packets`` packets using editcap when available."""
    editcap = find_editcap()
    if not editcap or max_packets <= 0:
        return src
    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = [editcap, "-c", str(max_packets), str(src), str(dest)]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    # editcap -c writes <stem>_00000_<ts>.<ext> when splitting
    pattern = sorted(dest.parent.glob(f"{dest.stem}_*{dest.suffix}"))
    if proc.returncode == 0 and pattern:
        return pattern[0]
    if proc.returncode == 0 and dest.is_file():
        return dest
    return src


def sanitize_training_record(
    rec: dict[str, Any],
    *,
    threat_class: str,
    source_name: str,
) -> dict[str, Any]:
    """Strip host-identity fields and attach ground-truth capture label."""
    out = dict(rec)
    for field in IDENTITY_FIELDS:
        out.pop(field, None)
    if isinstance(out.get("features"), dict):
        feats = dict(out["features"])
        for field in IDENTITY_FIELDS:
            feats.pop(field, None)
        out["features"] = feats
    out["threat_class"] = threat_class
    out["label"] = 0 if threat_class == "benign" else 1
    out["source_dataset"] = source_name
    out["raw_pipeline_parity"] = True
    return out


def ingest_pcap(
    input_path: Path,
    output_path: Path,
    *,
    threat_class: str,
    source_name: str,
    max_packets: int = 50_000,
    max_records: int = 20_000,
    slice_dir: Path | None = None,
) -> dict[str, Any]:
    if threat_class not in VALID_CLASSES:
        raise ValueError(f"unsupported threat_class: {threat_class!r}")
    if not input_path.is_file():
        raise FileNotFoundError(f"PCAP not found: {input_path}")

    effective = input_path
    if max_packets > 0 and slice_dir is not None:
        slice_dest = slice_dir / f"{input_path.stem}_slice.pcap"
        effective = slice_pcap(input_path, slice_dest, max_packets=max_packets)

    adapter = create_adapter(effective, format="auto", source_id=source_name)
    exported: list[dict[str, Any]] = []
    for idx, rec in enumerate(export_feature_records(adapter, source_id=source_name)):
        if max_records and idx >= max_records:
            break
        exported.append(
            sanitize_training_record(
                rec, threat_class=threat_class, source_name=source_name
            )
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        "\n".join(json.dumps(r, sort_keys=True) for r in exported)
        + ("\n" if exported else ""),
        encoding="utf-8",
    )
    return {
        "input": str(input_path),
        "effective_input": str(effective),
        "output": str(output_path),
        "source_dataset": source_name,
        "threat_class": threat_class,
        "records": len(exported),
        "identity_fields_stripped": list(IDENTITY_FIELDS),
        "ingested_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Ingest raw CIC/CESNET/MAWI PCAPs via DiodeGuard's exact streaming feature pipeline."
    )
    parser.add_argument("--input", required=True, help="Raw .pcap or .pcapng path")
    parser.add_argument("--output", required=True, help="Output labeled feature JSONL path")
    parser.add_argument("--label", required=True, choices=VALID_CLASSES)
    parser.add_argument("--source-name", required=True, help="Capture/scenario name (e.g. cic-ddos2019-ntp)")
    parser.add_argument("--max-packets", type=int, default=50_000, help="Slice packet cap via editcap (0 = no slice)")
    parser.add_argument("--max-records", type=int, default=20_000, help="Max feature snapshots to export")
    parser.add_argument("--slice-dir", default="var/datasets/slices", help="Temp folder for sliced PCAPs")
    args = parser.parse_args(argv)
    summary = ingest_pcap(
        Path(args.input),
        Path(args.output),
        threat_class=args.label,
        source_name=args.source_name,
        max_packets=args.max_packets,
        max_records=args.max_records,
        slice_dir=Path(args.slice_dir) if args.max_packets > 0 else None,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
