#!/usr/bin/env python3
"""Build an offline metadata-only JA3 threat-intel JSON from abuse.ch SSLBL CSV.

Reads ``var/datasets/abusech_ja3_fingerprints.csv`` (and optionally
``abusech_ssl_ip_blacklist.csv``) and emits ``var/intel/ja3_blocklist.json``
for passive TLS ClientHello reputation lookup without decryption or network calls.
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path


def build_ja3_intel(ja3_csv: Path, out: Path, *, ip_csv: Path | None = None) -> dict[str, object]:
    ja3_map: dict[str, dict[str, str]] = {}
    with ja3_csv.open("r", encoding="utf-8", errors="replace") as fh:
        lines = [ln for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
    for row in csv.reader(lines):
        if len(row) < 1:
            continue
        fp = row[0].strip().lower()
        if len(fp) != 32 or not all(c in "0123456789abcdef" for c in fp):
            continue
        ja3_map[fp] = {
            "first_seen": row[1].strip() if len(row) > 1 else "",
            "last_seen": row[2].strip() if len(row) > 2 else "",
            "reason": row[3].strip() if len(row) > 3 else "malware",
        }

    bad_ips: list[str] = []
    if ip_csv is not None and ip_csv.is_file():
        with ip_csv.open("r", encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                ln = ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                parts = ln.split(",")
                if parts:
                    candidate = parts[1].strip() if len(parts) > 1 and parts[1].strip().count(".") == 3 else parts[0].strip()
                    if candidate.count(".") == 3:
                        bad_ips.append(candidate)

    payload = {
        "source": "abuse.ch SSLBL (offline snapshot)",
        "metadata_only": True,
        "ja3_count": len(ja3_map),
        "bad_ip_count": len(bad_ips),
        "ja3": ja3_map,
        "bad_ips": sorted(set(bad_ips)),
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "output": str(out),
        "ja3_count": len(ja3_map),
        "bad_ip_count": len(payload["bad_ips"]),
        "reasons": sorted({v["reason"] for v in ja3_map.values() if v.get("reason")}),
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Compile abuse.ch SSLBL JA3 CSV into offline JSON intel.")
    parser.add_argument("--ja3-csv", default="var/datasets/abusech_ja3_fingerprints.csv")
    parser.add_argument("--ip-csv", default="var/datasets/abusech_ssl_ip_blacklist.csv")
    parser.add_argument("--output", default="var/intel/ja3_blocklist.json")
    args = parser.parse_args(argv)
    res = build_ja3_intel(Path(args.ja3_csv), Path(args.output), ip_csv=Path(args.ip_csv))
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
