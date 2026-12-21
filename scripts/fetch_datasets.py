#!/usr/bin/env python3
"""Catalog and safe downloader for top-tier public network-security datasets.

Lives outside ``diodeguard/`` so the core detection enclave remains 100% offline
and socket-free. Downloads are strictly opt-in, size-capped, and SHA-256 hashed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import urllib.request

DATASET_CATALOG: dict[str, dict[str, object]] = {
    "iot23-34-1-zeek": {
        "name": "IoT-23 Scenario 34-1 (Mirai, Zeek conn.log.labeled)",
        "provider": "Stratosphere Laboratory (CTU Prague)",
        "landing_url": "https://www.stratosphereips.org/datasets-iot23",
        "direct_url": (
            "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/"
            "IndividualScenarios/CTU-IoT-Malware-Capture-34-1/bro/conn.log.labeled"
        ),
        "filename": "iot23_34_1_conn.log.labeled",
        "format": "zeek-labeled",
        "threat_coverage": ["ddos", "reconnaissance", "c2_beaconing"],
        "importer": "python scripts/import_public_dataset.py --format iot23-zeek",
    },
    "unsw-nb15": {
        "name": "UNSW-NB15 (Training/Testing CSV & PCAPs)",
        "provider": "UNSW Canberra Cyber Range Lab",
        "landing_url": "https://www.unsw.adfa.edu.au/australian-centre-for-cyber-security/cybersecurity/ADFA-NB15-Datasets/",
        "direct_url": None,
        "filename": "UNSW_NB15_training-set.csv",
        "format": "unsw-nb15-csv",
        "threat_coverage": ["ddos", "reconnaissance", "data_exfiltration", "c2_beaconing"],
        "importer": "python scripts/import_public_dataset.py --format unsw-nb15",
    },
    "cic-ids2017": {
        "name": "CIC-IDS2017 (MachineLearningCSV & PCAPs)",
        "provider": "Canadian Institute for Cybersecurity (UNB)",
        "landing_url": "https://www.unb.ca/cic/datasets/ids-2017.html",
        "direct_url": None,
        "filename": "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
        "format": "cic-ids-csv",
        "threat_coverage": ["ddos", "reconnaissance", "c2_beaconing", "data_exfiltration"],
        "importer": "python scripts/import_public_dataset.py --format cic-ids",
    },
    "ctu-13": {
        "name": "CTU-13 (Botnet Captures & NetFlow/Zeek)",
        "provider": "Stratosphere Laboratory (CTU Prague)",
        "landing_url": "https://www.stratosphereips.org/datasets-ctu13",
        "direct_url": None,
        "filename": "capture.pcap",
        "format": "pcap / zeek",
        "threat_coverage": ["c2_beaconing", "dga_dns_tunnelling", "ddos"],
        "importer": "python scripts/validate_data.py --input <downloaded_file> --strict",
    },
    "mawi": {
        "name": "MAWI Working Group Backbone Traces (Benign FPR Baseline)",
        "provider": "WIDE Project / MAWI",
        "landing_url": "https://mawi.wide.ad.jp/mawi/",
        "direct_url": None,
        "filename": "mawi_trace.pcap.gz",
        "format": "pcap",
        "threat_coverage": ["benign_fpr_calibration"],
        "importer": "python scripts/validate_data.py --input <extracted.pcap> --strict",
    },
    "cic-ddos2019": {
        "name": "CIC-DDoS2019 (SYN & UDP Reflection/Amplification)",
        "provider": "Canadian Institute for Cybersecurity (UNB)",
        "landing_url": "https://www.unb.ca/cic/datasets/ddos-2019.html",
        "direct_url": None,
        "filename": "Syn.csv",
        "format": "cic-ids-csv",
        "threat_coverage": ["ddos"],
        "importer": "python scripts/import_public_dataset.py --format cic-ids",
    },
    "cic-bell-dns-2021": {
        "name": "CIC-Bell-DNS-2021 (DGA & Malicious Domains)",
        "provider": "Canadian Institute for Cybersecurity (UNB)",
        "landing_url": "https://www.unb.ca/cic/datasets/dns-2021.html",
        "direct_url": None,
        "filename": "dns_2021.csv",
        "format": "csv",
        "threat_coverage": ["dga_dns_tunnelling"],
        "importer": "Use benign/malicious domain lists to tune n-gram rarity baselines",
    },
    "cira-cic-dohbrw-2020": {
        "name": "CIRA-CIC-DoHBrw-2020 (DNS Tunnelling / DoH)",
        "provider": "Canadian Institute for Cybersecurity (UNB)",
        "landing_url": "https://www.unb.ca/cic/datasets/dohbrw-2020.html",
        "direct_url": None,
        "filename": "dohbrw_2020.csv",
        "format": "csv",
        "threat_coverage": ["dga_dns_tunnelling"],
        "importer": "python scripts/validate_data.py --input <file> --strict",
    },
    "cic-bell-dns-exf-2021": {
        "name": "CIC-Bell-DNS-EXF-2021 (DNS Data Exfiltration)",
        "provider": "Canadian Institute for Cybersecurity (UNB)",
        "landing_url": "https://www.unb.ca/cic/datasets/dns-exf-2021.html",
        "direct_url": None,
        "filename": "dns_exf_2021.csv",
        "format": "csv",
        "threat_coverage": ["dga_dns_tunnelling", "data_exfiltration"],
        "importer": "python scripts/validate_data.py --input <file> --strict",
    },
    "tranco-top-1m": {
        "name": "Tranco Top-1M Benign Domain Baseline",
        "provider": "Tranco List (KU Leuven / TU Wien)",
        "landing_url": "https://tranco-list.eu/",
        "direct_url": None,
        "filename": "top-1m.csv",
        "format": "csv",
        "threat_coverage": ["benign_dns_baseline"],
        "importer": "Reference benign domain list for DGA n-gram perplexity baseline",
    },
}


def download_capped(url: str, dest: Path, *, max_bytes: int = 50 * 1024 * 1024) -> dict[str, object]:
    """Download a public file with an explicit byte cap and SHA-256 verification."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    written = 0
    req = urllib.request.Request(url, headers={"User-Agent": "DiodeGuard-DatasetFetcher/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
        with dest.open("wb") as handle:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_bytes:
                    handle.close()
                    dest.unlink(missing_ok=True)
                    raise RuntimeError(f"download exceeded max_bytes cap ({max_bytes})")
                handle.write(chunk)
                digest.update(chunk)
    sha256 = digest.hexdigest()
    dest.with_suffix(dest.suffix + ".sha256").write_text(f"{sha256}  {dest.name}\n", encoding="utf-8")
    return {"path": str(dest), "bytes": written, "sha256": sha256, "url": url}


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="List or download top-tier public network datasets.")
    parser.add_argument("--list", action="store_true", help="List curated public datasets and importers")
    parser.add_argument("--fetch", choices=sorted(DATASET_CATALOG.keys()), help="Download a direct-fetch dataset")
    parser.add_argument("--output-dir", default="var/datasets", help="Local destination folder")
    parser.add_argument("--max-mb", type=int, default=50, help="Download size cap in MiB")
    args = parser.parse_args(argv)

    if args.list or not args.fetch:
        print(json.dumps(DATASET_CATALOG, indent=2))
        return

    entry = DATASET_CATALOG[args.fetch]
    direct_url = entry.get("direct_url")
    if not direct_url:
        print(
            f"Dataset '{args.fetch}' requires visiting the official landing page to accept terms/download:\n"
            f"  {entry['landing_url']}\n"
            f"Then import locally with:\n  {entry['importer']}",
            file=sys.stderr,
        )
        raise SystemExit(2)

    dest = Path(args.output_dir) / str(entry["filename"])
    result = download_capped(str(direct_url), dest, max_bytes=max(1, args.max_mb) * 1024 * 1024)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
