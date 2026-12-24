# High-Speed Ingest Guide (1 Gbps+ Links)

## Honest Single-Core Baseline
- **Pre-parsed JSONL pipeline:** **`~5,025 events/s`** sustained (`p95 = 0.41 ms`) on a single core.
- **Raw single-core pure-Python PCAP parsing:** **`325.35 pkt/s`** (`p95 = 4.40 ms`) on a `1.063s` slice of a `~926 Mbps` MAWI 2025 ISP backbone trace.
- *Takeaway:* Pure Python inside the enclave excels at **flow/metadata analytics**, not raw wire-speed PCAP decoding at 1 Gbps+.

## Recommended 1 Gbps–10 Gbps Architecture (Strictly One-Way)

```text
Gateway / SPAN (1–10 Gbps)
        │  1-way hardware data diode / optical TAP
        ▼
  Upstream Metadata Extractors (C/C++, outside diodeguard/)
  ├── Zeek (conn.log, dns.log, ssl.log + JA3/JA4)
  └── Suricata (eve.json alerts + metadata)
        │  5-tuple hash sharding into N read-only spool dirs
        ├──► var/spool/shard-0/ ──► DiodeGuard Worker #0 (isolated state + checkpoint)
        ├──► var/spool/shard-1/ ──► DiodeGuard Worker #1 (isolated state + checkpoint)
        ├──► var/spool/shard-2/ ──► DiodeGuard Worker #2 (isolated state + checkpoint)
        └──► var/spool/shard-3/ ──► DiodeGuard Worker #3 (isolated state + checkpoint)
                                         │
                                         ▼
                        Append-only SHA-256 alerts.jsonl
```

## Example Sharded Worker Config
Copy [runtime_config.sharded.example.json](runtime_config.sharded.example.json) per shard (adjust `spool_dir`, `alerts_path`, `checkpoint_path`, `health_path`, and `lock_path`), then run:

```bash
python scripts/run_worker.py --config var/runtime_config.shard0.json --forever
python scripts/run_worker.py --config var/runtime_config.shard1.json --forever
```

## Replacing the Last Synthetic Rows (`16.56%`)
To replace the remaining `1,920` synthetic rows (`encrypted_session_anomaly`, `data_exfiltration`) in `models_bundle/` with real labeled PCAPs (e.g., `USTC-TFC2016`, `CESNET-TLS22/QUIC22`, `CIC-Bell-DNS-EXF-2021`):

```powershell
# 1. Stage raw labeled .pcap slices in var/datasets/raw/
# 2. Extract DiodeGuard-compatible metadata features through our own pipeline
python scripts/ingest_cic_pcap.py --input var/datasets/raw/<tls_malware.pcap> `
  --output var/datasets/ingested/tls_malware.jsonl --label encrypted_session_anomaly --source-name ustc-tfc2016
# 3. Rebuild models_bundle/ (automatically swaps out synthetic rows for real ones)
python scripts/build_real_bundle.py --output-dir models_bundle
```
*(We deliberately do **not** mix anonymized CICFlowMeter batch CSVs without `src_ip`/`dst_ip` — verified to degrade streaming features and spike benign Wi-Fi/MAWI FPR.)*
