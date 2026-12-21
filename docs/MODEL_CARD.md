# DiodeGuard Model Card

> **Honesty notice:** `production_accuracy_claim: false`. All metrics below are measured on local, read-only validation splits — never claimed as production/field accuracy.

## 1. Default Shipped Bundle (`models_bundle/`, Auto-Selected)

Built by `scripts/build_real_bundle.py` with a **per-source chronological 70/30 temporal split** (zero random-row leakage). The dashboard automatically selects and runs this bundle silently on loaded traffic — no manual dropdown selection required.

- **Training rows:** `8,680` total:
  - **`4,600`** real **Stratosphere IoT-23** flows across 6 captures (`34-1`, `1-1`, `8-1`, `20-1`, `21-1`, `42-1`)
  - **`1,600`** real **CTU-13 Scenario 10** flows (`800` Rbot ICMP DDoS + `800` Normal university flows)
  - **`2,480`** heavy wire-format PCAP corpus flows (`560` DGA/DNS, `560` TLS anomaly, `560` exfiltration, `800` benign)
- **Additional datasets & intel cached locally (`var/datasets/`):**
  - `tranco_top1m.csv.zip` (1M benign domains) → compiled to `tranco_ngram.json` (100k domains, 1,200 bigrams, 5k allowlist via `scripts/build_tranco_baseline.py`)
  - `dga_domains_full.csv` (`19.95 MB`, **`674,898`** domains: `337,500` real DGA families + `337,398` legit)
  - `ctu13_s10_full.binetflow` (`179 MB`, `1,309,791` total flows, `106,352` Rbot botnet)
  - `ctu_botnet42_ssl.log` (`12.97 MB`, **`59,904`** real CTU Neris Zeek SSL/TLS metadata rows)
  - `abusech_ja3_fingerprints.csv` (`97` active malware JA3s) & `abusech_ssl_ip_blacklist.csv` → compiled to `var/intel/ja3_blocklist.json` via `scripts/build_ja3_intel.py`
  - `mawi_2025_slice.pcap` (`10.95 MB` decompressed, **`147,778`** real MAWI 2025 backbone packets)
- **Raw-PCAP parity & holdout tooling:**
  - `scripts/ingest_cic_pcap.py`: slices raw `.pcap`/`.pcapng` files (via `editcap`) and runs them through `PCAPAdapter -> StreamPipeline -> export_feature_records()` with `src_ip`, `dst_ip`, and `flow_id` stripped before fitting.
  - `scripts/build_real_bundle.py`: auto-loads `var/datasets/ingested/*.jsonl`, prints `real_rows` / `synthetic_rows` / `real_pct` provenance, and supports `--holdout-source` leave-one-scenario-out evaluation.
- **Real MAWI 2025 Backbone Stress Test (`var/reports/mawi_bench.json`):**
  - `147,778` real packets (`1.063s` capture window, `122.99 MB` flow bytes, `0` malformed, `0` dropped, `925.58 Mbps` represented)
  - Latency: `p50 = 2.95 ms`, `p95 = 4.40 ms`, `p99 = 6.28 ms`, `max = 29.96 ms`
  - Bounded memory: `58,133 KB` peak (~56.8 MB), `198,747` key evictions, `246,762` history evictions (zero unbounded growth)
  - Deduplication: `188,489` duplicate alerts suppressed → `315` unique alerts (`15s` window)
  - Single-core raw-PCAP throughput: **`325.35 events/sec`** (vs `5,024+ events/sec` on pre-parsed JSONL), showing honestly why high-cardinality 1 Gbps+ backbone links shard across workers or run Zeek/NFStream upstream.
- **Optional manual drop-ins (`var/datasets/raw/`):** place `CIC-Bell-DNS-EXF-2021`, `CIC-DDoS2019` (raw PCAP slices), `CESNET-TLS22/QUIC22` (or `USTC-TFC2016`), or Kaggle CSVs (`CIC-IDS2017`, `UNSW-NB15`) and run `scripts/ingest_cic_pcap.py` + `scripts/build_real_bundle.py`.
- **Macro summary (`threshold=0.50`, no post-hoc threshold tuning):** F1 **`0.916`**, PR-AUC **`0.965`**, Precision **`0.943`**, Recall **`0.895`**, FPR **`0.0049`**.

| Threat class | Source | Selected model | Precision | Recall | F1 (@0.5) | PR-AUC | FPR |
|---|---|---|---:|---:|---:|---:|---:|
| `ddos` | Real IoT-23 Mirai + CTU-13 S10 Rbot | `logistic` | 1.000 | 0.983 | **0.992** | 0.993 | 0.000 |
| `reconnaissance` | Real IoT-23 (1-1, 34-1, 42-1) | `logistic` | 1.000 | 0.983 | **0.992** | 0.985 | 0.000 |
| `c2_beaconing` | Real IoT-23 (6 captures) | `logistic` | 0.888 | 0.927 | **0.907** | 0.973 | 0.015 |
| `dga_dns_tunnelling` | Heavy wire PCAP | `logistic` | 1.000 | 0.774 | **0.872** | 0.932 | 0.000 |
| `encrypted_session_anomaly` | Heavy wire PCAP | `logistic` | 0.771 | 0.702 | **0.735** | 0.905 | 0.014 |
| `data_exfiltration` | Heavy wire PCAP | `logistic` | 1.000 | 1.000 | **1.000** | 1.000 | 0.000 |

*Deterministic rule detectors remain authoritative for all 6 classes. Heavy wire PCAP classes represent synthetic wire-format captures, not field malware traffic.*

---

## 2. Earlier Local Bundles (Reference)

All models run **pure-Python inference** (`diodeguard/models/inference.py`) on passive, metadata-only features—zero payload decryption, zero outbound calls, zero runtime dependency on `scikit-learn` or `LightGBM`. Heuristic detectors remain the authoritative alerting layer; ML bundles are advisory and never mutate heuristic alerts.

---

## Shipped & Verified Model Bundles

| Bundle Path | Dataset & Size | Split Strategy | Validation Highlights (`production_accuracy_claim: false`) |
|---|---|---|---|
| `models_bundle/` | Deterministic synthetic features (840 rows, 34 features) | Time-ordered | Baseline shipped bundle for instant offline startup |
| `var/corpus/models_bundle_heavy/` | 12,000-packet 2-wave wire-format corpus (121 features, 3,600 held-out) | 70/30 time-ordered | All 6 classes `logistic` · **Macro F1 `0.926`**, Precision **`1.000`**, Recall **`0.875`**, PR-AUC **`0.891`**, **FPR `0.000`** |
| `var/datasets/models_bundle_iot23/` | **Real Stratosphere IoT-23 Scenario 34-1 (Mirai Botnet)** (23,145 real flows, 119 features, 6,944 held-out) | 70/30 time-ordered | **`ddos` (exported `isolation_forest`):** **F1 `0.9937`** (P `0.9879`, R `0.9996`, PR-AUC `0.99997`, FPR `0.0237`)<br>**`c2_beaconing` (`logistic`):** **F1 `0.9674`** (P `0.9380`, R `0.9986`, PR-AUC `0.8716`, FPR `0.0305`) |

---

## Training & Validation Protocol
1. **No leakage:** Time-ordered splits (`train` strictly precedes `validation`). Imputers, scalers, and Platt calibration fit on training/validation splits only.
2. **Real metrics over accuracy:** Reports **Precision, Recall, F1, PR-AUC, FPR, and confusion counts** per class—never accuracy alone on imbalanced datasets.
3. **Key empirical finding:** A single generic unsupervised anomaly model misses non-volume threats like DGA domains and low-rate scans, which is why DiodeGuard pairs **6 specialized streaming detectors** with per-class calibrated ML models.
4. **Ablation:** Run `python scripts/evaluate_ablation.py` to compare Rules-Only vs. ML-Only vs. Rules+ML (`var/reports/ablation.json`).

---

## Limitations & Ethical Boundaries
- **No production accuracy claim:** All metrics above describe their specific datasets. Retrain on labeled traffic from the target enclave before operational claims.
- **Encrypted visibility:** Encrypted ClientHello (ECH) hides SNI; fallback relies on packet-size/timing sequences and JA3/JA4/JA3S metadata. DoH/DoT hides plaintext DNS queries.
- **No attribution to spoofed sources:** High source-IP entropy signals spoofing; alerts describe the victim and pattern rather than blaming spoofed source IPs.
- **Advisory only:** ML scores never trigger automated blocking across the one-way data diode.
