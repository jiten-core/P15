# DiodeGuard Model Card

> **Honesty notice:** `production_accuracy_claim: false`. All metrics below are measured on local, read-only validation splits — never claimed as production/field accuracy.

## 1. Default Shipped Bundle (`models_bundle/`, Auto-Selected)

Built by `scripts/build_real_bundle.py` with a **per-source chronological 70/30 temporal split** (zero random-row leakage, zero IP/`flow_id` features, same-source benign rows retained to prevent cross-source shortcut bias). The dashboard automatically selects and runs this bundle silently on loaded traffic.

- **Training rows:** `11,596` total (**`9,676` = `83.44%` real**, `1,920` = `16.56%` synthetic; **per-class domain-invariant features** via `CLASS_FEATURE_WHITELIST` — identity fields `src_ip`, `dst_ip`, `flow_id` stripped before training):
  - **`4,600`** real **Stratosphere IoT-23** flows across 6 captures (`34-1`, `1-1`, `8-1`, `20-1`, `21-1`, `42-1`)
  - **`1,600`** real **CTU-13 Scenario 10** flows (`800` Rbot ICMP DDoS + `800` Normal university flows)
  - **`1,600`** real **25-family DGA DNS** flows (`real-dga-674k`, sampled from `337,500` DGA + `337,398` legit domains via `scripts/build_real_dga_jsonl.py`)
  - **`1,200`** real **MAWI 2025 ISP backbone** flows (`mawi_2025_slice.pcap`, high-rate benign negatives)
  - **`676`** real **Live Wi-Fi** flows (`live_wifi.pcapng`, single-source HTTPS benign negatives)
  - **`1,920`** heavy wire-format PCAP corpus flows (`560` TLS anomaly, `560` exfiltration, `800` same-source benign to prevent cross-source shortcut bias)
- **Hybrid Math + Intel + ML detectors (`diodeguard/detectors.py` + `diodeguard/intel.py`) with 3 profiles (`standard | balanced_live | public_high_noise`):**
  - **DDoS / UDP reflection:** rolling rates, source-IP Shannon entropy, SYN-only ratio, `REFLECTOR_PORTS` amplification, QUIC/UDP-443 guard, multicast/discovery skip (`public_high_noise`), warm-up gating (`baseline_learning`)
  - **Port scan:** rolling 10s/60s/300s host/port fan-out (ignores pure ACKs, TCP non-SYN server replies, UDP `53/123/443 → ephemeral` replies, multicast/discovery)
  - **C2 beaconing:** inter-arrival mean/std/CV + periodicity (`≥8`/`≥12` intervals, `≥5s`/`≥10s` gap in live profiles, checks `pair_bytes_cv`)
  - **DGA / DNS tunnel:** Shannon entropy + **Tranco Top-100k bigram perplexity & eTLD+1 CDN allowlist** (`tranco_ngram.json`, skips `.local`/`.arpa` mDNS in live profiles, refuses long tunnel labels)
  - **Encrypted TLS/QUIC:** JA3/JA4/JA3S novelty + timing/size CV (no novelty-only alerts in live profiles) + **97 real abuse.ch SSLBL malware JA3 hashes** (`var/intel/ja3_blocklist.json`, metadata-only)
  - **Data exfiltration:** out/in byte ratio (`5 MB`/`25 MB` floors in live profiles) + Welford/EWMA z-scores
- **Macro summary (`3,479` held-out rows, `threshold=0.50`, domain-invariant leak-free):** F1 **`0.9012`**, PR-AUC **`0.8810`**, Precision **`0.9244`**, Recall **`0.8810`**, FPR **`0.0046`**.

| Threat class | Source | Selected model | Precision | Recall | F1 (@0.5) | PR-AUC | FPR |
|---|---|---|---:|---:|---:|---:|---:|
| `ddos` | Real IoT-23 Mirai + CTU-13 S10 Rbot + Wi-Fi/MAWI benign | `logistic` | 1.000 | 0.983 | **0.992** | 0.994 | 0.000 |
| `reconnaissance` | Real IoT-23 (1-1, 34-1, 42-1) | `logistic` | 1.000 | 0.983 | **0.992** | 0.988 | 0.000 |
| `dga_dns_tunnelling` | **Real 25-family DGA (`real-dga-674k`)** | `logistic` | 1.000 | 0.988 | **0.994** | 1.000 | 0.000 |
| `c2_beaconing` | Real IoT-23 (6 captures, shortcut-free) | `logistic` | 0.791 | 0.707 | **0.746** | 0.842 | 0.018 |
| `encrypted_session_anomaly` | Heavy wire PCAP (leak-free) | `logistic` | 0.755 | 0.625 | **0.684** | 0.462 | 0.010 |
| `data_exfiltration` | Heavy wire PCAP (leak-free) | `logistic` | 1.000 | 1.000 | **1.000** | 1.000 | 0.000 |

*Exact catch & engineering decisions disclosed (verified against `models_bundle/evaluation_report.json`):*
- **Shortcut leakage removed:** Switching to per-class domain-invariant behavioral whitelists (`CLASS_FEATURE_WHITELIST` — excluding raw `dst_port`, `missing_*`, `window_seconds`, `ARP`/`ICMP`, raw TLS hash strings, and cross-class features) revealed `c2_beaconing`'s honest behavioral F1 (`0.916 -> 0.746`) while lifting `encrypted_session_anomaly` (`0.650 -> 0.684`).
- **Real benign high-rate negatives added:** Mixing `live_wifi.pcapng` (`676` rows) and `mawi_2025_slice.pcap` (`1,200` rows) dropped benign Wi-Fi ML false positives from **`596/676 (88.2%) -> 0/676 (0.00%)`**, held-out last 30% to **`0/203 (0.00%)`**, and unseen `MAWI-2025` (`2000..3000`) to **`0/1,000 (0.00%)`**.
- **Anonymized CIC batch CSVs tested & rejected:** Mixing `CIC-IDS2017` / `CSE-CIC-IDS2018` batch CSVs (`17,996` rows, `89.33%` real) degraded Macro F1 (`0.901 -> 0.763`), cut Infiltration recall (`0/240`), and spiked benign FPR (`0.00% -> 22.34%` Wi-Fi, `0.00% -> 36.30%` MAWI) because anonymized CSVs lack `src_ip`/`dst_ip` needed for streaming pair/window features. The mapper (`scripts/import_cic_csvs.py`) stays opt-in only (`--include-cic-csvs`).
- **`v2.10.0` C2 periodicity features added:** `pair_interval_autocorr` (lag `1..6` normalized autocorrelation) and `pair_gap_mad_ratio` (robust MAD/median gap ratio) are now computed in pure Python (`diodeguard/features.py`) and whitelisted for future C2 retraining.

---

## 2. Two-Stage Cascade & Specialized Real-Data Models

- **Two-Stage Cascade (`diodeguard/pipeline.py`):** Every event passes through Stage 1 deterministic math + offline threat intel (`tranco_ngram.json`, `ja3_blocklist.json`). High-confidence hits **bypass Stage 2 ML**. Ambiguous/non-gated events escalate to the advisory ML layer. Real telemetry (`stage1_evaluated`, `ml_bypassed`, `ml_bypass_rate_pct`, `stage1_latency_ms_p50/p95`) is tracked live and displayed in **AI / ML Lab**.
- **Real 674k DGA GBDT (`models_bundle/dga_gbdt.json`, `diodeguard/models/gbdt.py`):**
  - `HistGradientBoostingClassifier` (60 trees, 12 passive linguistic features + Tranco Top-100k bigram perplexity, **no fabricated DNS TTL claim**), exported to pure JSON (`202 KB`) with **zero runtime `sklearn` dependency** and **exact `0.0` numerical parity** against `scikit-learn`.
  - Trained on `27,681` real domains (from `337,500` DGA / `337,398` legit pool, **25 DGA families**), threshold calibrated strictly at **`target_fpr <= 1%`** (`thr = 0.8139`, train time `1.77s`):
    - **Seen families (21):** Precision `0.985`, Recall `0.742`, **F1 `0.846`**, **PR-AUC `0.958`**, FPR `0.0098`
    - **Unseen families LOFO (4 held-out: `kraken`, `ramdo`, `simda`, `vawtrak`):** Precision `0.959`, Recall `0.370`, **F1 `0.534`**, **PR-AUC `0.707`**, FPR `0.0098`
- **Benign-Only Calibrated Exfiltration `IsolationForest` (`scripts/train_exfil_iforest.py` → `var/reports/exfil_iforest.json`):**
  - Trained strictly on `6,048` benign flows, threshold calibrated on `2,592` held-out benign flows (`target_fpr = 0.01`, `thr = 0.5071`):
    - `IsolationForest`: Precision `0.857`, Recall `1.000`, **F1 `0.923`**, **PR-AUC `0.983`**, FPR `0.0108`
    - Deterministic asymmetry rule baseline: Precision `1.000`, Recall `1.000`, **F1 `1.000`**, FPR `0.000` (explains why rules fire in Stage 1 and IF serves as Stage 2 unsupervised safety net).
- **Additional datasets staged locally (`var/datasets/`):**
  - `cic2017/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (`96.1 MB`, **`225,745`** real flows: `97,718` BENIGN, `128,027` DDoS)
  - `cse2018/Thursday-01-03-2018_Infiltration.csv` (`102.8 MB`, downloading remaining CSE-CIC-IDS2018 days from public AWS S3)

---

## 3. Earlier Local Bundles (Reference)

All models run **pure-Python inference** (`diodeguard/models/inference.py`) on passive, metadata-only features—zero payload decryption, zero outbound calls, zero runtime dependency on `scikit-learn` or `LightGBM`. Heuristic detectors remain the authoritative alerting layer; ML bundles are advisory and never mutate heuristic alerts.

---

## Shipped & Verified Model Bundles

| Bundle Path | Dataset & Size | Split Strategy | Validation Highlights (`production_accuracy_claim: false`) |
|---|---|---|---|
| `models_bundle/` | **Current default shipped bundle (`v2.10.0`)** (`11,596` rows, **`83.44%` real**: `4,600` IoT-23 + `1,600` CTU-13 S10 + `1,600` real DGA + `1,200` MAWI-2025 benign + `676` live Wi-Fi benign + `1,920` heavy wire PCAP; domain-invariant per-class features) | Per-source 70/30 chronological | **Macro F1 `0.9012`**, PR-AUC **`0.8810`**, Precision **`0.9244`**, Recall **`0.8810`**, FPR **`0.0046`** · **`0.00%` FPR** on `live_wifi.pcapng` & unseen `MAWI-2025` (`2000..3000`) |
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
