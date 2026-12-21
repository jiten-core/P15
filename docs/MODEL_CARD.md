# DiodeGuard Model Card

> **Honesty notice:** `production_accuracy_claim: false`. All metrics below are measured on local, read-only validation splits — never claimed as production/field accuracy.

## 1. Default Shipped Bundle (`models_bundle/`, Auto-Selected)

Built by `scripts/build_real_bundle.py` with a **per-source chronological 70/30 temporal split** (zero random-row leakage, zero IP/`flow_id` features, same-source benign rows retained to prevent cross-source shortcut bias). The dashboard automatically selects and runs this bundle silently on loaded traffic.

- **Training rows:** `9,720` total (**`7,800` = `80.2%` real**):
  - **`4,600`** real **Stratosphere IoT-23** flows across 6 captures (`34-1`, `1-1`, `8-1`, `20-1`, `21-1`, `42-1`)
  - **`1,600`** real **CTU-13 Scenario 10** flows (`800` Rbot ICMP DDoS + `800` Normal university flows)
  - **`1,600`** real **25-family DGA DNS** flows (`real-dga-674k`, sampled from `337,500` DGA + `337,398` legit domains via `scripts/build_real_dga_jsonl.py`)
  - **`1,920`** heavy wire-format PCAP corpus flows (`560` TLS anomaly, `560` exfiltration, `800` same-source benign to prevent cross-source shortcut bias)
- **Hybrid Math + Intel + ML detectors (`diodeguard/detectors.py` + `diodeguard/intel.py`):**
  - **DDoS / UDP reflection:** rolling rates, source-IP Shannon entropy, SYN-only ratio, `REFLECTOR_PORTS` amplification
  - **Port scan:** rolling 10s/60s/300s host/port fan-out
  - **C2 beaconing:** inter-arrival mean/std/CV + periodicity
  - **DGA / DNS tunnel:** Shannon entropy + **Tranco Top-100k bigram perplexity & Top-5k allowlist** (`tranco_ngram.json`, skips long tunnel subdomains)
  - **Encrypted TLS/QUIC:** JA3/JA4/JA3S novelty + timing/size CV + **97 real abuse.ch SSLBL malware JA3 hashes** (`var/intel/ja3_blocklist.json`, metadata-only)
  - **Data exfiltration:** out/in byte ratio + Welford/EWMA z-scores
- **Macro summary (`threshold=0.50`, leak-free):** F1 **`0.923`**, PR-AUC **`0.968`**, Precision **`0.930`**, Recall **`0.917`**, FPR **`0.0049`**.

| Threat class | Source | Selected model | Precision | Recall | F1 (@0.5) | PR-AUC | FPR |
|---|---|---|---:|---:|---:|---:|---:|
| `ddos` | Real IoT-23 Mirai + CTU-13 S10 Rbot | `logistic` | 1.000 | 0.983 | **0.992** | 0.994 | 0.000 |
| `reconnaissance` | Real IoT-23 (1-1, 34-1, 42-1) | `logistic` | 1.000 | 0.983 | **0.992** | 0.985 | 0.000 |
| `dga_dns_tunnelling` | **Real 25-family DGA (`real-dga-674k`)** | `logistic` | 1.000 | 0.983 | **0.992** | 1.000 | 0.000 |
| `c2_beaconing` | Real IoT-23 (6 captures) | `logistic` | 0.906 | 0.927 | **0.916** | 0.967 | 0.011 |
| `encrypted_session_anomaly` | Heavy wire PCAP (leak-free) | `logistic` | 0.677 | 0.625 | **0.650** | 0.864 | 0.018 |
| `data_exfiltration` | Heavy wire PCAP (leak-free) | `logistic` | 1.000 | 1.000 | **1.000** | 1.000 | 0.000 |

*Catch disclosed: an earlier run dropped `heavy_wire_corpus` benign rows, artificially pushing `encrypted_session_anomaly` to `1.000` via cross-source shortcut bias; `build_real_bundle.py` now retains same-source benign rows whenever `heavy_wire_corpus` supplies any attack class. Deterministic rule + intel detectors remain authoritative for all 6 classes.*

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
