# Where the ML Model Lives

DiodeGuard uses a **Two-Stage Hybrid** pipeline. Stage 1 deterministic math + offline threat intel raises authoritative alerts immediately (bypassing ML on clear hits); Stage 2 ML models and Stage 3 optional copilot are strictly advisory and never mutate heuristic alerts. See [`docs/MODEL_CARD.md`](MODEL_CARD.md) for full provenance, caveats, and specialized model reports.

| Layer | What | Where the code/artifact lives |
|---|---|---|
| 1. Deterministic math + intel (default, always on) | Six rolling-window detectors + Tranco Top-100k bigram perplexity & Top-5k allowlist + 97 abuse.ch SSLBL malware JA3 hashes | `diodeguard/detectors.py`, `diodeguard/features.py`, `diodeguard/flow_agg.py`, `diodeguard/intel.py`, `diodeguard/pipeline.py` |
| 2. Calibrated ML bundle (advisory) | Per-class one-vs-rest models (Platt-calibrated on per-source chronological 70/30 splits) + pure-Python inference + real 674k DGA GBDT | Code: `diodeguard/models/` · **Shipped artifacts: `models_bundle/`** · UI: **AI / ML Lab** tab |
| 3. Analyst copilot (optional, disabled by default) | Structured-alert summarizer, explicit opt-in LLM only | `diodeguard/copilot.py` |

## The shipped bundle (`models_bundle/`)

```text
models_bundle/
  bundle.json                   manifest: version, feature_names, model files, metadata
  ddos.json                     per-class artifact (weights, imputer, scaler, calibration)
  reconnaissance.json
  c2_beaconing.json
  dga_dns_tunnelling.json
  encrypted_session_anomaly.json
  data_exfiltration.json
  dga_gbdt.json                 pure-JSON HistGradientBoosting (60 trees, 202 KB, 0.0 sklearn parity)
  evaluation_report.json        per-class + macro validation metrics, provenance,
                                production_accuracy_claim: false
```

Exact facts from `models_bundle/evaluation_report.json` (`v2.8.1`–`v2.8.3`, `split_mode: per_source_temporal_70_30`, `feature_selection: per_class_domain_invariant`, identity fields stripped: `src_ip`, `dst_ip`, `flow_id`):

- **Total rows:** **`11,596`** (**`9,676` real = `83.44%`**, `1,920` synthetic = `16.56%`)
  - **`IoT-23` (real):** `4,600` flows across 6 captures (`34-1`, `1-1`, `8-1`, `20-1`, `21-1`, `42-1`)
  - **`CTU-13-S10` (real):** `1,600` flows (800 Rbot DDoS + 800 university normal background)
  - **`real-dga-674k` (real):** `1,600` DNS flows sampled from the 674,898-domain real DGA/legit pool
  - **`MAWI-2025-benign` (real):** `1,200` ISP backbone flows (high-rate benign negatives)
  - **`live-wifi-benign` (real):** `676` home/hotspot Wi-Fi flows (single-source HTTPS benign negatives)
  - **`heavy_wire_corpus` (synthetic wire-format PCAP):** `1,920` flows (`560` TLS anomaly, `560` exfiltration, `800` same-source benign retained to prevent cross-source shortcut bias)
- **Feature selection:** per-class domain-invariant behavioral whitelists (`CLASS_FEATURE_WHITELIST` in `diodeguard/models/bundle.py`) — removes raw `dst_port`, `missing_bytes_*`, `*_is_estimate`, `window_seconds`, `ARP`/`ICMP`, raw TLS hash strings, and cross-class leakage.
- **Macro validation (`3,479` held-out rows, `threshold=0.50`):** **F1 `0.9012`**, **Precision `0.9244`**, **Recall `0.8810`**, **FPR `0.0046`**
- **Unseen real-traffic FPR checks:** `live_wifi.pcapng` (`0/676` = **`0.00%`**; held-out last 30%: `0/203` = **`0.00%`**), `MAWI-2025` unseen pkts `2000..3000` (`0/1,000` = **`0.00%`**), `data/wire_demo.pcap` (`2/71` = **`2.82%`**, down from `26/71 = 36.6%`).
- **Disclosure:** `production_accuracy_claim: false`. These metrics describe the local chronological validation split and sample captures only — **not production/field accuracy**.

See [`docs/MODEL_CARD.md`](MODEL_CARD.md) for the per-class validation table, the **25-family DGA GBDT** (`models_bundle/dga_gbdt.json`, calibrated at `FPR <= 1%`), and the **benign-only calibrated Exfiltration `IsolationForest`** (`var/reports/exfil_iforest.json`).

## Use it

- **React SOC (`http://127.0.0.1:8000`):** open **AI / ML Lab** to inspect `models_bundle/evaluation_report.json`, Stage 1 vs Stage 2 cascade telemetry, DGA GBDT (seen vs. unseen LOFO families), and click **Score Current Capture**.
- **Train / rebuild:**

  ```bash
  # Rebuild real + wire-corpus bundle (requires real sources staged in var/datasets/ and var/corpus/)
  python scripts/build_real_bundle.py --output-dir models_bundle

  # Train pure-JSON DGA GBDT (25 real DGA families, calibrated FPR <= 1%)
  python scripts/train_dga_gbdt.py

  # Train benign-only Exfiltration IsolationForest
  python scripts/train_exfil_iforest.py

  # Or train from any labeled feature JSONL
  python scripts/train_models.py --dataset labeled_features.jsonl --output-dir models_bundle
  ```

- **Score programmatically:**

  ```python
  from diodeguard.models.bundle import ModelBundle
  from diodeguard.models.simulation import score_bundle_records

  bundle = ModelBundle.load("models_bundle")
  result = score_bundle_records(bundle, feature_records)
  ```

## Runtime dependency boundary

Inference (`diodeguard/models/inference.py` and `diodeguard/models/gbdt.py`) is **100% pure Python**: exported logistic weights, exported IsolationForest/GBDT trees, and JSON artifacts only (no pickle). On this machine `scikit-learn` and `numpy` are installed for training optional adapters; `lightgbm`, `xgboost`, and `torch` are optional and not installed.
