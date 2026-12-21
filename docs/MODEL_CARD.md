# DiodeGuard Model Card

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
