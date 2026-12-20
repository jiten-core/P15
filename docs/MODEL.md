# Where the ML model is

DiodeGuard has three detection layers. Only layer 1 raises alerts; layers 2
and 3 are advisory and can never change a heuristic alert.

| Layer | What | Where the code/artifact lives |
|---|---|---|
| 1. Deterministic heuristics (default, always on) | Six rule detectors with evidence and explanations | `diodeguard/detectors.py`, `diodeguard/features.py`, `diodeguard/pipeline.py` |
| 2. ML model bundle (optional, advisory) | One-vs-rest logistic models per threat class, Platt-calibrated on a local validation split, pure-Python inference | Code: `diodeguard/models/` · **Trained artifact: `models_bundle/`** · Dashboard: **AI / ML Lab** tab |
| 3. Analyst copilot (optional, advisory) | Structured-alert summarizer, opt-in LLM | `diodeguard/copilot.py`, Alerts & Evidence tab |

## The shipped bundle (`models_bundle/`)

```
models_bundle/
  bundle.json              manifest: version, feature_names, model files, metadata
  ddos.json                per-class artifact (weights, imputer, scaler, calibration)
  reconnaissance.json
  c2_beaconing.json
  dga_dns_tunnelling.json
  encrypted_session_anomaly.json
  data_exfiltration.json
  evaluation_report.json   per-class + macro validation metrics, dataset_source,
                           production_accuracy_claim: false
```

It was trained on deterministic synthetic features (`scripts/train_models.py`,
120 samples/class, seed 1337) and is committed so the dashboard can load and
score with it immediately. Its validation metrics describe that synthetic
split only — **not production accuracy**. Retrain on labeled representative
traffic for field use; the format does not change.

## Use it

- **Dashboard:** AI / ML Lab → “Trained ML model bundle on disk” shows the
  classes, features, thresholds, and validation F1 from the artifact, and
  **Score loaded replay/capture with this bundle** exports feature snapshots
  from whatever source is loaded (demo replay, local PCAP/NetFlow/Zeek file,
  uploaded Wireshark capture, passive snapshot) and scores them locally.
- **Train / retrain:**

  ```bash
  python scripts/train_models.py --output-dir models_bundle \
      --synthetic-samples-per-class 120 --epochs 300
  # or from labeled feature records (label + features per record):
  python scripts/train_models.py --dataset labeled_features.jsonl --output-dir models_bundle
  ```

- **Score programmatically:**

  ```python
  from diodeguard.models.bundle import ModelBundle
  from diodeguard.models.simulation import score_bundle_records

  bundle = ModelBundle.load("models_bundle")
  result = score_bundle_records(bundle, feature_records)  # exported snapshots
  ```

- **Simulation lab (no artifact needed):** the AI / ML Lab “Synthetic ML
  simulation” panel and `scripts/simulate_ml.py` train an in-memory bundle on
  generated synthetic features and score the loaded replay. Same advisory
  contract, nothing persisted.

Inference (`diodeguard/models/inference.py`) is pure Python: exported
logistic weights, plus optional exported Isolation Forest / LightGBM trees
when those trainers are installed at training time only. Confidence
semantics are explicit per artifact (`calibrated_model_probability` only
when Platt calibration ran on held-out validation data).
