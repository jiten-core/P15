# DiodeGuard — Technical Architecture Document (TAD)

**Status:** Hackathon MVP proposal  
**Version:** 0.1  
**Repository:** [jiten-core/P15](https://github.com/jiten-core/P15)  
**Related document:** [Problem Statement](PROBLEM_STATEMENT.md)

## 1. Architecture principles
- Strict passive/read-only monitoring; telemetry flows into the enclave only.
- No probes, handshakes, source queries, blocking, or production mitigation.
- TLS/QUIC payloads remain encrypted; only available metadata is analyzed.
- Streaming processing with bounded state and observable latency.
- Alert evidence and versioning are first-class outputs.
- Detection engine is independent of any LLM service.

## 2. Logical architecture

```mermaid
flowchart LR
  A[PCAP / NetFlow / IPFIX / sFlow / JSONL replay] --> B[Read-only input adapter]
  B --> C[Normalize + validate event]
  C --> D[Streaming feature state<br/>windows + TTL + bounded cardinality]
  D --> E[Detection engine<br/>rules + anomaly models + classifiers]
  E --> F[Score + evidence + explanation]
  F --> G[Alert JSONL / local event store]
  G --> H[Dashboard<br/>timeline + filters + evidence]
  G --> I[Optional analyst copilot]
  I --> H
  J[Benchmark + metrics] --- B
  J --- D
  J --- E
```

The diagram represents data processing inside the monitoring enclave. The copilot receives structured alerts only, not raw payloads or a production network connection.

## 3. Components and technology choices
| Component | MVP choice | Responsibility |
|---|---|---|
| Input adapter | Python JSONL iterator | Stream normalized records; adapter interface for other sources |
| PCAP adapter (next) | Zeek or Scapy/tshark-derived metadata | Convert packets to flow/DNS/TLS metadata; do not decrypt |
| Normalization | Python dataclass / validation functions | Stable event schema, timestamp and field checks |
| Feature state | Python bounded dictionaries/deques with TTL | Sliding-window counters, pair histories, cardinality estimates |
| Detector interface | Python classes/functions | Return score, class, evidence, detector/model version |
| MVP detectors | Transparent thresholds + robust statistics | Explainable baseline detection and demo coverage |
| ML increment | scikit-learn Isolation Forest; LightGBM if labels exist | Unsupervised anomaly score or supervised classification |
| Alert output | JSONL; later Kafka/Redpanda optional | Append-only structured alert stream |
| Dashboard | Streamlit + Plotly | Replay status, alert table, trends, evidence detail |
| Copilot (optional) | OpenAI API behind explicit opt-in | Summarize existing alert evidence; never perform detection |
| Tests/CI | pytest + GitHub Actions | Schema, detector behavior, regression and smoke tests |
| Benchmark | Python perf_counter + controlled replay | Events/sec, processing latency, memory, input profile |

## 4. Event and feature schemas

### Normalized event (illustrative)
```json
{
  "timestamp": "2026-01-01T12:00:00Z",
  "flow_id": "demo-flow-0001",
  "src_ip": "192.0.2.10",
  "dst_ip": "198.51.100.20",
  "src_port": 53000,
  "dst_port": 443,
  "protocol": "TCP",
  "packets": 8,
  "bytes_in": 1200,
  "bytes_out": 6400,
  "direction": "egress",
  "dns": null,
  "tls": {
    "fingerprint": "example-fingerprint",
    "version": "TLS1.3"
  }
}
```
Use documentation-only IP ranges and synthetic identifiers in demo fixtures. Fields may be absent depending on source; missingness must be represented rather than silently treated as zero.

### Alert schema (required)
```json
{
  "timestamp": "2026-01-01T12:00:05Z",
  "flow_id": "demo-flow-0001",
  "threat_class": "data_exfiltration",
  "confidence": 0.82,
  "severity": "high",
  "evidence_features": {
    "bytes_out": 6400,
    "bytes_in": 1200,
    "out_in_ratio": 5.33,
    "window_seconds": 300,
    "baseline_deviation": 3.1
  },
  "model_version": "heuristics-v0.1",
  "explanation": "Outbound volume and directional ratio exceed the observed baseline."
}
```
Schema should later add schema_version, detector_id, source_id, first_seen/last_seen, and deduplication key. Confidence must be calibrated from validation data or explicitly labeled as a heuristic score.

## 5. Feature engineering and windows
Features should be incrementally maintained and scoped by source, destination, service, or flow pair. Use multiple windows to capture both bursts and slow behavior.

| Threat | Window / grouping | Features |
|---|---|---|
| DDoS | 1s, 10s, 60s; destination/protocol | flows/sec, packets/sec, bytes/sec, distinct source count, source-IP entropy, protocol/SYN proportions if flags are available, rate change vs baseline |
| C2 beacon | 5–30 min; source-destination pair | inter-arrival mean/std/CV, interval regularity, count, destination-set size, bytes/packets consistency, time-of-day consistency |
| DGA / DNS tunnel | 1m, 5m; client/query domain | query length, label length, Shannon entropy, n-gram rarity, unique subdomains, TXT/NULL/other record proportions where present, request rate, response-size asymmetry if metadata exists |
| Encrypted malware metadata | 1m, 5m; endpoint/fingerprint/destination | JA3/JA3S or JA4 when sensor provides it, fingerprint rarity, TLS version/extension metadata, packet-size sequence summaries, burst/timing statistics, destination novelty |
| Port scan / reconnaissance | 10s, 60s, 5m; source IP | unique destination hosts, unique destination ports, fan-out rate, distinct service count, connection outcome ratio if exporter captures it |
| Exfiltration | 1m, 5m, 30m; source/destination/service | outbound/inbound byte ratio, sustained byte rate, large-flow count, destination novelty, baseline deviation, transfer timing and duration |

Only use fields actually present in the passive source. A feature cannot be inferred from unavailable payload or handshake data.

## 6. Detection and scoring
### MVP
- Rule-based thresholds and rolling statistics provide transparent, reproducible detections.
- Each detector returns a threat class, raw score, evidence dictionary, reason, and detector version.
- Correlate signals where possible (e.g., rare TLS fingerprint + destination novelty + unusual timing) to reduce single-feature alerts.

### Model progression
- **DDoS / scan:** robust rolling baselines, quantile thresholds, optional Isolation Forest on window aggregates.
- **Beaconing:** periodicity/CV features plus a small classifier or rule ensemble.
- **DNS:** entropy/n-gram features; supervised LightGBM when representative labels exist; conservative threshold rules initially.
- **TLS/QUIC metadata:** fingerprint rarity and sequence-summary anomaly model; never label a fingerprint alone as malware.
- **Exfiltration:** baseline deviation + directional ratios; optionally Isolation Forest or LightGBM over window features.

### Training and validation
- Use separate training/validation/test captures, split by time and preferably by environment/site to avoid leakage.
- Include benign background diversity and labeled synthetic scenarios; clearly disclose synthetic proportion.
- Evaluate per class with precision, recall, PR-AUC, false-positive rate per hour, and detection delay.
- Handle imbalance with class weights, careful resampling on training only, and threshold selection against false-positive budget.
- For unlabeled traffic, learn baselines robustly and treat anomaly scores as triage—not ground-truth threat labels.
- Calibrate supervised probabilities with isotonic or Platt calibration on a held-out set. For rule-only MVP, UI confidence is a heuristic score, not a calibrated probability.
- Reduce false positives using context baselines, minimum evidence requirements, alert aggregation/deduplication, suppression windows, and analyst feedback.

## 7. Streaming and state management
- Input is consumed as an iterator; every event is validated, normalized, and passed to feature state.
- Use event-time windows with a bounded allowance for late/out-of-order records. For the hackathon, document a simple late-event policy.
- Keep keyed counters and short deques for recent intervals; expire keys by TTL and cap histories/cardinality.
- Separate detector state from dashboard state; dashboard reads alerts/metrics and does not own detection logic.
- Apply backpressure by pausing upstream replay or bounded queueing; never silently grow an unbounded queue.
- On malformed input, emit a parse/error metric and continue when safe. On overload, count dropped events and expose a degraded-state indicator.
- Persist checkpoints only in the deployment increment; MVP may restart from replay beginning.
- Proposed latency: event-to-alert p95 <1s for the benchmark workload; measure and report actual.
- Proposed throughput goal: 5,000 normalized events/sec on a named test machine. Measure sustained rate, peak rate, p50/p95 latency, memory, and correctness. Mbps requires reliable byte totals and a documented conversion.

## 8. Alert lifecycle and dashboard
Dashboard views:
1. **Overview:** mode/source badges, processed events/sec, current lag, alert counts by class/severity, synthetic-vs-capture disclosure.
2. **Timeline:** alerts over time with class/severity markers and confidence-scaled points.
3. **Alert feed:** timestamp, class, severity, confidence, source/destination summary when permitted, deduplication status, plus filtered JSONL download.
4. **Evidence detail:** exact feature values, window, threshold/model version, explanation, missing fields, confidence semantics, and optional advisory copilot.
5. **Traffic & Captures:** Wireshark-style metadata explorer (no payload columns), rate trends, DNS query-length/entropy trend, scan fan-out, beacon interval plot, directional bytes.
6. **AI / ML Lab:** explains the three AI layers and runs the clearly labeled synthetic ML simulation (train per-class bundle, score current replay snapshots, show synthetic validation metrics and per-event scores, never change heuristic alerts).
7. **Benchmark & Safety panel:** local replay benchmark plus machine-readable safety-boundary contract.
8. **Replay/source controls:** start/pause/reset/step/finish/speed for local fixtures; local capture auto-detection; Wireshark `.pcap`/`.pcapng`/`.cap` upload staged as a read-only local temp copy; passive adapter snapshot clearly labeled and disabled unless `DIODEGUARD_PASSIVE_ADAPTER` points to a local passive metadata file; alert JSONL review.

Use a synthetic replay fixture for reliable demo timing. The dashboard must make clear that demo traffic, uploaded capture metadata, and ML simulation results are not a live production network or production accuracy claim.

## 9. Optional analyst copilot
- Input: a selected alert or small alert cluster represented as structured JSON evidence.
- Output: concise summary, evidence explanation, investigation questions, and uncertainty statement.
- Guardrails: no raw payload, no secrets, no active actions, no automatic detector verdict override.
- It is optional and can be switched off; core alerting/dashboard must function without API availability.
- Treat generated text as assistive and cite the feature fields it summarizes.

## 10. Repository module layout
```text
P15/
  README.md
  requirements.txt
  diodeguard/
    schema.py          # normalized events and alert contract
    features.py        # bounded streaming feature state
    detectors.py       # detector interface and MVP detectors
    pipeline.py        # incremental orchestration and alert emission
    cli.py             # replay CLI / JSONL output
    adapters/
      jsonl.py         # normalized JSONL source
      pcap.py          # passive classic PCAP + pcapng metadata adapter
      netflow.py       # passive NetFlow v5/v9 adapter
      ipfix.py         # passive IPFIX adapter
      sflow.py         # passive sFlow v5 header-metadata adapter
      zeek.py          # passive Zeek TSV/JSON conn/dns/ssl adapter
    collector.py       # read-only local spool collector
    queue.py           # durable local queue / broker interface
    checkpoint.py      # atomic pipeline checkpointing
    config.py          # runtime configuration
    exporters.py       # local CEF/ECS/CSV/JSONL alert export
    retention.py       # alert retention/rotation
    signing.py         # detached HMAC-SHA256 artifact manifests
    health.py          # read-only health/metrics snapshots
    service.py         # preflight, single-instance lock, logging, service renderers
    soak.py            # deterministic synthetic soak/continuity harness
    validation.py      # real-data validation/coverage/label reports
    worker.py          # config-driven local worker runtime
    baselines.py       # online link/service baselines
    sketches.py        # bounded cardinality/frequency sketches
    synthetic.py       # deterministic synthetic fixtures
    stress.py          # overload + bounded-state stress benchmark
    models/
      train.py         # reproducible training + optional tree adapters
      inference.py     # pure-Python model loading and scoring
      export.py        # model-ready feature export
      bundle.py        # per-class one-vs-rest model bundle
      simulation.py    # synthetic ML simulation train/score/report
  dashboard/
    app.py
    logic.py           # replay controller, upload staging, filters, chart series
  data/
    demo_flows.jsonl
  tests/
    test_schema.py
    test_features.py
    test_detectors.py
    test_pipeline.py
  scripts/
    benchmark.py
    stress_benchmark.py
    collect.py
    run_worker.py
    preflight.py
    render_service.py
    export_alerts.py
    validate_data.py
    soak_test.py
    example_operations.py
    retention.py
    sign_artifact.py
    health_server.py
    train_models.py
  docs/
    PRD.md
    TAD.md
    DEMO_SCRIPT.md
    OPERATIONS.md
    SECURITY_REVIEW.md
    REAL_WORLD_READINESS.md
    runtime_config.example.json
```

The final implemented layout (also in `README.md`) adds the roadmap modules and tests under section 14; source/test lists above describe the original TAD baseline.

## 11. Test strategy
- Unit tests for normalization, missing fields, timestamp ordering, TTL and state caps.
- Detector tests for positive cases and benign counterexamples.
- Schema tests ensuring all required alert fields exist and scores are in documented range.
- Streaming tests verifying event-by-event alerting, bounded state, and no batch dependency.
- Replay regression test with expected class coverage and stable evidence.
- Benchmark run on a documented machine and fixed dataset; report results rather than asserting unsupported production performance.
- Safety review verifies absence of probe, blocking, decrypt, and production-control features.

## 12. Deployment boundary
For prototype: run in an isolated local monitoring environment with fixture replay and JSONL input. For a real deployment, sensor/exporter feeds metadata through a one-way transfer or data diode into an enclave-owned collector. Dashboard and optional copilot remain inside the enclave or use an explicitly reviewed approved data path. No software component may initiate traffic toward the monitored production network.

## 13. Known limitations
- Metadata-only indicators are probabilistic and may miss threats that blend into normal behavior.
- Fingerprint availability and stability vary by sensor and protocol.
- Synthetic fixtures validate behavior and demo flow, not field accuracy.
- Current heuristics are not a substitute for calibrated models or an operational SOC process.
- Throughput and latency must be measured on representative hardware and traffic before deployment claims.

## 14. Implementation notes (post-MVP roadmap)
The full roadmap tracked in `TODO.md` has been implemented locally; these notes record how the design intent was realized and what remains out of scope.

### 14.1 Adapters and collector
- Implemented passive local-file adapters for JSONL, classic PCAP and pcapng (TCP/UDP, IPv4/IPv6, DNS question + TLS ClientHello metadata; pcapng Section/Interface/Enhanced/Simple/obsolete Packet blocks, endianness, `if_tsresol`/`if_tsoffset`), NetFlow v5, NetFlow v9 (template/options/data flowsets with templates retained across packets, IPv4/IPv6, variable fields, export/uptime timestamps), IPFIX (RFC 7011 templates/options/data sets, enterprise IEs, IPv4/IPv6, variable-length fields), sFlow v5 (flow/expanded-flow samples; raw packet headers reduced by the non-decrypting header parser and payload bytes discarded; explicit `base_epoch` supplies timestamps), and Zeek TSV/JSON (`conn`/`dns`/`ssl` metadata; unsupported log types counted/skipped).
- Adapter factory/CLI auto-detection uses extension plus local file magic/text sniffing; `--input-format auto|jsonl|pcap|netflow|ipfix|sflow|zeek` provides explicit override.
- `diodeguard/collector.py` provides a read-only spool directory collector: JSONL and Zeek text byte-offset tailing that waits on partial trailing lines, Zeek header state persisted in checkpoints, binary adapter processing tracked by size/SHA-256, atomic JSON checkpoints, and malformed-file accounting. Input files are never modified or deleted and no sockets are used. Unsupported/unresolved records (for example v9/IPFIX data before templates or non-conn/dns/ssl Zeek logs) are skipped safely; vendor-specific options outside decoded IEs are not interpreted.

### 14.2 Streaming scale, sketches, and stress behavior
- Rolling feature snapshots use single-pass aggregation over bounded histories, pruned per-pair gap/byte/packet state, indexed destination windows, and bounded sketches.
- `LinearCountingSketch` estimates unique sources once a window exceeds `sketch_threshold` (default 512); global and per-window snapshots expose `unique_sources_is_estimate`. `CountMinSketch` provides bounded frequency estimates.
- Optimized feature snapshots made the repeated synthetic fixture replay exceed the 5,000 events/sec prototype target locally (final measured 5,024.8 events/sec sustained, isolated timing-only runs 5,334–5,698 events/sec, p95 ~0.35–0.41 ms, while a concurrent-load timing run measured ~4,228 events/sec). The deterministic 20,000-event mixed synthetic corpus measured 702.83 events/sec (p95 2.51 ms, 25.7 MB peak Python memory), so throughput remains workload- and host-load-dependent and is not a production capacity claim.
- `diodeguard/stress.py` / `scripts/stress_benchmark.py` exercise bounded-buffer overload drop accounting/degraded state and verify state caps and peak memory under tracemalloc on deterministic synthetic traffic.

### 14.3 ML increment and baselines
- Optional Isolation Forest (scikit-learn) and LightGBM adapters train only when those packages are installed, export trees into the JSON artifact, and score in pure Python via `diodeguard/models/inference.py` (which never imports optional ML libraries). Missing dependencies raise clear `ImportError` messages naming the package.
- `diodeguard/models/bundle.py` / `scripts/train_models.py` train one-vs-rest per-class bundles over the six threat classes with candidate selection, `bundle.json` manifest, per-class model artifacts, and `evaluation_report.json`. Synthetic fixture metrics are explicitly disclosed as non-production.
- `diodeguard/models/simulation.py` / `scripts/simulate_ml.py` train a synthetic per-class bundle and score replayed feature snapshots for the dashboard ML Lab, returning per-record advisory scores, class trigger counts, feature coverage, thresholds, `production_accuracy_claim: false`, and synthetic disclosure text; heuristic alerts remain unchanged.
- `diodeguard/baselines.py` learns bounded online Welford link `(src,dst)` and service `(dst,dst_port,protocol)` baselines with TTL/key eviction and JSON persistence; enabled baselines add service/link outbound-byte z-scores to exfiltration evidence.
- `diodeguard/synthetic.py` provides deterministic seeded traffic streams and interleaved labeled feature datasets for six classes plus benign background.

### 14.4 Production increment
- Central `RuntimeConfig` JSON + `DIODEGUARD_*` overrides with validation; atomic full-pipeline checkpoints (features, dedup, metrics, buffer, baseline, last event, stream offset/state) and CLI save/resume with append; durable local JSONL queue (`Broker` ABC, bounded items/bytes, atomic state sidecar, crash recovery) and in-memory broker; alert retention by age/count/bytes with numbered backups; detached HMAC-SHA256 artifact manifests with verification; read-only health/metrics snapshots; config-driven `WorkerRuntime` combining spool/queue/alerts/retention/checkpoint/health; loopback-only read-only health HTTP server outside the core.
- Sample configuration is in `docs/runtime_config.example.json`; commands and operational guidance are in `docs/OPERATIONS.md`; boundary analysis is in `docs/SECURITY_REVIEW.md`.

### 14.5 Real-world readiness increment (local)
- **Zeek ingestion:** `diodeguard/adapters/zeek.py` parses Zeek TSV/JSON `conn`/`dns`/`ssl` metadata; factory/CLI/collector accept `zeek` and `.log`/`.zeek` text auto-detects; collector persists `zeek_state` header/offset state and counts skipped unsupported log types.
- **Real-data validation:** `diodeguard/validation.py` / `scripts/validate_data.py` produce read-only coverage, missingness, timestamp, distribution, bounded-state, alerts-by-class, and optional label metrics with explicit `production_accuracy_claim: false`; `--strict` fails on invalid/parse/processing/file errors.
- **Local SIEM export:** `diodeguard/exporters.py` / `scripts/export_alerts.py` render CEF, ECS-style JSON, CSV, or JSONL local files with append/overwrite; worker `siem_export_*` config adds per-cycle local export; no network transport.
- **Service operations:** `diodeguard/service.py` / `scripts/preflight.py` / `scripts/render_service.py` provide read-only preflight, rotating logs, cross-process single-instance lock, disk-free guard, per-cycle worker error containment/degraded reasons, graceful SIGTERM/SIGINT/SIGBREAK shutdown, and generated systemd/Windows service files (never auto-installed or elevated). Health server adds optional static bearer auth and user-supplied TLS (>= 1.2) while remaining loopback-only read-only.
- **Soak harness:** `diodeguard/soak.py` / `scripts/soak_test.py` exercise deterministic synthetic traffic with latency/memory/bounded-state metrics, alert invariants, and checkpoint restore continuity against an uninterrupted baseline.
- **Readiness evidence:** `docs/REAL_WORLD_READINESS.md` records the increment, local smoke/test evidence, disclosures, and remaining gaps.

### 14.6 Verification and safety
- Latest local regression: **`241 passed`** across 37 test modules (covering adapters including Suricata `eve.json`, synthetic v9/IPFIX/sFlow binaries, pcapng/DLT_NULL loopback, JA3/JA4/JA3S, QUIC long & short headers, Zeek TSV/JSON; noise reduction, 5-tuple flow aggregation, pure-ACK/Wi-Fi/mobile-hotspot FP guards, C2 autocorrelation features, escalation-only deduplication; correlator/policy/allowlist; loopback FastAPI + SSE console API and live incident triage filtering in `tests/test_api.py`; optional `companion/` guardrails; Two-Stage Cascade & pure-Python GBDT; collector/queue/retention/signing/health/worker/soak; and strict zero-network AST safety checks across all 46/46 core files).
- Additional top-level directories outside `diodeguard/`: **`api/`** (loopback `127.0.0.1:8000` FastAPI + SSE server + `copilot_client.py`), **`web/`** (React + Vite + TypeScript + Tailwind + Recharts SOC console), **`companion/`** (optional out-of-band firewall companion), **`scripts/lab/`** (safe Tier 2 loopback & Tier 3 WSL2 netns labs), and **`lab/`** (Docker Compose spec).
- `tests/test_safety.py` enforces passive/read-only safety flags, absence of forbidden network/crypto/control imports and terms in core modules, core detection independence from copilot/LLM clients, stdlib-only core with lazy optional `sklearn`/`lightgbm`/`numpy` imports allowed only in `models/train.py`, no `sklearn`/`lightgbm` imports in `models/inference.py`, and **zero `urllib`/`urlopen` imports anywhere inside `diodeguard/`** (46/46 files clean; optional LLM HTTP client lives outside in `api/copilot_client.py`). Core detection modules do not use sockets; `api/server.py` and `scripts/health_server.py` bind loopback only.
- Remote GitHub releases published through **`v2.10.0`** (`https://github.com/jiten-core/P15/releases/tag/v2.10.0`).
