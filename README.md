# DiodeGuard
**AI-Based Detection of Cyber Threats in Unidirectional IP Traffic**

DiodeGuard is a read-only, passive network-threat detection prototype for one-way monitoring enclaves. It consumes replayed flow/DNS/TLS metadata, computes incremental features with bounded streaming state, scores suspicious activity, and emits evidence-backed JSONL alerts. The implementation in this repository follows `docs/PRD.md` and `docs/TAD.md` (v0.1), including the post-MVP roadmap in `TODO.md` (adapters, sketches, baselines, ML bundle, collector, checkpoints, queue, retention, signing, health, worker, and ops/security docs) and the local real-world readiness increment (Zeek ingestion, real-data validation, local SIEM export, service packaging/locking/logging, soak checks, and optional health endpoint auth/TLS). See `docs/REAL_WORLD_READINESS.md`.

## Architecture contract
- **Read-only ingest:** no probes, handshakes, production callbacks, inline enforcement, or mitigation commands. Every adapter, collector, and worker reads local files only.
- **No decryption:** TLS/QUIC/DNS analysis uses metadata only. The passive PCAP/sFlow adapters parse packet headers and TLS ClientHello fields for a JA3-style fingerprint; payload bytes are discarded and never stored or inspected for content.
- **Streaming:** pull-based incremental processing with event-time windows, bounded state, TTL expiry, bounded-cardinality sketches for high-cardinality unique counts, and explicit late-event handling.
- **Explainable alerts:** every alert carries feature evidence, detector id/version, schema version, source id, deduplication key, confidence semantics, and a plain-language explanation.
- **Measurable performance:** benchmark reports measured events/s, p50/p95/p99 latency, CPU, memory, represented Mbps, and input profile. No throughput claim is made without measurement.
- **LLM-independent core:** detection is deterministic heuristics with an optional pure-Python model bundle path. An optional analyst copilot is explicitly opt-in and operates on structured alerts only.

## Quick start

```bash
# Primary one-command React + FastAPI Passive SOC (http://127.0.0.1:8000)
.\install.ps1          # Windows first-time setup (macOS/Linux: ./install.sh)
.\start_soc.ps1        # Or double-click start_all.bat / run dist\DiodeGuard.exe
.\stop_all.bat         # Stop background capture/server processes on Windows

# CLI & Streamlit fallback
python -m diodeguard.cli --input data/demo_flows.jsonl --output var/alerts.jsonl
.\start_soc.ps1 -Ui streamlit   # Or: streamlit run dashboard/app.py
python scripts/run_demo.py      # Windows: double-click run_demo.bat
```

Run tests:

```bash
python -m pytest -q
```

The synthetic demo fixture is simulated traffic, not live production traffic. Heuristic confidence values are detector scores, not calibrated probabilities.

## Implemented components

### Input adapters (`diodeguard/adapters/`)
- `JSONLAdapter` — streams normalized JSONL records; malformed lines/objects are counted and skipped safely.
- `SuricataAdapter` (`diodeguard/adapters/suricata.py`) — passive reader for Suricata `eve.json` alert records; correlated with DiodeGuard alerts via `diodeguard/correlator.py` for multi-sensor consensus (`DG` / `DG+S` / `DG+Z` / `DG+Z+S`) without decrypting payloads.
- `PCAPAdapter` — passive Wireshark-compatible capture metadata adapter for **classic PCAP and pcapng** (big/little endian, Section/Interface/Enhanced/Simple/obsolete Packet blocks, interface `if_tsresol`/`if_tsoffset`, Windows Npcap **`DLT_NULL`** loopback, unknown blocks skipped safely) over Ethernet/raw IP/Linux cooked, IPv4/IPv6, TCP/UDP. Extracts DNS question metadata, TLS ClientHello/ServerHello handshake metadata/SNI/**`JA3` + `JA4` + `JA3S`**, and **QUIC long-header & short-header** metadata on UDP/443 (never decrypts Initial packets). No sockets, no payload decryption.
- `NetFlowAdapter` — passive NetFlow v5 and v9 parser. v9 decodes template/options/data flowsets, IPv4/IPv6 fields, variable-length fields, export/uptime timestamps, skips unresolved data templates safely, and retains templates across packets in the supplied file.
- `IPFIXAdapter` — passive IPFIX (NetFlow v10) template/options/data-set parser with RFC 7011 enterprise IEs, IPv4/IPv6 fields, variable-length records, and export/observation timestamps.
- `SFlowAdapter` — passive sFlow v5 datagram/flow-sample parser (flow samples and expanded flow samples) that reduces raw packet headers through the same non-decrypting header parser and discards payload bytes. sFlow has no wall-clock timestamp; pass `--sflow-base-epoch` (or `base_epoch`) for deterministic timestamp assignment.
- `ZeekAdapter` — passive reader for Zeek TSV (`#separator`/`#fields`, unset `-`, empty `(empty)`) or JSON (`_path`) logs covering `conn`, `dns`, and `ssl` metadata; unsupported/unknown Zeek log types are counted and skipped. `.log`/`.zeek` files auto-detect as Zeek text; collector tailing persists Zeek header state for resumable byte-offset reads.
- `create_adapter()` / `--input-format auto` selects `jsonl`, `pcap`, `netflow`, `ipfix`, `sflow`, or `zeek` by extension and local file magic. Explicit `--input-format` overrides detection. All adapters implement the read-only `InputAdapter` contract; `run_adapter()` consumes events as a pull iterator (natural backpressure).

### Normalization and schema (`diodeguard/schema.py`)
- `NormalizedEvent` dataclass with validation; missing source fields stay `None` (never silently coerced to zero) and are reported in `missing_fields`.
- Accepts flat metadata fields and optional nested `dns` / `tls` objects; documentation/test IP ranges are used in fixtures.
- Alert schema required fields: `timestamp`, `flow_id`, `threat_class`, `confidence`, `severity`, `evidence_features`, `model_version`, `explanation`.
- Additional TAD fields: `schema_version`, `detector_id`, `source_id`, `first_seen`, `last_seen`, `deduplication_key`, `deduplication_status`, `confidence_semantics`, `missing_fields`, `src_ip`, `dst_ip`.
- TLS/DNS alerts include `metadata_only: True`, never a `payload`, and TLS alerts include `payload_decrypted: False`.

### Streaming feature state (`diodeguard/features.py`, `diodeguard/sketches.py`)
- Bounded deques/dictionaries with `max_events`, `max_keys`, `max_fanout`, TTL expiry, history caps, and observable eviction/expiry counters.
- Event-time windows with a bounded lateness allowance (`max_lateness_seconds`, default 300s): out-of-order events within allowance are accepted; later events are counted as `late_dropped` and flagged degraded.
- **Bounded-cardinality sketches:** unique-source counts use exact sets while a window holds fewer than `sketch_threshold` values (default 512); above that threshold a `LinearCountingSketch` (`sketch_bits`, default 16,384) estimates cardinality. Global and per-window features expose `unique_sources_is_estimate` so consumers know when a value is an estimate. `CountMinSketch` is available for bounded frequency estimation.
- Feature families:
  - **DDoS:** 1s/10s/60s destination/protocol window rates (flows/packets/bytes per second), unique sources, source entropy, protocol mix, destination concentration, SYN ratio when flags exist, rate change vs baseline.
  - **C2 beaconing:** inter-arrival mean/std/CV, repeat count, interval regularity, destination-set size, byte/packet consistency, time-of-day consistency.
  - **DGA / DNS tunneling:** query and label lengths, character entropy, trigram n-gram rarity, unique subdomains, record-type mix, query rate, response asymmetry when byte metadata is complete.
  - **Encrypted metadata:** fingerprint prevalence/novelty, TLS version, packet-size/timing summaries, destination novelty; metadata only.
  - **Port scan / recon:** unique destination hosts/ports over 10s/60s/300s windows, fan-out rate, distinct services, connection-outcome failure ratio when exporter provides outcomes.
  - **Exfiltration:** outbound/inbound ratios, sustained outbound bytes/rate over 60s/300s/1800s, large-flow count, destination novelty, per-source baseline deviation (undefined when prior variance is zero), plus optional link/service baseline z-scores.
- **Link/service baselines (`diodeguard/baselines.py`):** `LinkServiceBaseline` learns bounded online Welford mean/variance per observed link `(src_ip, dst_ip)` and service `(dst_ip, dst_port, protocol)` for bytes/packets/duration. Missing fields are skipped rather than treated as zero; state is bounded by key cap and TTL and persists to JSON. When `baseline_enabled` is true, `service_bytes_out_zscore` / `link_bytes_out_zscore` and sample counts are added to features and data-exfiltration evidence. (The baseline is causal/online: the current observation is scored against prior samples before updating.)

### Detection and scoring (`diodeguard/detectors.py`, `diodeguard/alerts.py`)
- Detector classes implement a common interface returning threat class, raw score/confidence, severity, evidence dictionary, reason, detector id, and model version.
- MVP detectors cover all six classes: `ddos.rolling_window`, `recon.scan_fanout`, `c2.beacon_periodicity`, `dns.entropy_ngram`, `tls.metadata_rarity`, `exfil.directional_ratio`.
- TLS metadata alerts require explicit rarity or correlated signals (fingerprint novelty + destination novelty + timing/size anomaly); they are risk indicators, never malware verdicts or payload inspection. Fingerprint alone is not a malware verdict.
- **Detection profiles (`v2.5.0`–`v2.8.3`):** `PipelineConfig.detection_profile` supports **`standard`** (fixtures & golden tests), **`balanced_live`** (home Wi-Fi / mobile hotspot — ignores HTTPS server-reply keepalives `443 → ephemeral`, DNS-53 lookups after CDN browsing, and IPv6 `fe80:`/`ICMPv6` NDP), and **`public_high_noise`** (shared campus/airport/govt Wi-Fi with multicast/discovery exclusion, longer warm-up, higher NAT fan-out/exfil floors). Every alert includes `triggered_rule`, `why_it_fired` (integer source counts), and `suggested_next_step`.
- **Alert deduplication** uses deterministic keys with a configurable fixed suppression window, `repeat_count`, escalation-only re-emit, and bounded key state; suppressed duplicates are counted.
- `JSONLAlertSink` writes validated append-only JSONL locally.

### Pipeline, streaming, and backpressure (`diodeguard/pipeline.py`)
- `StreamPipeline` validates/normalizes each event, updates bounded features and optional baselines, evaluates detectors, applies deduplication, validates emitted alerts, and tracks metrics (`processed`, `alerts_emitted`, `alerts_suppressed`, `malformed`, `late_dropped`, `late_accepted`, `dropped_events`, `degraded`, error samples).
- Malformed JSON or invalid events are skipped by the streaming runner and counted; the stream continues safely.
- `BoundedEventBuffer` provides bounded FIFO queueing with explicit drop accounting; `StreamPipeline.enqueue()` / `drain_buffer()` expose overload/degraded state. Synchronous replay is pull-based, so upstream replay naturally pauses.

### Read-only collector (`diodeguard/collector.py`, `scripts/collect.py`)
- `SpoolCollector` watches a local spool directory for dropped capture/export files (`*.jsonl`, `*.ndjson`, `*.log`, `*.zeek`, `*.pcap`, `*.cap`, `*.pcapng`, `*.nf`, `*.netflow`, `*.nfv5`, `*.nfv9`, `*.nfv10`, `*.ipfix`, `*.sflow`, `*.sf`), skips temp/partial names and hidden files, and never modifies/deletes input files.
- JSONL and Zeek text files are tailed by byte offset; an incomplete trailing line waits for the writer and is not consumed early. Zeek TSV header/state is stored in the checkpoint so tailing can resume mid-file. Binary files are parsed via the passive adapter factory and tracked by size + SHA-256 so unchanged completed files are skipped; changed files are re-ingested.
- Durable state is written atomically to a JSON checkpoint (default `.diodeguard-collector-checkpoint.json` inside the spool directory). Malformed files/records are counted and reported without crashing the collector.
- `scripts/collect.py --spool-dir DIR --once` processes visible files; omit `--once` to poll locally (optionally `--max-cycles N`, `--poll-seconds`). No outbound sockets are opened.

### React + FastAPI Passive SOC Console (`api/`, `web/`) — Primary UI
Served locally on **`http://127.0.0.1:8000`** (strictly loopback-only, **outside `diodeguard/`** so AST safety guarantees stay intact; Streamlit `dashboard/` remains as fallback):
- **`api/`** (`server.py`, `state.py`, `live_capture.py`): FastAPI + Server-Sent Events (`GET /api/stream`), profile switcher (`POST /api/profile/select`), reversible **Public Wi-Fi infrastructure allowlist preset** (`POST /api/allowlist/preset/public-wifi`), risk-ranked grouped incidents (`GET /api/incidents` across `actionable`, `baseline_learning`, `muted`, `escalated`, `all`), audited allowlist (`GET/POST/DELETE /api/allowlist`), local triage (`POST /api/triage`), filtered JSONL export, advisory-only rule packs (`GET /api/mitigation/pack/{fmt}`), Wireshark-grade traffic explorer (`mode=flows|packets`, syntax validation, protocol hierarchy, conversations, `Follow Flow`), local storage layout (`GET /api/storage`), and append-only SHA-256 live alert log (`var/state/alerts_live.jsonl`).
- **`web/`** (React + Vite + TypeScript + Tailwind + Recharts): Airy Obsidian Dark/Light console with collapsible sidebar, compact Sensor Health dropdown pill, single top-bar Time Window, live SSE pill (`Live`/`Reconnecting…`/`Paused`), **Profile** dropdown & **Public Wi-Fi preset** toggle, borderless 4-KPI strip, 1-line clickable MITRE strip, monochrome traffic curve + stacked alert histogram (zero confetti), clickable **Protocol Mix** donut & **Alerts by Class** bar, slide-over drawers (Incident Action, Metadata Inspector, Conversations, Follow Flow), URL-synced query params, 5s **Undo** toast, keyboard shortcuts (`j`/`k`/`a`/`m`/`e`/`f`/`/`/`⌘K`), **AI / ML Lab**, and **Benchmark & Safety** (**Local Storage Paths** table).
- **Additional layers:** `diodeguard/correlator.py` (cross-sensor consensus), `diodeguard/policy.py` (allowlist & triage feedback), `diodeguard/flow_agg.py` (streaming 5-tuple aggregator + `is_pure_ack`), `diodeguard/intel.py` (97 abuse.ch JA3 hashes + Tranco Top-100k bigram perplexity & Top-5k allowlist), `companion/block_agent.py` (optional out-of-band firewall companion, strictly outside `diodeguard/`), and `scripts/lab/` (`loopback_lab.py`, `wsl_netns_lab.sh`).

### Streamlit Fallback Dashboard (`dashboard/app.py`, `dashboard/logic.py`, `.streamlit/config.toml`)
A Vercel-style Streamlit + Plotly console (light/dark toggle in the sidebar; both modes share one neutral token system so panels, controls, and charts flip together) with five tabs — **Monitor**, **Alerts & Evidence**, **Traffic & Captures**, **AI / ML Lab**, and **Benchmark & Safety** — and simplified source controls. The Traffic & Captures tab adds a Wireshark-style metadata explorer (no payload columns) plus entity/throughput summaries (unique sources/destinations, DNS/TLS/QUIC counts, capture span, represented Mbps, top destinations by outbound bytes). The visual system (`dashboard/theme.py`) follows a strict colour language: neutral ramps for structure, monochrome black/white for interactive emphasis, and hue reserved for severity/status dots only; icons are inline SVG or Material Symbols (no emoji), spacing uses a 4pt token scale, type uses a fixed scale with tabular numerals, and motion is limited to short fade/rise transitions (disabled under `prefers-reduced-motion`):
1. **Input sources:** demo replay (synthetic fixture), local capture/export (auto-detected format), **upload Wireshark capture** (`.pcap`/`.pcapng`/`.cap`, staged as a local content-hashed read-only temp copy under a 100 MiB cap), passive adapter snapshot (`DIODEGUARD_PASSIVE_ADAPTER`, refreshable read-only snapshot with optional auto-refresh polling of the local file every 2/5/10s for diode-fed spool drops, never a socket), and alert JSONL review.
2. **Replay controls:** start/resume, pause, reset, step 1, finish replay, events/tick speed, tick interval, and a 5,000-event dashboard display cap with explicit truncation warning.
3. **Monitor:** KPI cards, severity mix, alerts by threat class, and confidence/severity-scaled alert timeline.
4. **Alerts & Evidence:** filterable alert feed, export of filtered alerts as JSONL, selected-alert provenance/deduplication/confidence semantics, missing-field summary, evidence JSON, and optional advisory copilot.
5. **Traffic & Captures:** capture metadata summary, searchable Wireshark-style metadata explorer (flow, IP, port, protocol, DNS, TLS, bytes/packets; no payload columns), and behavior plots (event rate, directional bytes, DNS length/entropy, scan fan-out, beacon intervals).
6. **AI / ML Lab:** three-layer explanation (deterministic core, optional ML bundle, advisory copilot) and a synthetic ML simulation that trains a local per-class bundle and scores the loaded replay's feature snapshots, showing per-class synthetic validation metrics, top-class distribution, heuristic comparison, per-event model scores, and downloadable JSON report. Predictions are advisory simulation output and never alter heuristic alerts.
7. **Benchmark & Safety:** runs the local replay benchmark and displays the machine-readable safety boundary contract.

Alert filters cover threat class, severity, confidence range, time range (all / last 1m / last 5m / custom ISO), and free-text search. The dashboard reads and writes only local files/temp staging and never opens outbound network connections.

### Optional analyst copilot (`diodeguard/copilot.py`)
- Disabled by default; local deterministic summary always works offline.
- External LLM call requires explicit opt-in and `OPENAI_API_KEY`.
- Input is sanitized to allowlisted structured alert fields; payload/secret keys are stripped recursively.
- Outputs summary, evidence citations, investigation questions, uncertainty statement, and advisory-only flags; it never performs detection, probing, blocking, or decryption.

### Model progression and per-class bundle (`diodeguard/models/`)
- Reproducible labeled-data pipeline with time-ordered split, median imputation, standardization, pure-Python logistic classifier with class weighting, Platt calibration on validation data, and JSON artifact save/load.
- Evaluation reports precision, recall, F1, PR-AUC, false-positive rate, and mean detection delay when timestamps/detection timestamps are supplied.
- Optional **scikit-learn Isolation Forest** adapter: fits on benign training rows, exports trees into the JSON artifact, and scores them with pure-Python path-length logic in `inference.py`. Requires `scikit-learn` only at training time.
- Optional **LightGBM** adapter: exports boosted trees into the JSON artifact and scores them with pure-Python GBDT tree traversal. Requires `lightgbm` only at training time.
- Optional model paths raise a clear `ImportError` naming the missing package when the dependency is absent; `inference.py` and `gbdt.py` never import scikit-learn or LightGBM. On the primary Windows dev machine `scikit-learn` and `numpy` are installed (used for training optional adapters and the pure-JSON DGA GBDT), while `lightgbm`, `xgboost`, and `torch` remain optional and uninstalled.
- **How the shipped ML bundle works (`models_bundle/`, `v2.8.1`–`v2.8.3`):**
  - Trains **6 one-vs-rest binary classifiers** with **domain-invariant per-class feature whitelists** (`CLASS_FEATURE_WHITELIST` in `diodeguard/models/bundle.py`) — stripping dataset-shortcut leakage (`dst_port`, `missing_bytes_*`, `*_is_estimate`, `window_seconds`, `ARP`/`ICMP`, raw TLS hashes, and cross-class features) plus all host identities (`src_ip`, `dst_ip`, `flow_id`).
  - Split is **per-source chronological 70/30** (no random-row leakage). Inference (`diodeguard/models/inference.py`, `gbdt.py`) is **100% pure Python JSON** (zero runtime `sklearn`/`torch`).
  - **Dataset sources — `11,596` rows (`9,676` = `83.44%` real, `1,920` = `16.56%` synthetic):**
    | Source | Type | Rows | Used For |
    |---|---|---:|---|
    | **Stratosphere IoT-23** (6 captures: `34-1`, `1-1`, `8-1`, `20-1`, `21-1`, `42-1`) | Real malware PCAP/Zeek | 4,600 | `ddos`, `reconnaissance`, `c2_beaconing`, benign IoT |
    | **CTU-13 Scenario 10** (Rbot) | Real botnet NetFlow | 1,600 | `ddos` (800) + benign university flows (800) |
    | **Real 25-Family DGA Pool** (`real-dga-674k`) | Real domain dataset | 1,600 | `dga_dns_tunnelling` + benign DNS |
    | **MAWI 2025 ISP Backbone** (`mawi_2025_slice.pcap`) | Real passive backbone | 1,200 | High-rate benign negatives (prevents HTTPS/backbone false DDoS) |
    | **Live Wi-Fi Capture** (`live_wifi.pcapng`) | Real home/hotspot Wi-Fi | 676 | Single-source HTTPS benign negatives |
    | **Heavy Wire Corpus** (`heavy_labeled.pcap`) | Synthetic wire PCAP | 1,920 | `encrypted_session_anomaly` (560), `data_exfiltration` (560), same-source benign (800) |
  - **Verified `v2.8.1`+ results (`production_accuracy_claim: false`):**
    - Held-out macro validation (`3,479` rows): **F1 `0.9012`**, **Precision `0.9244`**, **Recall `0.8810`**, **FPR `0.0046`**
    - **`live_wifi.pcapng` (all 676 / held-out 203):** **`0.00%` FPR** (down from `88.2%` before benign Wi-Fi/MAWI negatives!)
    - **`MAWI-2025` (strictly unseen pkts `2000..3000`):** **`0.00%` FPR**
    - **`data/wire_demo.pcap` (71 wire pkts):** **`2/71 (2.82%)`** flagged (down from `26/71 = 36.6%`)
    - Plus **`models_bundle/dga_gbdt.json`** (`202 KB`, 60 trees, 25 real DGA families, `0.0` sklearn parity). See [`docs/MODEL.md`](docs/MODEL.md) and [`docs/MODEL_CARD.md`](docs/MODEL_CARD.md).
- **Deterministic labeled synthetic dataset (`diodeguard/synthetic.py`):** generates interleaved benign + six-class feature records for local ML exercises and tests; all reported synthetic metrics are fixture-only and explicitly not production accuracy.
- **Synthetic ML simulation (`diodeguard/models/simulation.py`, `scripts/simulate_ml.py`):** trains a per-class bundle on generated synthetic features and scores exported/replayed feature snapshots, returning per-class validation metrics, thresholds, per-record model scores, trigger counts, feature coverage, `production_accuracy_claim: false`, and a synthetic-simulation disclosure. It is advisory only, never changes deterministic heuristic alerts, and never adds payload data.

```bash
# Synthetic ML simulation (local files only; advisory demo output)
python scripts/simulate_ml.py --input data/demo_flows.jsonl --report var/reports/ml_simulation.json --samples-per-class 60 --epochs 150 --max-records 500
```
- Model-ready feature export (`diodeguard/models/export.py`) flattens each event's feature snapshot into numeric columns, preserves missing values as `null` rather than zero, keeps optional `label`/`target` and `threat_class`/`scenario_id` metadata, and includes no raw payloads:
  - On the demo fixture the export reports 114 columns across 64 records (each per-event snapshot has 112 base keys plus dynamic mix keys such as `protocol_mix.UDP` and `dns_record_type_mix.TXT`), including nested paths such as `ddos_windows.1s.flows_per_sec`, `exfil_by_window.300s.out_in_ratio`, and `tls_packet_size_summary.packet_size_cv`.
  - Source input can be JSONL, PCAP/pcapng, NetFlow v5/v9, IPFIX, sFlow, or Zeek (`--input-format auto` detects by extension/magic).
- Train from labeled JSONL (records with binary `label` and flat or nested `features`) or generate/train a per-class bundle:

```bash
# Export feature snapshots (labels preserved when present in input records)
python -m diodeguard.models.export --input data/demo_flows.jsonl --output features.jsonl
# Single binary artifact path (pure-Python logistic by default)
python -m diodeguard.models.train --input labeled_features.jsonl --output model.json
# Per-class one-vs-rest bundle using generated synthetic fixture data
python scripts/train_models.py --output-dir models_bundle --synthetic-samples-per-class 120 --epochs 400
# Per-class bundle from a labeled dataset
python scripts/train_models.py --dataset labeled_features.jsonl --output-dir models_bundle
```

### Production and operations increment
- **Configuration (`diodeguard/config.py`):** `RuntimeConfig` JSON file plus `DIODEGUARD_*` environment overrides with type coercion and validation (state caps, sketch settings, queue limits, retention, poll interval, paths, logging/rotation, lock path, disk-free floor, and SIEM export settings). Sample: `docs/runtime_config.example.json`.
- **Checkpoints (`diodeguard/checkpoint.py`):** atomic pipeline checkpoint save/restore covering feature state, deduplicator, metrics, bounded buffer, baseline, last event/features, stream offset, and arbitrary stream state. CLI supports `--checkpoint-out` / `--checkpoint-in` (resuming appends to the alert file); `--config` and `--checkpoint-in` cannot be combined because the checkpoint carries its own config.
- **Durable local queue (`diodeguard/queue.py`):** `Broker` ABC with `InMemoryBroker` (bounded FIFO) and `DurableLocalQueue` (append-only local JSONL file with atomic `.state.json` sidecar offsets/counters). Enforces `max_items` and `max_bytes` with drop accounting; tracks malformed records; recovers complete records appended externally and truncates an incomplete trailing record before publishing; supports `fsync`. `drain_broker_into_pipeline()` feeds batches through the pipeline.
- **Retention/rotation (`diodeguard/retention.py`, `scripts/retention.py`):** bounded alert JSONL file by max age, max alert count, and max serialized bytes; keeps retained lines verbatim, drops malformed lines with counts, rotates numbered backups up to `max_backups`, and rewrites atomically.
- **Artifact signing (`diodeguard/signing.py`, `scripts/sign_artifact.py`):** detached HMAC-SHA256 manifest (`.sig.json`) containing artifact name, size, SHA-256, algorithm, timestamp, key fingerprint, and HMAC over the canonical manifest fields. Complements (does not replace) SHA-256 content checks; key provided via `--key`, `--key-file`, or `DIODEGUARD_SIGNING_KEY`. `verify` exits non-zero on mismatch. Keys are shared-secret; manifest creator identity is not authenticated.
- **Health/metrics (`diodeguard/health.py`, `scripts/health_server.py`):** read-only health snapshot combining pipeline/collector/queue state into `status`, `degraded`, `degraded_reasons`, uptime, and metrics. Health state can be written atomically by workers. `scripts/health_server.py` (outside the core path) binds **loopback hosts only** and serves read-only `GET`/`HEAD` `/health` and `/metrics`; other methods return `405` (bounded request-body drain), unknown paths `404`, loader failures `503`. Optional shared-secret bearer auth (`--token`, `--token-file`, `DIODEGUARD_HEALTH_TOKEN`, constant-time comparison) returns `401` with `WWW-Authenticate: Bearer`; optional user-supplied TLS cert/key (`--tls-cert`, `--tls-key`, TLS >= 1.2) keeps the endpoint loopback-only while encrypting local traffic.
- **Worker runtime (`diodeguard/worker.py`, `scripts/run_worker.py`):** config-driven `WorkerRuntime` combining optional spool collection (including Zeek logs), durable queue draining, alert writing, local SIEM export, retention, pipeline checkpointing, and health-state writing per cycle. Each stage is error-contained per cycle; health reports degraded reasons instead of crashing. Supports `--cycles N` or `--forever`, logging to rotating file or stderr, single-instance OS lock (`lock_path`), low-disk guard (`min_free_bytes`), and SIGTERM/SIGINT/SIGBREAK graceful shutdown. Run preflight separately with `scripts/preflight.py`.
- **Service packaging (`diodeguard/service.py`, `scripts/preflight.py`, `scripts/render_service.py`):** local path/permission/free-space preflight without mutation; generated hardened systemd unit or PowerShell `New-Service` script. Rendering never installs, elevates, or starts anything; `installed`/`elevated` are reported as `false`.
- **Real-data validation (`diodeguard/validation.py`, `scripts/validate_data.py`):** read-only coverage report over local files/directories: per-file format/size/hash (optional), parse/valid/invalid/error counts, missing-field rates, timestamp order/gap stats, event type/protocol/top IP/port distributions, alerts by class, bounded-state check, skipped Zeek log types, and optional label-based precision/recall/F1/FPR. Reports explicitly set `production_accuracy_claim: false`; `--strict` fails on invalid events/parse/processing/file errors.
- **Local SIEM export (`diodeguard/exporters.py`, `scripts/export_alerts.py`):** local files only in CEF, ECS-style JSON, CSV, or normalized JSONL, with overwrite or append (`--append`). The worker can append per-cycle alerts via `siem_export_path`/`siem_export_format`/`siem_export_append`. No network exporters or sockets.
- **Soak/continuity harness (`diodeguard/soak.py`, `scripts/soak_test.py`):** deterministic synthetic long-run exercise measuring latency percentiles, tracemalloc memory, bounded-state enforcement, metadata-only/no-payload alert invariants, and checkpoint save/restore continuity against an uninterrupted baseline.
- **Self-contained operations demo (`scripts/example_operations.py`):** runs synthetic spool → byte-offset tail continuation → worker cycles 1–3 → checkpoint/health/retention → HMAC signing/verification. Latest local run: 256 events cycle 1 (12 alerts), 384 total cycle 2 (12 alerts), 0 new cycle 3, all signatures verified.
- **Readiness evidence:** local smoke/regression results and remaining gaps are recorded in `docs/REAL_WORLD_READINESS.md`.

## Input event example
```json
{"timestamp":"2026-12-19T10:00:00Z","flow_id":"f-001","src_ip":"198.51.100.10","dst_ip":"203.0.113.8","src_port":52100,"dst_port":443,"protocol":"TCP","bytes_out":1200,"bytes_in":800,"packets":12,"duration_ms":230,"event_type":"flow","tls_fingerprint":"ja3-demo-a"}
```

Nested metadata is also accepted:
```json
{"timestamp":"2026-12-19T10:00:00Z","flow_id":"dns-001","src_ip":"198.51.100.20","dst_ip":"203.0.113.53","dns":{"query_name":"example.test","record_type":"TXT"},"tls":{"fingerprint":"ja3-demo","version":"TLS1.3"}}
```

Missing fields stay missing; the system must not infer encrypted payload content.

## Alert schema
```json
{
  "timestamp": "2026-12-19T10:00:05Z",
  "flow_id": "f-001",
  "threat_class": "ddos",
  "confidence": 0.91,
  "severity": "high",
  "evidence_features": {"flows_per_sec": 24.0, "unique_sources": 1800},
  "model_version": "heuristics-v0.1",
  "explanation": "High event volume with broad source diversity or a sharp flow-rate change was observed in the rolling metadata window.",
  "schema_version": "1.0",
  "detector_id": "ddos.rolling_window",
  "source_id": "jsonl-replay",
  "first_seen": "2026-12-19T10:00:00Z",
  "last_seen": "2026-12-19T10:00:05Z",
  "deduplication_key": "2b7c1f0b8f...",
  "deduplication_status": "new",
  "confidence_semantics": "heuristic_score_uncalibrated",
  "missing_fields": ["direction"],
  "src_ip": "198.51.100.10",
  "dst_ip": "203.0.113.8"
}
```

### Confidence semantics

The `confidence_semantics` field makes the meaning of every score explicit:

| Value | Meaning |
|---|---|
| `heuristic_score_uncalibrated` | Default alert value. A deterministic detector score normalized to 0–1 for UI ranking; **not** a calibrated probability and not proof of compromise. |
| `model_score_uncalibrated` | Score from a model artifact without held-out calibration; still a ranking/triage score, not a calibrated probability. |
| `calibrated_model_probability` | Model score after Platt calibration on held-out validation data; only as trustworthy as the validation distribution and sample size. |

Rule-based MVP alerts never claim calibrated confidence. Detector/model version is recorded in `model_version` and `detector_id`.

## Feature plan summary

| Threat | Incremental features | Candidate method |
|---|---|---|
| DDoS | Flow/packet/byte rate per 1s/10s/60s; unique source count (sketch above threshold); source entropy; protocol/destination concentration; SYN ratio; rate change vs baseline | Robust baseline + threshold; optional Isolation Forest |
| C2 beaconing | Per source-destination inter-arrival mean/std/CV, repeat count, regularity, byte/packet consistency, destination-set size, time-of-day consistency | Periodicity rules/score; sequence model later |
| DGA / DNS tunnel | Query/label length, character entropy, trigram n-gram rarity, unique subdomains, record-type mix, query rate, response asymmetry | Entropy/ngram baseline; labeled classifier path |
| Encrypted malware metadata | JA3-style fingerprint novelty/prevalence, TLS version, destination novelty, packet-size/timing summaries | Metadata correlation + optional classifier; never decrypt |
| Port scan | Unique destination hosts/ports per source over 10s/60s/300s; fan-out rate; distinct services; outcome ratio when present | Cardinality thresholds + bounded sketches |
| Exfiltration | Outbound/inbound byte ratio, sustained outbound volume/rate, large-flow count, destination novelty, baseline deviation, link/service z-scores | Anomaly score + online baselines |

## Configuration, worker, and operations quick reference

Full deployment/operations details, security guidance, readiness evidence, and sample commands are in [`docs/OPERATIONS.md`](docs/OPERATIONS.md), [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md), and [`docs/REAL_WORLD_READINESS.md`](docs/REAL_WORLD_READINESS.md). Requirement-by-requirement traceability to the problem statement is in [`docs/PROBLEM_STATEMENT.md`](docs/PROBLEM_STATEMENT.md).

```bash
# Zeek ingestion via CLI (auto-detects .log/.zeek text or pass --input-format zeek)
python -m diodeguard.cli --input var/spool/dns.log --input-format zeek --output var/alerts.jsonl
# Real-data validation report (strict exits non-zero on parse/invalid/processing/file errors)
python scripts/validate_data.py --input var/spool --output var/reports/validation.json --strict
# Local SIEM export (CEF, ECS, CSV, or JSONL files; no network)
python scripts/export_alerts.py --input var/alerts.jsonl --output var/siem/alerts.cef --format cef --append
# Collector: process local spool files once with durable checkpoint
python scripts/collect.py --spool-dir spool --checkpoint spool/collector.json --output alerts.jsonl --once
# Preflight local paths/permissions/disk without mutating state
python scripts/preflight.py --config docs/runtime_config.example.json
# Worker: spool or durable queue + checkpoint + health state + retention + local SIEM export
python scripts/run_worker.py --config docs/runtime_config.example.json --cycles 3
# Render (never install) a service definition for review
python scripts/render_service.py --config docs/runtime_config.example.json --output var/service/diodeguard.service --kind systemd
# Retention: bounded rotation of alert JSONL
python scripts/retention.py --alerts alerts.jsonl --max-alerts 1000 --max-file-bytes 5000000 --max-backups 3
# Signing: generate key, sign artifacts, verify (use --key-file or DIODEGUARD_SIGNING_KEY)
python scripts/sign_artifact.py keygen --output signing.key
python scripts/sign_artifact.py sign --path alerts.jsonl --key-file signing.key
python scripts/sign_artifact.py verify --path alerts.jsonl --key-file signing.key
# Health endpoint (loopback only, read-only GET/HEAD; optional bearer auth and user-supplied TLS)
python scripts/health_server.py --state var/health.json --port 8787 --token-file var/keys/health.token
python scripts/health_server.py --state var/health.json --port 8787 --tls-cert var/tls/health.crt --tls-key var/tls/health.key
# Checkpoint resume via CLI (appends to output alert file)
python -m diodeguard.cli --input data/demo_flows.jsonl --output alerts.jsonl --checkpoint-out state.json
python -m diodeguard.cli --input data/demo_flows.jsonl --output alerts.jsonl --checkpoint-in state.json
# Deterministic synthetic soak/restore/invariant check
python scripts/soak_test.py --events 2000 --output var/reports/soak.json
# End-to-end local synthetic operations demo
python scripts/example_operations.py --output-dir ops_demo
# Optional dashboard upload/replay verification uses .pcap/.pcapng/.cap or JSONL files only
```

## Benchmark

```bash
python scripts/benchmark.py --input data/demo_flows.jsonl
# optional report file:
python scripts/benchmark.py --input data/demo_flows.jsonl --output benchmark_report.json
# sustained replay: repeat the input stream with monotonic timestamp offsets
python scripts/benchmark.py --input data/demo_flows.jsonl --repeat 156 --output benchmark_sustained.json
# deterministic synthetic corpus (default 20,000 events with --synthetic-events)
python scripts/benchmark.py --synthetic-events 20000 --output benchmark_synthetic.json
# overload/bounded-state stress exercise
python scripts/stress_benchmark.py --events 20000 --buffer-capacity 64 --max-events 512 --max-keys 256 --output stress_report.json
```

The benchmark report includes events, alerts, dataset size (`dataset_size_bytes`, `dataset_events`, `input_profile` with SHA-256, source/stream line counts, capture bounds, total flow bytes), wall time, events/sec, p50/p95/p99/max processing latency, represented Mbps (when capture timestamps span non-zero duration), CPU seconds, peak Python memory, pipeline metrics, target-met flags, and environment details. Results are specific to the machine, workload, and replay corpus; rerun on your target machine and do not treat synthetic corpora as production throughput or accuracy.

### Local measured example (not a production claim)
Measured on the synthetic fixture (`data/demo_flows.jsonl`, 15,278 bytes, 64 events, 310s capture span, 289,360 flow bytes) on **Windows 11 build 26300 / Python 3.15.3 / Intel64 Family 6 Model 183, 20 logical CPUs**. The sustained run repeats the stream 156× with monotonic timestamp offsets (9,984 events; 2,373,383 replay stream bytes; 48,515s represented capture span):

| Metric | Single pass (64 events) | Sustained repeat (9,984 events) |
|---|---|---|
| Alerts emitted | 10 | 10,181 |
| Wall time | 0.006 s | 1.99 s |
| Throughput | 10,237 events/sec | 5,025 events/sec |
| Processing latency p50 / p95 / p99 / max | 0.095 / 0.155 / 0.197 / 0.206 ms | 0.164 / 0.407 / 0.603 / 0.752 ms |
| Represented Mbps | 0.0075 | 0.0074 |
| CPU seconds | — | 1.95 |
| Peak Python memory (tracemalloc) | 326 KB | 867 KB |
| Malformed / late-dropped / dropped | 0 / 0 / 0 | 0 / 0 / 0 |
| Deduplication suppressed | 22 | 3,742 |

Three additional fresh isolated sustained timing-only runs measured **5,334, 5,518, and 5,698 events/sec** (p95 0.35–0.37 ms), while a later timing-only run executed concurrently with the dashboard AppTest measured **4,228 events/sec** (p95 0.38 ms) due to host contention. The repeated-fixture synthetic benchmark therefore meets the prototype 5,000 events/sec throughput goal and sub-millisecond p95 target in isolated local runs on this machine, but results are machine-load and workload dependent and are not a deployment guarantee.

A deterministic 20,000-event synthetic corpus benchmark (`--synthetic-events 20000`, seed 1337) measured 20,000 events, 1,918 alerts, 702.83 events/sec, p50/p95/p99/max latency 1.116 / 2.510 / 3.529 / 7.478 ms, 1.48 represented Mbps, 28.46 s wall time, 27.92 CPU seconds, and 25.7 MB peak Python memory. The p95 latency target is met, but the 5,000 events/sec throughput target is **not** met on that high-diversity synthetic workload, which churns state and evicts keys more than the repeated fixture. Do not generalize either result beyond its workload.

**Real-world MAWI 2025 ISP backbone benchmark (`var/reports/mawi_bench.json`, `var/datasets/mawi_2025_slice.pcap`):** tested on `147,778` real backbone packets (`10.95 MB` PCAP captured over `1.063s` of a **`~926 Mbps` original ISP link**). Actual single-core pure-Python PCAP replay speed was **`325.35 pkt/s`** (`p50=2.95 ms`, **`p95=4.40 ms`**, `p99=6.28 ms`, `56.8 MB` peak RAM, `315` alerts emitted / `188,489` suppressed). *(For sustained 1 Gbps+ live links, see [`docs/HIGH_SPEED_INGEST.md`](docs/HIGH_SPEED_INGEST.md).)* **Profile comparison:** `live_wifi.pcapng` (676 pkts) → **`0` / `0` / `0`** alerts; live shared Wi-Fi via `tshark` → **`89 → 0` actionable** (`2` muted); `heavy_labeled.pcap` (12,000 pkts) → **`170` (`standard`) / `85` (`balanced_live`, -50%) / `33` (`public_high_noise`, -80.6%)**; `mawi_2025_slice.pcap` (first 10k pkts) → **`10` (`standard`) / `10` (`balanced_live`) / `5` (`public_high_noise`, -50%)**. **Independent 895-event virtual network (`v2.6.0` grill):** `balanced_live` → `6/6` classes, **`1.54%`** benign FPR (`6,459.9 ev/s`, `p95=0.257 ms`); `public_high_noise` → `6/6` classes, **`0.00%`** benign FPR (`5,011.6 ev/s`, `p95=0.501 ms`).

Stress overloading (`scripts/stress_benchmark.py --events 20000 --buffer-capacity 64 --max-events 512 --max-keys 256`, synthetic) demonstrated:
- Overload: offered 256 events to a capacity-64 buffer → 64 buffered, **192 dropped**, `degraded=true`; draining processed the 64 buffered events (4 alerts) and kept queue depth 0.
- Bounded state limits respected: events 512, pairs/sources/destinations/dest-proto/DNS clients ≤256, DNS n-grams ≤8192; 60,047 evictions counted.
- 20,000-event processing under tracemalloc: 1,257 alerts, 42.86 s, peak Python memory **4.3 MB**, no processing degraded flag. Tracemalloc adds significant timing overhead.

## Tests

The pytest suite currently contains **241 tests** across 37 test modules (latest local run: `241 passed, 1 warning` with `python -m pytest --ignore=grill_lab -q`). Coverage includes schema/normalization, golden regression, SHA-256 `prev_hash` forensics, streaming 5-tuple flow aggregation (`diodeguard/flow_agg.py`), pure-ACK & Wi-Fi/mobile-hotspot false-positive guards (HTTPS server-reply keepalives, DNS-53 lookups, IPv6 `fe80:`/`ICMPv6` NDP), escalation-only deduplication, JA3/JA4/JA3S & QUIC long/short-header parsing, Windows `DLT_NULL` loopback capture, Suricata `eve.json` cross-sensor correlation, audited allowlist & live incident triage persistence (`incident|{class}|{src}|{dst}`), loopback-only FastAPI + SSE console API (`tests/test_api.py`), optional `companion/` safety guardrails, Two-Stage Cascade & pure-Python GBDT parity (`0.0`), adapters (JSONL/PCAP/pcapng/NetFlow v5/v9/IPFIX/sFlow/Zeek/Suricata), collector/queue/retention/signing/health/worker/soak, and strict zero-network AST safety enforcement across all **46/46** core files (`tests/test_safety.py`).

```bash
python -m pytest -q
```

GitHub Actions runs `pip install -r requirements.txt` and `python -m pytest -q` on Python 3.11.

## Repository layout
```text
P15/
  README.md
  TODO.md
  requirements.txt
  diodeguard/
    schema.py          # normalized events and alert contract
    features.py        # bounded streaming feature state + sketch-backed unique counts
    sketches.py        # LinearCountingSketch / CountMinSketch
    baselines.py       # bounded link/service online baselines + JSON persistence
    detectors.py       # detector interface and MVP detectors
    pipeline.py        # incremental orchestration, metrics, buffer, safe processing
    alerts.py          # deduplication, JSONL alert sink, loader
    cli.py             # replay CLI (formats, config, checkpoint, baseline flags)
    checkpoint.py      # atomic pipeline checkpoint save/restore
    config.py          # RuntimeConfig JSON + DIODEGUARD_* env overrides
    collector.py       # read-only local spool collector with durable checkpoint
    exporters.py       # local CEF/ECS/CSV/JSONL alert exporters (no network)
    queue.py           # Broker ABC, InMemoryBroker, DurableLocalQueue
    retention.py       # bounded alert rotation (age/count/bytes)
    signing.py         # detached HMAC-SHA256 artifact manifests
    health.py          # read-only health/metrics snapshots
    service.py         # preflight, single-instance lock, logging, service renderers
    soak.py            # deterministic synthetic soak/continuity/invariant harness
    validation.py      # real-data coverage/missingness/timestamp/label reports
    worker.py          # config-driven spool/queue worker runtime
    synthetic.py       # deterministic synthetic traffic/feature datasets
    stress.py          # overload + bounded-state stress benchmark
    benchmark.py       # reusable measured benchmark
    copilot.py         # optional advisory copilot (opt-in)
    safety.py          # machine-readable safety boundary
    adapters/
      base.py
      jsonl.py
      pcap.py
      netflow.py       # v5 + v9 templates/options/data
      ipfix.py         # RFC 7011 templates/options/data + enterprise IEs
      sflow.py         # sFlow v5 flow samples (header metadata only)
      zeek.py          # Zeek TSV/JSON conn/dns/ssl metadata logs
    models/
      train.py         # logistic + optional isolation_forest/lightgbm adapters
      inference.py     # pure-Python scoring (linear, exported forest/GBDT trees)
      export.py        # model-ready feature export
      bundle.py        # per-class one-vs-rest bundle + evaluation report
      simulation.py    # synthetic ML simulation train/score/report helper
  dashboard/
    app.py
    logic.py           # replay controller, upload staging, filters, chart series
  data/
    demo_flows.jsonl
  scripts/
    benchmark.py
    stress_benchmark.py
    collect.py
    run_worker.py
    preflight.py
    render_service.py
    example_operations.py
    export_alerts.py
    validate_data.py
    soak_test.py
    retention.py
    sign_artifact.py
    health_server.py
    train_models.py
    simulate_ml.py
  tests/               # 241 tests across 37 test modules
  api/                 # loopback-only FastAPI + SSE server & live tshark streamer
  web/                 # React + Vite + TypeScript + Tailwind + Recharts SOC console
  companion/           # optional out-of-band firewall companion (outside diodeguard/)
  lab/                 # optional Docker lab compose file
  docs/
    PRD.md
    PROBLEM_STATEMENT.md
    MODEL.md
    TAD.md
    ARCHITECTURE.md
    DEMO_SCRIPT.md
    OPERATIONS.md
    SECURITY_REVIEW.md
    REAL_WORLD_READINESS.md
    runtime_config.example.json
```

## Production path and deployment boundary
The repository includes local production-increment primitives: runtime config with env overrides, checkpoint/resume, a durable bounded local queue, read-only spool collector, Zeek/passive adapters, real-data validation reporting, local SIEM export files, bounded alert retention, detached HMAC-signed artifact manifests, health/metrics snapshots with a loopback-only read-only endpoint (optional bearer auth and user-supplied TLS), preflight/service-definition rendering, a config-driven worker with single-instance locking and disk guard, and a synthetic soak/continuity harness. A real deployment still needs site-specific sensor/export integration, validated per-class models trained on representative labeled traffic, key/certificate management, host hardening/least-privilege file permissions, storage capacity planning, and monitoring. Sensors/exporters feed metadata through a one-way transfer or data diode into an enclave-owned collector; dashboard, health endpoint, and optional copilot remain inside the enclave or an explicitly reviewed approved data path. No component may initiate traffic toward the monitored production network.

## Known limitations
- Metadata-only indicators are probabilistic and may miss threats that blend into normal behavior.
- Heuristic scores are not calibrated probabilities; synthetic fixtures validate behavior, demo flow, and code paths, not field accuracy. Synthetic ML evaluation metrics (even those reporting 1.0 on generated fixtures), benchmark numbers, and soak results are not production accuracy or capacity claims. Validation report label metrics depend entirely on supplied labels and representative data.
- PCAP adapter supports classic PCAP and pcapng (Section/Interface/Enhanced/Simple/obsolete Packet blocks, interface timestamp resolution/offset options) and basic IPv4/IPv6 headers. QUIC coverage includes long-header metadata (version/packet type/DCID length) and short-header identification on UDP/443; no QUIC Initial decryption or SNI extraction is attempted. NetFlow/IPFIX/sFlow adapters decode common template/IE/header metadata subsets, skip unresolved templates safely, and do not implement every vendor option template or full packet capture semantics; IPFIX/sFlow enterprise/vendor extensions beyond known IEs are ignored. sFlow timestamps rely on an explicit base epoch. Zeek ingestion covers `conn`/`dns`/`ssl` TSV and JSON logs; other log types are counted/skipped rather than normalized.
- Optional `lightgbm`/`xgboost`/`torch` training dependencies are not installed in the default environment (`scikit-learn` and `numpy` are installed for training). Runtime inference for logistic, exported IsolationForest, and exported GBDT (`models_bundle/dga_gbdt.json`) is pure Python with zero heavy ML runtime dependencies.
- Collector/queue/worker/health/signing are local-process and local-file components; the durable queue is not a distributed broker. The health server is loopback-only and read-only with optional static bearer token and user-supplied TLS cert/key, not full authentication/RBAC or certificate lifecycle management. Retention operates on a single active alert file plus numbered backups. HMAC signing requires shared-secret key management and is not asymmetric identity attestation. SIEM export writes local files only; delivery to any external SIEM is an enclave-controlled follow-up and is not implemented.
- Service renderers only generate systemd unit/Windows service installer text; they never install, elevate, or start a service. Generated Windows installers require an administrator to run outside DiodeGuard; systemd hardening fields should be reviewed per host.
- Dashboard Wireshark upload staging writes a content-hashed local temp copy for read-only metadata replay; it does not capture live interfaces or decrypt payloads. ML Lab simulation trains and evaluates on generated synthetic features, so its validation metrics (including perfect scores on separable synthetic data) and replay-snapshot predictions demonstrate mechanics only and are not production accuracy or calibrated probabilities.
- Benchmark/soak results depend heavily on workload and machine: repeated-fixture synthetic replay reached ~5,025–5,698 events/sec locally while the high-diversity 20k synthetic corpus measured ~703 events/sec; neither is a production guarantee. All results should be re-measured on target hardware with representative traffic.
- The expanded safety AST test scans core modules for forbidden network/crypto/control imports and enforces stdlib-only core with lazy optional ML imports in `models/train.py`; new core code must preserve this boundary. Operational scripts are outside the core boundary but use stdlib/local files only except the explicitly loopback-only health server and optional opt-in copilot.
- GitHub closeout complete: changes pushed to `origin/main`, PR #1 merged, and issue #2 closed.

## Disclaimer
Prototype for local evaluation. It does not send traffic to monitored systems, block traffic, modify production state, or decrypt payloads.
