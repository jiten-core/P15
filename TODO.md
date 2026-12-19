# DiodeGuard — TAD Build Checklist

Tracks implementation of `docs/TAD.md` (v0.1) one section at a time, including the post-MVP full-roadmap build-out.

## 1. Architecture principles & safety boundary
- [x] Passive/read-only safety flags and safety-boundary test (no probes, handshakes, blocking, decryption)
- [x] Core detection independent of any LLM; optional copilot receives structured alerts only

## 2. Logical architecture
- [x] Adapter -> normalize/validate -> bounded streaming state -> detectors -> score/evidence/explanation -> alert JSONL -> dashboard
- [x] Benchmark and pipeline metrics hooks

## 3. Components & technology choices
- [x] JSONL input adapter + adapter interface (`diodeguard/adapters/`)
- [x] Passive PCAP metadata adapter (classic PCAP, DNS/TLS ClientHello metadata, no decryption)
- [x] Passive NetFlow metadata adapters: v5 and v9 templates/data/options flowsets, IPv4/IPv6
- [x] Passive IPFIX template/options/data-set adapter (RFC 7011, enterprise IEs, variable-length fields) and sFlow v5 flow-sample adapter (raw header metadata only)
- [x] Normalization with dataclass + validation; missing fields stay missing
- [x] Bounded feature state with TTL, caps, observable eviction counters, and optional cardinality sketches
- [x] Detector interface (threat class, raw score, evidence, reason, detector version)
- [x] Alert JSONL sink with stable schema/versioning
- [x] Streamlit + Plotly dashboard
- [x] Optional analyst copilot (explicit opt-in, guardrails, local fallback)
- [x] Expanded pytest suite + GitHub Actions workflow
- [x] Model-ready feature export (`diodeguard/models/export.py`)
- [x] Central adapter factory / CLI `--input-format auto` for JSONL, PCAP, NetFlow v5/v9, IPFIX, and sFlow

## 4. Event and feature schemas
- [x] Normalized event schema (flat + nested `dns`/`tls`; missingness preserved)
- [x] Alert schema: required fields + `schema_version`, `detector_id`, `source_id`, `first_seen`, `last_seen`, `deduplication_key`
- [x] Explicit `confidence_semantics` for uncalibrated heuristic vs calibrated model scores
- [x] Alert schema validation helper + tests

## 5. Feature engineering and windows
- [x] DDoS windows: rate, unique sources, source entropy, protocol/SYN proportions, rate change vs baseline
- [x] C2 beacon: inter-arrival mean/std/CV, repeat count, regularity, destination-set size, byte/packet consistency, time-of-day consistency
- [x] DNS: query/label length, entropy, n-gram rarity, unique subdomains, record-type mix, request rate, response asymmetry
- [x] Encrypted metadata: fingerprint rarity, TLS version/extensions, packet-size/timing summaries, destination novelty
- [x] Port scan: unique hosts/ports over 10s/60s/300s, fan-out rate, distinct services, outcome ratio when present
- [x] Exfiltration: out/in ratio, sustained outbound volume/rate, large-flow count, destination novelty, baseline deviation
- [x] Missing fields never silently treated as zero; absent features stay `None`

## 6. Detection and scoring
- [x] Rule-based MVP detectors for all 6 classes returning class, score, evidence, reason, version
- [x] Signal correlation for TLS metadata (rarity + destination novelty + timing/size; never payload)
- [x] Optional ML progression modules (`diodeguard/models/`): training, evaluation, calibration, inference
- [x] Time-based split, per-class metrics (precision/recall/F1/PR-AUC/FPR per hour/detection delay), Platt calibration

## 7. Streaming and state management
- [x] Iterator consumption; event-time windows; bounded lateness policy and counters
- [x] TTL expiry, key/history/fan-out caps, eviction counters
- [x] Detector state separate from dashboard state
- [x] Pull-based backpressure + bounded ingest buffer with dropped counter and degraded indicator
- [x] Malformed record handling with error metrics; continue safely
- [x] Latency/throughput benchmark with measured values only (single-pass + sustained `--repeat`)

## 8. Alert lifecycle and dashboard
- [x] Alert deduplication keys + suppression window + counters
- [x] Dashboard views: overview, timeline, alert feed + filters, evidence detail, traffic behavior, benchmark panel, replay controls
- [x] Replay start/pause/reset/speed for local fixture; live mode marked disabled unless adapter configured
- [x] Synthetic/replay disclosures and no-mitigation warning
- [x] Verified dashboard replay renders 64/64 events and 10 alert rows via Streamlit AppTest

## 9. Optional analyst copilot
- [x] Explicit opt-in, structured alert-only input, guardrails, uncertainty statement, field citations
- [x] Works fully offline/local; core alerting never depends on it

## 10. Repository module layout
- [x] `diodeguard/schema.py`, `features.py`, `detectors.py`, `pipeline.py`, `cli.py`
- [x] `diodeguard/adapters/{jsonl,pcap,netflow,ipfix,sflow}.py`
- [x] `diodeguard/models/{train,inference,export,bundle}.py`
- [x] `diodeguard/{collector,checkpoint,queue,retention,signing,config,health,worker,baselines,sketches,synthetic,stress,benchmark,alerts,safety,copilot}.py`
- [x] `dashboard/{app.py,logic.py}`
- [x] `scripts/{benchmark,collect,run_worker,example_operations,health_server,retention,sign_artifact,stress_benchmark,train_models}.py`
- [x] `tests/test_{schema,features,detectors,pipeline,replay,adapters,benchmark,copilot,models,ml_increment,baselines,sketches,synthetic_stress,collector,production,worker,dashboard_logic,safety}.py`

## 11. Test strategy
- [x] Unit tests: normalization, missing fields, timestamp ordering, TTL/state caps
- [x] Detector tests: positive cases + explicit benign counterexamples for all six classes
- [x] Schema tests: required alert fields, score range
- [x] Streaming tests: event-by-event alerts, bounded state, no batch dependency
- [x] Replay regression: expected 6-class coverage + stable evidence
- [x] Benchmark test + safety review test

## 12. Deployment boundary & docs
- [x] README updated with TAD implementation, adapters, dashboard, models, copilot, benchmark, feature export, measured results
- [x] `docs/ARCHITECTURE.md` updated with state/late policy/dedup/backpressure/export
- [x] Requirements and CI updated for clean install + test + demo
- [x] Known limitations restated honestly (no unverified claims)
- [x] `docs/DEMO_SCRIPT.md` updated with reproducible 3-minute golden path
- [x] `docs/OPERATIONS.md` + `docs/runtime_config.example.json` document config, worker, spool, queue, retention, signing, health, and backups
- [x] `docs/SECURITY_REVIEW.md` documents the safety boundary, automated checks, and residual operational risks

## Hackathon MVP TODO
- [x] Review PR #1 (PRD + TAD): `refs/pull/1/head` == local `main` `0af8cb7`; docs merged into local `main` (remote PR merge/push pending GitHub auth)
- [x] Install dependencies and run the current JSONL demo locally (`10` alerts across all 6 classes; 22 duplicates suppressed)
- [x] Run `pytest -q`; fix runtime/test failures
- [x] Verify dashboard starts and displays replay alerts (Streamlit health OK; AppTest replay 64/64 events, 10 alert rows, 0 exceptions)
- [x] Add/verify normalized event validation and required alert schema fields
- [x] Implement bounded streaming windows and TTL eviction; expose state limits
- [x] Improve detector tests with benign counterexamples for all six threat classes
- [x] Add PCAP-to-metadata replay adapter (no payload decryption), reachable via CLI auto/explicit format
- [x] Add model-ready feature export and document heuristic-score vs calibrated-confidence semantics
- [x] Benchmark sustained events/sec, p50/p95 latency, memory, and dataset size on a named machine (`README.md`)
- [x] Add dashboard replay controls, live/replay indicator, evidence detail, and benchmark panel
- [x] Prepare deterministic synthetic demo data and 3-minute golden-path run-through
- [x] Document one-way/read-only boundary and verify no probes, blocking, or return path (safety AST test)
- [x] Update README with measured results, limitations, and reproducible demo steps

## Full TAD / Roadmap Build-Out (beyond Hackathon MVP)
### A. Performance and streaming scale
- [x] Optimize rolling-feature snapshots toward 5,000 events/sec sustained on the local synthetic replay benchmark (measured 5,024.8 events/sec final run; isolated timing-only runs 5,334–5,698; a concurrent-load run 4,228; workload/machine-load dependent, not a production guarantee)
- [x] Add configurable deterministic synthetic traffic/feature dataset generators and large-corpus benchmark reporting (`--synthetic-events` with explicit synthetic disclosure in reports)
- [x] Add bounded-cardinality sketch options (LinearCountingSketch unique estimates + CountMinSketch) for high-cardinality windows with `unique_sources_is_estimate` flags
- [x] Add stress/overload benchmark proving bounded memory/state, drop accounting, and degraded indicators (`scripts/stress_benchmark.py`)

### B. Adapter and collector coverage
- [x] NetFlow v9 template/data/options flowset parser (IPv4/IPv6, variable fields, timestamps, templates retained across packets)
- [x] IPFIX template/options/data set parser (RFC 7011, enterprise IEs, IPv4/IPv6, variable-length fields)
- [x] sFlow v5 datagram/flow-sample parser (raw header metadata reduced via non-decrypting header parser, no payload retention)
- [x] Extended adapter factory/CLI auto-detection (magic + extension sniffing) and explicit `--input-format` choices
- [x] Read-only spool/directory collector with durable atomic checkpoint, JSONL byte-offset tailing, binary hash/size tracking, and no outbound sockets
- [x] Collector/CLI integration tests with synthetic v5/v9/IPFIX/sFlow binaries and spool fixtures

### C. ML increment and baselines
- [x] Optional scikit-learn Isolation Forest adapter with JSON-serializable exported forest and pure-Python path-length inference
- [x] Optional LightGBM adapter with clear `ImportError` when dependency is absent and exported-tree pure-Python inference
- [x] Per-class model training/evaluation bundle (one-vs-rest) with candidate model selection, manifest, and `evaluation_report.json`
- [x] Deterministic labeled synthetic dataset generator covering all six classes + benign background (explicitly not production accuracy)
- [x] Link/service baseline learning module with bounded Welford stats, TTL/cap eviction, JSON persistence, and detector evidence integration
- [x] Model/calibration evaluation report with time-ordered split and per-class metrics (precision, recall, F1, PR-AUC, FPR)

### D. Production / deployment increment
- [x] Central configuration management with JSON file and `DIODEGUARD_*` env overrides + validation (`diodeguard/config.py`)
- [x] Pipeline checkpoint save/restore (features, dedup, metrics, buffer, baseline, last event, stream offset/state) + CLI resume/append
- [x] Durable local queue/spool with capacity/drop accounting, atomic state sidecar, crash recovery, and `Broker` ABC
- [x] Alert retention/rotation controls (count, size, age) with numbered backups and tests
- [x] Alert/evidence/artifact signing with detached HMAC-SHA256 manifests, key file/env support, and verification CLI
- [x] Health/metrics snapshot module + read-only loopback `GET`/`HEAD` `/health` and `/metrics` endpoint outside the core detection path
- [x] Security review document (`docs/SECURITY_REVIEW.md`) and expanded automated AST/stdlib/loopback safety checks
- [x] Deployment boundary / operations documentation (`docs/OPERATIONS.md`), sample config, config-driven `WorkerRuntime`, and example run script (`scripts/example_operations.py`)

### E. Closeout
- [x] Full test suite (latest `139 passed` across 21 modules, including real-world increment tests), CLI replay, feature export, benchmark, safety tests, and dashboard regression verification
- [x] Update README / TAD implementation notes / demo script with all new capabilities and honest limitations
- [x] Commit local roadmap work with a clear message
- [ ] Remote push / PR #1 merge / GitHub issue closeout (blocked: no GitHub authentication available in this environment; run `gh auth login` and push/merge from a network-enabled authenticated session)

### F. Real-world readiness increment (local)
- [x] Zeek TSV/JSON passive adapter for `conn`/`dns`/`ssl` logs, factory/CLI auto-detection, collector `.log`/`.zeek` tailing with persisted Zeek header state, skipped-log accounting
- [x] Real-data validation report (`diodeguard/validation.py`, `scripts/validate_data.py`) covering parse/missingness/timestamp/distributions/bounded state/optional label metrics and `--strict`
- [x] Local SIEM alert exporters (`diodeguard/exporters.py`, `scripts/export_alerts.py`) for CEF/ECS/CSV/JSONL with overwrite/append and worker `siem_export_*` integration; no network transport
- [x] Service operations hardening: read-only preflight (`scripts/preflight.py`), rotating logs, cross-process single-instance lock, disk-free guard, per-cycle error containment/degraded reasons, graceful SIGTERM/SIGINT/SIGBREAK shutdown; generated systemd/Windows service definitions (`scripts/render_service.py`, never installs/elevates)
- [x] Deterministic synthetic soak/continuity harness (`diodeguard/soak.py`, `scripts/soak_test.py`) for latency/memory/bounded-state/alert-invariant/checkpoint-restore checks
- [x] Loopback-only health endpoint optional bearer auth (`--token`, `--token-file`, `DIODEGUARD_HEALTH_TOKEN`) and optional user-supplied TLS (>= 1.2), preserving read-only `GET`/`HEAD`
- [x] Local verification: `139 passed`; smoke checks passed for CLI demo, Zeek strict validation + CEF export, preflight/worker/SIEM/health, soak continuity/invariants, health bearer auth + local TLS, and Streamlit AppTest (64/64 events, 10 alerts, 0 exceptions)
- [x] Documentation updated: README, OPERATIONS, SECURITY_REVIEW, runtime config example, TAD/ARCHITECTURE/DEMO_SCRIPT notes, and new `docs/REAL_WORLD_READINESS.md`
- [ ] Remote push / PR #1 merge / GitHub issue closeout for this increment (blocked: no GitHub authentication; requires `gh auth login`)
