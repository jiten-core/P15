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
- [x] `diodeguard/adapters/{jsonl,pcap,netflow,ipfix,sflow,zeek}.py`
- [x] `diodeguard/models/{train,inference,export,bundle,simulation}.py`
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
- [x] Review PR #1 (PRD + TAD) and merge into `main` (PR #1 merged; commits `c225d9a`/`0af8cb7`)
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
- [x] Full test suite (latest **`238 passed`** across 37 modules, including API, noise reduction, Suricata correlator, policy, GBDT/cascade, loopback lab, companion guardrails, live triage filtering, and strict 46/46 AST safety tests), CLI replay, feature export, benchmark, and E2E browser verification
- [x] Update README / TAD implementation notes / demo script with all new capabilities and honest limitations
- [x] Commit local roadmap work with a clear message
- [x] Remote push / PR #1 merge / GitHub issue closeout (`origin/main` pushed through `34666ef`, PR #1 merged, issue #2 closed)

### F. Real-world readiness increment (local)
- [x] Zeek TSV/JSON passive adapter for `conn`/`dns`/`ssl` logs, factory/CLI auto-detection, collector `.log`/`.zeek` tailing with persisted Zeek header state, skipped-log accounting
- [x] Real-data validation report (`diodeguard/validation.py`, `scripts/validate_data.py`) covering parse/missingness/timestamp/distributions/bounded state/optional label metrics and `--strict`
- [x] Local SIEM alert exporters (`diodeguard/exporters.py`, `scripts/export_alerts.py`) for CEF/ECS/CSV/JSONL with overwrite/append and worker `siem_export_*` integration; no network transport
- [x] Service operations hardening: read-only preflight (`scripts/preflight.py`), rotating logs, cross-process single-instance lock, disk-free guard, per-cycle error containment/degraded reasons, graceful SIGTERM/SIGINT/SIGBREAK shutdown; generated systemd/Windows service definitions (`scripts/render_service.py`, never installs/elevates)
- [x] Deterministic synthetic soak/continuity harness (`diodeguard/soak.py`, `scripts/soak_test.py`) for latency/memory/bounded-state/alert-invariant/checkpoint-restore checks
- [x] Loopback-only health endpoint optional bearer auth (`--token`, `--token-file`, `DIODEGUARD_HEALTH_TOKEN`) and optional user-supplied TLS (>= 1.2), preserving read-only `GET`/`HEAD`
- [x] Local verification: **`238 passed`**; smoke checks passed for CLI demo, Zeek strict validation + CEF export, preflight/worker/SIEM/health, soak continuity/invariants, health bearer auth + local TLS, synthetic ML simulation CLI/report, and Streamlit AppTest (64/64 events, 10 alerts, 0 exceptions)
- [x] Documentation updated: README, OPERATIONS, SECURITY_REVIEW, runtime config example, TAD/ARCHITECTURE/DEMO_SCRIPT notes, and new `docs/REAL_WORLD_READINESS.md`
- [x] Remote push / PR #1 merge / GitHub issue closeout for this increment (`origin/main` pushed, PR #1 merged, issue #2 closed)

### G. Wireshark capture, dashboard refresh, and synthetic ML simulation
- [x] pcapng passive metadata adapter (big/little endian Section Header, Interface Description `if_tsresol`/`if_tsoffset`, Enhanced/Simple/obsolete Packet blocks, unknown-block skip) alongside classic PCAP; factory/validation/collector suffix + magic detection
- [x] Dashboard replay refactor: auto-detected replay formats, event caps/truncation acknowledgement, metadata history, alert filters, filtered JSONL download, and content-hashed upload staging for `.pcap`/`.pcapng`/`.cap` under a 100 MiB cap (local temp copy only)
- [x] Redesigned dark SOC-style Streamlit console with five tabs: Monitor, Alerts & Evidence, Traffic & Captures (Wireshark-style metadata explorer, no payload columns), AI / ML Lab, Benchmark & Safety
- [x] Synthetic ML simulation module (`diodeguard/models/simulation.py`) and CLI (`scripts/simulate_ml.py`) with per-class advisory scores, synthetic validation metrics, feature coverage, `production_accuracy_claim: false`, and JSON report export; never alters heuristic alerts
- [x] Tests added: `tests/test_ml_simulation.py` plus pcapng/dashboard replay/upload-staging coverage (current suite: **`238 passed`** across 37 modules)
- [x] Docs updated for pcapng, dashboard, ML simulation, and latest test counts

### H. Vercel-style light/dark UI and richer dashboard data (problem-statement alignment)
- [x] Light/dark mode toggle in the sidebar (Vercel-style: pure-black dark ramp, white light ramp, monochrome black/white interactive emphasis, quiet surface shadow in light mode only) — token flip re-renders panels, native controls, badges, and every Plotly chart on the same rerun (`dashboard/theme.py` `LIGHT_CSS` + `PLOT_TOKENS`, `dg_light_mode` session key)
- [x] Strict colour language kept in both modes: hue only for severity/status dots and severity chart traces; threat classes monochrome; severity also encoded by marker shape
- [x] No emoji anywhere in the UI; inline SVG stroke icons for custom HTML, Material Symbols for native widgets
- [x] Traffic & Captures entity summary: unique sources/destinations, protocol mix/top protocol, DNS/TLS/QUIC event counts, capture span, represented Mbps, bytes/packets (`dashboard/logic.py` `entity_summary`)
- [x] Top-destinations-by-outbound-bytes table (token-based HTML table so it flips with the theme; the large explorer keeps the native sortable grid)
- [x] QUIC long-header metadata in the PCAP/pcapng adapter (UDP/443 fixed-form bit, version, packet type, DCID length → normalized `quic_version`/`quic_packet_type`/`quic_dcid_len` + `quic-v<version>-dcid<n>` fingerprint feeding the TLS-metadata detector); Initial decryption and payload retention explicitly out of scope
- [x] Tests: light-token contract (`tests/test_theme.py`), entity summary/top destinations (`tests/test_dashboard_logic.py`), QUIC metadata-only parsing (`tests/test_adapters.py`); full suite green and both modes screenshot-verified
- [x] `docs/PROBLEM_STATEMENT.md` mapping every requirement (threats a–f, constraints a–e) to the implementing module, dashboard surface, and test evidence

### I. Remaining builds toward the full problem statement (in order)
- [x] JA4-style fingerprint and JA3S/server-side correlation for TLS metadata (`diodeguard/adapters/pcap.py`, `diodeguard/schema.py`, `diodeguard/features.py`, `diodeguard/detectors.py`); strictly metadata-only
- [x] QUIC short-header metadata identification on UDP/443 flows (`_parse_quic_short_header` in `diodeguard/adapters/pcap.py`, correlated via `tls.metadata_rarity` multi-signal threshold; no payload retention)
- [x] Wire-format real-network path validated end to end: `scripts/make_wire_capture.py` generates `data/wire_demo.pcap` (genuine Ethernet/IP/TCP/UDP bytes: DNS, TLS ClientHello/JA3+SNI, QUIC Initial, SYN flood, beacon, outbound burst); CLI auto-detect replay emits 8 alerts, `scripts/validate_data.py --strict` is clean (71/71 valid, 0 parse errors), and the on-disk ML bundle scores its exported snapshots (`tests/test_ml_simulation.py`)
- [x] Field-capture pass on the target host: captured 676 real Wi-Fi packets via `D:\Wireshark\dumpcap.exe -i 4 -a duration:10 -w D:\P15\var\spool\live_wifi.pcapng` (0 dropped); `scripts/validate_data.py --strict` passed (`676/676` valid, `0` parse errors, `within_limits: true`, `degraded: false`, TCP 674 / UDP 2, `242.74 ms` total / `0.37 ms` last latency ≈ `2,785` packets/sec); CLI emitted 1 `ddos` alert (616 suppressed) on a single-source IPv6 HTTPS burst (useful real-world false-positive tuning observation). Also noted `diodeguard/benchmark.py` assumes UTF-8 JSONL input when given binary `.pcapng`.
- [x] Shipped trained ML bundle in `models_bundle/` (per-class logistic artifacts + manifest + evaluation report, `production_accuracy_claim: false`), loaded and scored from the AI / ML Lab tab; `docs/MODEL.md` documents where the model lives and how to retrain it
- [x] Live spool dashboard: passive-snapshot auto-refresh toggle polls the local spool file signature (path + size + mtime via `passive_file_signature`) every 2/5/10s and rebuilds read-only when a diode drop changes — never a socket
- [x] Dashboard polish at narrow widths: `.dg-wrap-grid` / `.dg-mini-metric` in `dashboard/theme.py` + `dashboard/app.py` for safety cards, alert detail metrics, and benchmark metrics
- [x] Alert-schema audit against `docs/PROBLEM_STATEMENT.md` expected fields (timestamp, flow_id, threat_class, confidence, evidence) plus TAD provenance fields, with golden-file regression test in `tests/test_schema.py`
- [x] Persist light/dark preference per user via `st.query_params["theme"]` so refreshes preserve the chosen mode
- [x] Offline advisory mitigation recommendations (`format_advisory_mitigation` in `diodeguard/exporters.py`, displayed read-only in Alerts & Evidence; never executes or pushes inline blocks across the one-way boundary)

### J. React + FastAPI SOC, Noise Reduction & Real-Data Upgrade (`v2.0.0`–`v2.7.1`)
- [x] Real-data model bundle `models_bundle/` (`9,720` rows, `80.25%` real: IoT-23 + CTU-13 S10 + real 25-family DGA + heavy wire PCAP, `122` features, Macro F1 `0.9235`, PR-AUC `0.9684`, `production_accuracy_claim: false`)
- [x] Pure-JSON 25-family DGA GBDT (`models_bundle/dga_gbdt.json`, `0.0` sklearn parity) + benign-only Exfiltration `IsolationForest` (`var/reports/exfil_iforest.json`) + Two-Stage Cascade telemetry
- [x] Suricata `eve.json` adapter (`diodeguard/adapters/suricata.py`), cross-sensor correlator (`diodeguard/correlator.py`), audited allowlist & triage feedback (`diodeguard/policy.py`), Tranco + abuse.ch JA3 intel (`diodeguard/intel.py`)
- [x] Streaming 5-tuple flow aggregator (`diodeguard/flow_agg.py`), pure-ACK filtering, live Wi-Fi/Google IPv6 DDoS & 27ms beacon & allowlisted DNS FP fixes, IPv6 bracketing, escalation-only deduplication
- [x] **3 detection profiles:** `standard | balanced_live | public_high_noise` across all 6 detectors, CLI/validation `--profile`, eTLD+1 CDN allowlist, mDNS `.local` & UDP/53 reply guards, baseline warm-up (`baseline_learning`), `triggered_rule`/`why_it_fired`/`suggested_next_step`, composite risk ranking, and reversible **Public Wi-Fi preset**
- [x] Loopback-only FastAPI + SSE server (`api/`) & airy React + Vite + TypeScript SOC (`web/`) with borderless 4-KPI strip, 1-line MITRE strip, zero-filled monochrome curve + alert histogram (zero confetti), **Protocol Mix** donut & **Alerts by Class** bar, 5 incident tabs (`Actionable · Baseline · Muted · Escalated · All`), slide-over drawers, collapsible sidebar, SSE pill, URL sync, 5s Undo toast, keyboard shortcuts, and **Local Storage Paths** (`GET /api/storage`)
- [x] Local-only storage paths (`var/uploads/`, `var/exports/`, SHA-256 live alert log `var/state/alerts_live.jsonl`), one-command launchers (`install.ps1`, `start_soc.ps1`, `start_all.bat`, `stop_all.bat`, `dist/DiodeGuard.exe`), and safe labs (`scripts/lab/loopback_lab.py`, `scripts/lab/wsl_netns_lab.sh`)
- [x] **`v2.6.0`–`v2.7.1` polish & reliability:** strict zero-network core (**46/46** files — moved `urllib.request` to `api/copilot_client.py`), complete release zip data/reports, simplified sidebar (`Live Network` / `Full 6-Class Demo` / `Upload PCAP`), Nmap-style preset pills, `/api/health` startup polling (`scripts/start_soc.py`), `1.0s` SSE + `3.0s` sensor cache, safe `health.json` parsing (`dashboard/logic.py`), live incident-scoped `False Pos`/`Ack`/`Mute` filtering, `fmtDuration` (`3m 60s → 4m`), integer `unique_sources` formatting
- [x] Full verification (**`238 passed`**, `0` frontend build errors, `live_wifi.pcapng` `0` FP, independent virtual net `balanced_live` `1.54%` FPR / `public_high_noise` `0.00%` FPR, `heavy_labeled.pcap` `170 → 85 → 33`, `mawi_2025_slice.pcap` 10k `10 → 5`) and GitHub Release **`v2.7.1`**

### K. Truly Open Follow-Ups (Post-`v2.7.1`)
- [ ] Replace remaining `heavy_wire_corpus` (`1,920` rows: `encrypted_session_anomaly`, `data_exfiltration`) with real labeled modern TLS 1.3 / QUIC malware & enterprise exfiltration PCAPs (then evaluate optional 1D-CNN)
- [ ] Add upstream Zeek/Suricata or horizontal sharding deployment profile for sustained 1 Gbps+ links (single-core raw Python PCAP parsing measures ~`325 pkt/s` on MAWI 2025)
- [ ] Optional enclave auth/RBAC, KMS/HSM signing & automated TLS cert rotation (if exposed beyond loopback)

## v2.7.1 Primary React + FastAPI SOC & Audit Fixes
- [x] Primary FastAPI + SSE loopback SOC (`api/server.py`, `api/state.py`, `api/live_capture.py`) served on `http://127.0.0.1:8000`
- [x] React 19 + TypeScript + Vite + Tailwind + Recharts SOC console (`web/`) with Streamlit (`dashboard/`) retained as fallback
- [x] Multi-sensor correlation (`diodeguard/correlator.py`), offline intel (`diodeguard/intel.py`), policy/allowlist (`diodeguard/policy.py`), and 3 detection profiles (`standard`, `balanced_live`, `public_high_noise`)
- [x] Fixed `requirements.txt` to include `fastapi`, `uvicorn`, `pydantic`, and `python-multipart` for clean installs and CI
- [x] Unified allowlist path to `var/state/allowlist.json` across `api/state.py`, `companion/block_agent.py` (with legacy fallback), `install.ps1`, and `install.sh`
- [x] Added prominent out-of-scope data-diode boundary notice to `companion/README.md`
- [x] Added root `AGENTS.md` and ignored `web/tsconfig.tsbuildinfo` in `.gitignore`
- [x] Aligned exact threat class names (`dga_dns_tunnelling`, `reconnaissance`) and separated JSONL vs raw PCAP throughput in `VIDEO_SCRIPT.md` and `docs/HACKATHRONE_2027_SUBMISSION.md`