# DiodeGuard — Product Requirements Document (PRD)

**Status:** Hackathon MVP proposal  
**Version:** 0.1  
**Repository:** [jiten-core/P15](https://github.com/jiten-core/P15)  
**Product:** AI-Based Detection of Cyber Threats in Unidirectional IP Traffic

## 1. Product summary
DiodeGuard is a passive, read-only network threat detection and analyst visibility system for critical-infrastructure monitoring enclaves. It consumes mirrored or diode-delivered packet/flow metadata, incrementally identifies suspicious patterns, and emits evidence-backed alerts in near real time. It never communicates back to production, probes hosts, decrypts TLS/QUIC, or blocks traffic.

## 2. Problem and opportunity
Operators need threat visibility at gateway and peering links while maintaining strict network separation. Conventional active security tools may be unsuitable in a one-way enclave, and encrypted traffic limits payload inspection. DiodeGuard focuses on behavioral and metadata signals that remain observable in passive collection.

## 3. Target users
- SOC / network security analysts investigating alerts from critical infrastructure links.
- Network engineers validating link health, traffic baselines, and suspected abuse.
- Security architects evaluating passive monitoring in segmented or diode-protected environments.

## 4. Goals
1. Demonstrate six target threat categories using passive metadata only.
2. Deliver labeled alerts with confidence, severity, and explainable supporting features.
3. Replay a stream incrementally and show bounded processing latency.
4. Establish a repeatable benchmark with a stated input rate and measured results.
5. Provide a clear dashboard and a memorable evidence-to-alert investigation flow.
6. Keep core detection deterministic/ML-based and independent of an LLM.

## 5. Non-goals and hard boundaries
- No active probes, source queries, TCP handshake completion, or return channel.
- No inline enforcement, blocking, quarantine, or mitigation commands.
- No TLS/QUIC payload decryption, key collection, or content inspection.
- No claim that metadata fingerprints prove malware; they are risk indicators.
- No production-grade SOC integration, enterprise identity, or HA deployment in the hackathon MVP.
- No batch-only detection; replay must be processed as a stream with incremental state.

## 6. MVP user stories
- As an analyst, I can start a replay/live-input session and see incoming events and alerts update continuously.
- As an analyst, I can filter alerts by threat class, severity, time, and confidence.
- As an analyst, I can open an alert and see the features, thresholds/model version, and a plain-language explanation.
- As a reviewer, I can see whether the system is in replay or live mode and know the input source.
- As a technical judge, I can view benchmark throughput, event count, processing latency, and resource notes.
- As an operator, I can export alerts as JSONL for offline review without any outbound control path.

## 7. Threat coverage and MVP detection approach
| Threat class | MVP signals | Initial approach |
|---|---|---|
| Volumetric/protocol DDoS | flow rate, packet/byte rate, source diversity/entropy, protocol mix | rolling-window rules + anomaly score |
| C2 beaconing | repeated source-destination pairs, inter-arrival intervals, interval variation | periodicity features + rule/model score |
| DGA / DNS tunnelling | query length, character entropy, n-gram rarity, query rate, record type | DNS metadata heuristics + classifier-ready features |
| Encrypted malware indicators | TLS/QUIC fingerprints where available, packet-size/timing summaries, destination rarity | metadata anomaly score; never definitive malware verdict |
| Recon / port scanning | distinct destinations/ports per source, fan-out, connection-attempt patterns when visible | sliding-window cardinality and rate thresholds |
| Data exfiltration | directional bytes, outbound/inbound ratio, sustained transfer, destination novelty | baseline deviation + flow-volume score |

## 8. Functional requirements
- **FR-1 Ingest:** accept normalized JSONL flow/event records for MVP; design adapters for PCAP, NetFlow/IPFIX, and sFlow.
- **FR-2 Normalize:** map inputs into a common event format with timestamps, flow identifiers, endpoints, protocol, bytes/packets, and optional DNS/TLS metadata.
- **FR-3 Stream:** process records incrementally; maintain bounded rolling state and evict expired keys.
- **FR-4 Detect:** evaluate configured threat detectors on updates/windows and produce zero or more alerts.
- **FR-5 Score:** assign confidence and severity from detector score, evidence strength, and context; document calibration limits.
- **FR-6 Explain:** attach machine-readable feature evidence and a human-readable rationale.
- **FR-7 Dashboard:** show alert feed, category/severity counts, trend charts, selected-alert evidence, and replay status.
- **FR-8 Export:** emit stable JSONL alerts with model/detector version.
- **FR-9 Benchmark:** report input records, elapsed time, events/sec, represented Mbps when source sizes are known, and latency statistics.
- **FR-10 Safety:** enforce one-way architecture in documentation and deployment; detector/dashboard must not include production control features.

## 9. Non-functional requirements
- **Streaming:** event-by-event or micro-batch processing, not offline-only scoring.
- **Bounded memory:** rolling windows, TTL eviction, capped per-key history, and observable dropped/evicted state.
- **Latency:** MVP target p95 processing latency below 1 second on the defined replay benchmark; report actual rather than claiming untested performance.
- **Throughput:** define a benchmark target (initial goal: 5,000 normalized events/sec on a documented developer machine) and measure it. This is a prototype target, not a deployment guarantee.
- **Explainability:** every alert contains evidence fields and detector version.
- **Resilience:** malformed records are logged/skipped; backpressure and input gaps are surfaced.
- **Privacy:** avoid storing payloads or unnecessary personal data; use synthetic/demo data by default.
- **Usability:** dashboard makes mode, source, timestamp range, and alert confidence clear.

## 10. Demo acceptance criteria
- Synthetic replay produces alerts for at least DDoS-like burst, scan/fan-out, periodic beaconing, suspicious DNS, TLS metadata anomaly, and exfiltration-like asymmetry.
- Dashboard visibly updates as replay progresses and supports alert selection.
- Each displayed alert includes timestamp, flow/event ID, threat class, confidence, severity, evidence, detector version, and explanation.
- Replay and benchmark results are repeatable from repository instructions.
- Demo explicitly states synthetic replay and that confidence is a risk score, not proof of compromise.
- No probe, handshake, decrypt, or mitigation action occurs.

## 11. Success metrics
- Threat-class coverage: 6/6 demo categories represented.
- Alert completeness: 100% of alerts include required schema fields.
- Streaming behavior: incremental replay and measurable p50/p95 latency.
- Reproducibility: clean install + test + demo commands documented.
- Analyst value: selected alert evidence is understandable without an LLM.
- Performance: measured events/sec and environment included in demo/readme.

## 12. MVP scope and roadmap
**Hackathon MVP:** normalized JSONL stream, bounded feature state, transparent detectors, alert schema, Streamlit dashboard, synthetic dataset, tests, benchmark script, architecture/limitations docs.

**Next increment:** PCAP metadata adapter using a packet parser; flow export adapters; baseline learning per link/service; model training pipeline (LightGBM/Isolation Forest where suitable); confidence calibration on labeled validation data; richer DNS/TLS feature extraction; replay controls and alert timeline.

**Deployment increment:** queue/broker integration, schema versioning, metrics/health endpoints, signed model artifacts, configuration management, retention controls, performance testing on representative sanitized traffic, and security review.

## 13. Risks and product mitigations
- **False positives from benign periodic traffic:** baseline by service/host role, evidence thresholds, suppression/aggregation, analyst feedback.
- **Metadata ambiguity:** label findings as suspicious indicators, not confirmed malware; include missing-data indicators.
- **Dataset realism:** clearly separate synthetic demo from evaluation; add benign and varied validation traffic.
- **Resource growth:** enforce state caps/TTL, expose eviction counters, and load test.
- **Overclaiming performance/accuracy:** publish test environment and measured values; avoid unverified claims.

## 14. Definitions
- **Unidirectional monitoring:** telemetry enters the enclave; no response/control path leaves it.
- **Flow metadata:** transport/network header-derived or exporter-derived statistics, not application payload.
- **Confidence:** calibrated likelihood/risk estimate only when calibration data supports it; otherwise a detector score normalized for UI and labeled accordingly.
- **Evidence features:** observable values or window statistics that contributed to an alert.
