# DiodeGuard — Architectural Constraint Compliance

This one-page audit maps every requirement from the Problem Statement (*"AI-Based Detection of Cyber Threats in Unidirectional IP Traffic"*) directly to code and automated test evidence.

| Constraint | How DiodeGuard Enforces It | Automated Evidence |
|---|---|---|
| **(a) Read-only ingest, no return path** | All adapters, collectors, and workers read local files only. Zero sockets, probes, handshakes, or inline blocking inside `diodeguard/`. Sidecar capture (`scripts/capture_spool.py`) runs outside core. | [safety.py](file:///d:/P15/diodeguard/safety.py), [test_safety.py](file:///d:/P15/tests/test_safety.py) (AST scan forbidding `socket`, `requests`, `httpx`, `subprocess`, `cryptography`, etc.) |
| **(b) No payload decryption** | `PCAPAdapter` & `SFlowAdapter` parse headers, DNS questions, TLS ClientHello/ServerHello (JA3/JA4/JA3S/SNI), and QUIC long/short headers only. Payload bytes are discarded. | `metadata_only: True`, `payload_decrypted: False` asserted in [test_adapters.py](file:///d:/P15/tests/test_adapters.py), [test_detectors.py](file:///d:/P15/tests/test_detectors.py), [test_schema.py](file:///d:/P15/tests/test_schema.py) |
| **(c) Streaming, not batch** | `StreamPipeline` processes events incrementally with pull-based backpressure, event-time windows, bounded lateness (`max_lateness_seconds`), TTL eviction, and `LinearCountingSketch`/`CountMinSketch`. | [pipeline.py](file:///d:/P15/diodeguard/pipeline.py), [features.py](file:///d:/P15/diodeguard/features.py), `scripts/soak_test.py` (`continuity_ok: true`, peak RAM `5.4 MB`) |
| **(d) Defined throughput target** | Measured honestly end-to-end on named hardware: **~5.0k events/s** sustained repeated synthetic JSONL, **~2.7k pkts/s** real Wi-Fi `.pcapng` (`p95 = 0.66 ms`), **~2.2k pkts/s** 12k-packet wire `.pcap` (`p95 = 0.75 ms`), **~820 flows/s** real 23k IoT-23 out-of-order Zeek (`p95 = 2.98 ms`). | [benchmark.py](file:///d:/P15/diodeguard/benchmark.py), `scripts/benchmark.py`, Benchmark & Safety tab |
| **(e) Standardized alert schema + forensics** | Emits `timestamp`, `flow_id`, `threat_class`, `confidence`, `severity`, `evidence_features`, `model_version`, `explanation`, `mitre_attack`, `prev_hash` (SHA-256 chain), `deduplication_key`, `confidence_semantics`, and `missing_fields`. | [schema.py](file:///d:/P15/diodeguard/schema.py), [alerts.py](file:///d:/P15/diodeguard/alerts.py) (`verify_alert_chain`), [test_schema.py](file:///d:/P15/tests/test_schema.py) golden regression |

### Threat Coverage (a–f)
- **(a) Volumetric / Protocol DDoS:** `ddos.rolling_window` — SYN floods, spoofed-source entropy, **and UDP reflection/amplification** (`53, 123, 161, 389, 1900, 11211`).
- **(b) Botnet C2 Beaconing:** `c2.beacon_periodicity` — inter-arrival mean/std/CV, repeat count, destination-set size, byte consistency.
- **(c) DGA & DNS Tunnelling:** `dns.entropy_ngram` — entropy, trigram rarity, label length, record-type mix (`TXT`/etc.).
- **(d) Malware in Encrypted Sessions:** `tls.metadata_rarity` — **JA3 + JA4 + JA3S** server correlation, **QUIC long & short headers**, packet-size/timing summaries.
- **(e) Reconnaissance / Port Scanning:** `recon.scan_fanout` — host/port fan-out over 10s/60s/300s, distinct services.
- **(f) Data Exfiltration:** `exfil.directional_ratio` — outbound/inbound ratio, sustained volume, causal `LinkServiceBaseline` z-scores.
