# DiodeGuard — Problem Statement Mapping

This document maps the exact problem statement (*"AI-Based Detection of Cyber Threats in Unidirectional IP Traffic"*) to where each requirement is implemented, what measured local evidence backs it, and what remains open. Nothing below claims production accuracy.

## Threats to detect

| # | Threat | Detector | Main features | Evidence |
|---|---|---|---|---|
| a | Volumetric / protocol DDoS (SYN floods, UDP reflection/amplification, spoofed sources) | `ddos.rolling_window` (`diodeguard/detectors.py`) | 1s/10s/60s flow/packet/byte rates, unique sources (exact or `LinearCountingSketch`), source entropy, protocol mix, SYN ratio, UDP reflector ports (`53,123,161,389,1900,11211`), rate change vs baseline | Real IoT-23 + CTU-13 S10 bundle F1 **`0.992`**; live Wi-Fi & single-source HTTPS FP guards (`tests/test_noise_reduction.py`) |
| b | Botnet C2 beaconing | `c2.beacon_periodicity` | Inter-arrival mean/std/CV (`>= 0.25s` min gap, pure-ACK filtered), repeat count, regularity, destination-set size, byte consistency | Real IoT-23 bundle F1 **`0.916`**; loopback lab beacon detected live |
| c | DGA domains and DNS tunnelling | `dns.entropy_ngram` + `models_bundle/dga_gbdt.json` | Query/label length, character entropy, trigram rarity, Tranco Top-100k bigram perplexity & Top-5k allowlist, record-type mix, query rate; 12-feature pure-JSON GBDT | Real 25-family DGA (`real-dga-674k`) bundle F1 **`0.992`**; GBDT seen F1 **`0.846`**, LOFO unseen F1 **`0.534`** (`FPR <= 1%`) |
| d | Malware in encrypted sessions (metadata only) | `tls.metadata_rarity` + `diodeguard/intel.py` | **JA3 + JA4 + JA3S** server correlation, **97 real abuse.ch SSLBL malware JA3 hashes**, SNI, **QUIC long-header & short-header** identification, packet-size/timing summaries | `metadata_only: true`, `payload_decrypted: false` enforced across tests; heavy wire corpus leak-free F1 **`0.650`** |
| e | Reconnaissance and port scanning | `recon.scan_fanout` | Unique destination hosts/ports over 10s/60s/300s (pure-ACK filtered), fan-out rate, distinct services, failure ratio | Real IoT-23 bundle F1 **`0.992`**; loopback lab 35-port scan detected live |
| f | Data exfiltration | `exfil.directional_ratio` + `exfil_iforest.json` | Outbound/inbound byte ratio, sustained outbound volume, large-flow count, destination novelty, online Welford link/service z-scores, benign-only calibrated `IsolationForest` | Heavy wire corpus F1 **`1.000`**; calibrated IF F1 **`0.923` / PR-AUC `0.983`** |

## Architectural constraints

| # | Constraint | How it is enforced |
|---|---|---|
| a | Read-only ingest, no return path | All adapters, collectors, and workers read local files only. `tests/test_safety.py` AST-scans `diodeguard/` forbidding `socket`, `requests`, `httpx`, `subprocess`, `cryptography`, and control terms. The FastAPI console (`api/`) lives outside `diodeguard/` and binds strictly to **`127.0.0.1`**. |
| b | No payload decryption | `PCAPAdapter`/`SFlowAdapter` parse headers, DNS questions, TLS ClientHello/ServerHello (`JA3`/`JA4`/`JA3S`/`SNI`), and QUIC long/short headers only; payload bytes are discarded immediately. Zero payload columns anywhere in the UI or API (`payload_bytes_stored: 0`). |
| c | Streaming, not batch | `StreamPipeline` processes incrementally with pull-based backpressure, event-time windows, bounded lateness, TTL eviction, Two-Stage Cascade telemetry, and live SSE streaming (`GET /api/stream`) into the React SOC console (`web/`). |
| d | Defined throughput target | Measured locally on named hardware: **~5,025 ev/s** pre-parsed JSONL (`p95 = 0.41 ms`), **~2,785 pkt/s** real Wi-Fi `.pcapng`, and **325.35 pkt/s** single-core raw Python PCAP replay (`p95 = 4.40 ms`, `56.8 MB` RAM) on a **`1.063s` slice of a `~926 Mbps` MAWI 2025 ISP link**. See [HIGH_SPEED_INGEST.md](HIGH_SPEED_INGEST.md) for 1 Gbps+ sharding. |
| e | Standardized alert schema + chain of custody | `diodeguard/schema.py` emits required + TAD provenance fields, `mitre_attack`, `repeat_count`, and SHA-256 `prev_hash` chaining (`verify_alert_chain`). Cross-sensor consensus merges Suricata `eve.json` (`DG+S` / `DG+Z+S`). Offline advisory mitigation packs (`nftables`, `iptables`, `Suricata`, `WinFW`) are strictly `advisory_only: true, executed: false`. |

## Ingest: simulated and real networks

- **Adapters (`diodeguard/adapters/`):** JSONL, PCAP/pcapng (including Windows Npcap `DLT_NULL` loopback, JA3/JA4/JA3S, QUIC long & short headers), NetFlow v5/v9, IPFIX, sFlow v5, Zeek TSV/JSON (`conn`/`dns`/`ssl`), and **Suricata `eve.json`** (correlated via `diodeguard/correlator.py`).
- **Noise reduction (`diodeguard/flow_agg.py`, `alerts.py`, `detectors.py`, `policy.py`):** streaming 5-tuple aggregator, pure-ACK filtering, single-source HTTPS DDoS suppression, millisecond beacon guard, Tranco allowlist guard, repeat-count + escalation-only deduplication, and audited reversible `var/state/allowlist.json`.
- **Real-data validation:** `scripts/validate_data.py --strict --profile balanced_live|public_high_noise` verified on `heavy_labeled.pcap` (`170 → 85 → 33`), `live_wifi.pcapng` (`0` FP), live shared Wi-Fi (`89 → 0` actionable), `loopback_lab.pcapng`, and `mawi_2025_slice.pcap` (147,778 real ISP packets; first 10k `10 → 5` under `public_high_noise`).

## Dashboards & UX

- **Primary console — React + Vite + TypeScript + FastAPI SSE (`web/` + `api/`, `http://127.0.0.1:8000`):** Vercel/Linear Dark & Light SOC with quiet Sensor Health Strip, Datadog-style stacked alert-count bars over monochrome rate curve, Grouped Incidents Consensus (`×count`, duration, `DG`/`DG+S`), **Structured Alert Schema View** (`Structured Fields` ↔ `Full Alert JSON` + **Admin Visibility** legend), reversible Allowlist drawer, Wireshark-grade Traffic Explorer (`Flows ↔ Packets`, autocomplete + syntax validation, clickable Protocol Hierarchy, Conversations, `Follow Flow`), **AI / ML Lab**, **Benchmark & Safety** (including **Local On-Disk Storage Paths** table).
- **Fallback console — Streamlit (`dashboard/app.py`):** preserved with light/dark theme toggle and local spool auto-refresh polling (`2/5/10s`).

## Remaining known gaps (tracked honestly)

- Real-world throughput on raw single-core Python PCAP parsing is `~325 pkt/s` on MAWI 2025 (1 Gbps+ sustained links require horizontal sharding or upstream Zeek/Suricata metadata extraction).
- No dashboard login/RBAC (console is intentionally loopback-only `127.0.0.1`).
- Static shared-secret HMAC signing and optional loopback health bearer token/TLS; no automated KMS/HSM or cert rotation.
- Encrypted malware (`encrypted_session_anomaly`) still uses `heavy_wire_corpus` rows pending real labeled modern TLS 1.3/QUIC malware PCAPs (no 1D-CNN shipped without real labeled encrypted PCAPs).
- Site-specific calibration and validation on target enclave traffic are required before operational accuracy claims (`production_accuracy_claim: false`).
