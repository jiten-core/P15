# DiodeGuard — Problem Statement Mapping

This document maps the exact problem statement ("AI-Based Detection of Cyber
Threats in Unidirectional IP Traffic") to where each requirement is implemented
in this repository, what evidence backs it, and what remains open. Open items
are tracked in `TODO.md` section I; nothing below claims production accuracy.

## Threats to detect

| # | Threat | Detector | Main features | Evidence |
|---|---|---|---|---|
| a | Volumetric / protocol DDoS (SYN floods, UDP reflection, spoofed sources) | `ddos.rolling_window` (`diodeguard/detectors.py`) | 1s/10s/60s flow/packet/byte rates, unique sources (exact or sketch-estimated), source entropy, protocol mix, SYN ratio, rate change | Demo replay DDoS alerts; detector tests with benign counterexamples |
| b | Botnet C2 beaconing | `c2.beacon_periodicity` | Inter-arrival mean/std/CV, repeat count, regularity, destination-set size, byte consistency | Demo replay C2 alerts; beacon-interval plot in Traffic & Captures |
| c | DGA domains and DNS tunnelling | `dns.entropy_ngram` | Query/label length, character entropy, trigram rarity, unique subdomains, record-type mix, query rate | Demo replay DNS alerts; DNS length/entropy plot |
| d | Malware in encrypted sessions (metadata only) | `tls.metadata_rarity` | JA3-style TLS fingerprint novelty/prevalence, TLS version, destination novelty, packet-size/timing summaries; QUIC long-header version/packet-type/DCID-length fingerprint on UDP/443 | TLS alerts carry `metadata_only: true`, `payload_decrypted: false`; QUIC parsing test asserts no payload is retained (`tests/test_adapters.py`) |
| e | Reconnaissance and port scanning | `recon.scan_fanout` | Unique destination hosts/ports over 10s/60s/300s, fan-out rate, distinct services, failure ratio | Demo replay recon alerts; fan-out plot |
| f | Data exfiltration | `exfil.directional_ratio` | Outbound/inbound byte ratio, sustained outbound volume, large-flow count, destination novelty, link/service baseline z-scores | Demo replay exfiltration alerts; directional-bytes plot |

## Architectural constraints

| # | Constraint | How it is enforced |
|---|---|---|
| a | Read-only ingest, no return path | Every adapter/collector reads local files only. `tests/test_safety.py` scans core modules for forbidden network/control imports and asserts the machine-readable boundary in `diodeguard/safety.py`, also shown in the Benchmark & Safety tab. |
| b | No payload decryption | PCAP/sFlow adapters parse headers and TLS ClientHello / QUIC long-header fields only and discard payload bytes; alerts never contain payload fields. |
| c | Streaming, not batch | `StreamPipeline` processes events incrementally (pull-based iterator, event-time windows, bounded lateness policy) and the dashboard replays step-by-step with live KPI/alert updates. |
| d | Defined throughput target | Measured locally and reported honestly in `README.md` (Benchmark section): repeated-fixture synthetic replay meets ~5,000 events/sec on the named test machine; a high-diversity 20k synthetic corpus measures ~703 events/sec. Neither is a production guarantee — re-measure on target hardware. The dashboard Benchmark tab re-runs the measurement on the loaded input. |
| e | Standardized alert schema | `diodeguard/schema.py` alert contract: `timestamp`, `flow_id`, `threat_class`, `confidence`, `severity`, `evidence_features`, `model_version`, `explanation`, plus TAD provenance fields (`schema_version`, `detector_id`, `source_id`, `deduplication_key`, `confidence_semantics`, `missing_fields`). Dashboard Alerts & Evidence tab shows the full record and exports filtered alerts as JSONL. |

## Ingest: simulated and real networks

The same pipeline consumes simulated fixtures and real passive exports —
closing the gap between demo and enclave deployment is a data problem, not a
code fork:

- Adapters (`diodeguard/adapters/`): JSONL, PCAP/pcapng (Ethernet/raw IP/Linux
  cooked, IPv4/IPv6, TCP/UDP, DNS + TLS ClientHello + QUIC long-header
  metadata), NetFlow v5/v9, IPFIX, sFlow v5, Zeek TSV/JSON (`conn`/`dns`/`ssl`).
- `scripts/validate_data.py` produces a read-only coverage report for real
  local files (parse/missingness/distributions, `--strict` mode) with
  `production_accuracy_claim: false`.
- `SpoolCollector` + worker (`scripts/collect.py`, `scripts/run_worker.py`)
  tail diode-dropped files locally with durable checkpoints; no sockets.

## ML simulation

`AI / ML Lab` tab (and `scripts/simulate_ml.py`): trains a local per-class
model bundle on deterministic synthetic features and scores the loaded
replay's feature snapshots — advisory only, never alters heuristic alerts,
metrics are fixture-only. The same pure-Python bundles can be trained on
labeled real features via `scripts/train_models.py`.

## Dashboard UX

Vercel-style light/dark console (`dashboard/theme.py`): neutral token ramps,
monochrome interactive emphasis, hue reserved for severity/status, SVG +
Material icons (no emoji), 4pt spacing scale, fixed type scale with tabular
numerals, quiet motion with `prefers-reduced-motion` support. Tabs: Monitor,
Alerts & Evidence, Traffic & Captures (Wireshark-style metadata explorer plus
entity/throughput summaries), AI / ML Lab, Benchmark & Safety. The native
data grid follows Streamlit's base theme; token-based tables flip with the
light/dark toggle.

## Known gaps (tracked in TODO.md section I)

- JA4/JA3S-style server correlation (JA3-style client fingerprint exists).
- QUIC short-header flows are plain UDP events (no version available).
- Live spool auto-refresh in the dashboard is manual-refresh today.
- Real-network validation numbers must be measured on target hardware with
  representative traffic before any field claim.
