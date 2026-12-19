# DiodeGuard
**AI-Based Detection of Cyber Threats in Unidirectional IP Traffic**

DiodeGuard is a read-only, passive network-threat detection prototype for one-way monitoring enclaves. It consumes replayed flow/DNS/TLS metadata, computes incremental features, scores suspicious activity, and emits evidence-backed JSON alerts.

## Architecture contract
- **Read-only ingest:** no probes, handshakes, production callbacks, or mitigation commands.
- **No decryption:** TLS/QUIC analysis uses metadata only.
- **Streaming:** incremental windows and bounded state, not batch-only detection.
- **Measurable performance:** benchmark event/s, represented Mbps, p50/p95 latency, CPU, and memory. No throughput claim is made until measured.

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m diodeguard.cli --input data/demo_flows.jsonl --output alerts.jsonl
streamlit run dashboard/app.py
```

## MVP detectors
- DDoS-like flow-rate and source-diversity spikes
- Repeated-flow C2 beaconing periodicity
- DNS query entropy and length anomalies
- Source fan-out / port-scan-like patterns
- Outbound byte-ratio anomalies
- TLS metadata fingerprint novelty (metadata only)

The starter uses synthetic JSONL replay and transparent heuristics as a working scaffold. Synthetic scores are not validated real-world probabilities.

## Normalized event
```json
{"timestamp":"2026-12-19T10:00:00Z","flow_id":"f-001","src_ip":"198.51.100.10","dst_ip":"203.0.113.8","src_port":52100,"dst_port":443,"protocol":"TCP","bytes_out":1200,"bytes_in":800,"packets":12,"duration_ms":230,"event_type":"flow","tls_fingerprint":"ja4-demo-a"}
```

DNS records use `event_type=dns`, `query_name`, and optional `record_type`. Missing fields stay missing; the system must not infer encrypted payload content.

## Alert schema
```json
{
  "timestamp": "2026-12-19T10:00:05Z",
  "flow_id": "f-001",
  "threat_class": "ddos",
  "confidence": 0.91,
  "severity": "high",
  "evidence_features": {"flows_per_window": 2400, "unique_sources": 1800},
  "model_version": "heuristics-v0.1",
  "explanation": "Observed flow rate and source diversity exceeded the configured baseline."
}
```

Confidence is a detector score, not a calibrated probability until validated against labelled data.

## Feature plan

| Threat | Incremental features | Candidate method |
|---|---|---|
| DDoS | Flow/packet/byte rate per 5s; unique source count; source entropy; protocol and destination concentration | Robust baseline + threshold; Isolation Forest later |
| C2 beaconing | Per source-destination inter-arrival mean, coefficient of variation, repeated count over 5–15m | Periodicity score; sequence model later |
| DGA / DNS tunnel | Query length, character entropy, distinct-label ratio, digit ratio, record-type mix, n-gram score | Entropy baseline; LightGBM with labelled data |
| Encrypted malware metadata | JA3/JA4 novelty, destination prevalence, packet-size/timing summaries when present | Metadata rarity + supervised classifier; never decrypt |
| Port scan | Unique destination ports/hosts per source over 30–60s; fan-out rate | Cardinality thresholds / sketches |
| Exfiltration | Outbound/inbound byte ratio, sustained outbound volume, destination novelty, time-of-day deviation | Robust anomaly score / Isolation Forest |

## Validation
- Split by time and capture/source to limit leakage.
- Report per-class precision, recall, F1, PR-AUC, false alerts/hour, and detection latency.
- Use class weights for rare labelled threats; treat unsupervised scores as triage, not ground truth.
- Calibrate supervised scores on a held-out set (isotonic or Platt scaling).
- Benchmark on the actual demo machine with fixed replay input and publish the measured values.

## Benchmark

Run the local replay benchmark:

```bash
python scripts/benchmark.py --input data/demo_flows.jsonl
```

It reports measured events/s, per-event p50/p95 processing latency, and represented Mbps when capture timestamps span a non-zero duration. Results are specific to the machine and replay corpus; no throughput target is claimed until measured.

## Tests
```bash
pytest -q
```

## Production path
Add passive PCAP/Zeek and NetFlow/IPFIX/sFlow adapters, bounded state expiry and partitioning, validated per-class models, observability/backpressure metrics, and signed/exportable evidence records. An optional analyst copilot may summarize structured alerts; it must never make the core detection decision.

## Disclaimer
Hackathon prototype only. It does not send traffic to monitored systems, block traffic, modify production state, or decrypt payloads.
