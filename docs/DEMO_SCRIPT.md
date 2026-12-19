# Three-minute Golden Path

1. **0:00–0:25 — Establish the constraint.** Show the one-way architecture diagram and state: read-only metadata in, alerts out; no probing, blocking, return path, or decryption.
2. **0:25–0:55 — Start replay.** Run the JSONL replay and open the dashboard. Explain that records are synthetic and the stream is processed incrementally.
3. **0:55–1:25 — DDoS / fan-out.** Show the high-volume and broad-source/fan-out evidence. Open one alert and point to the exact counters and time window.
4. **1:25–1:55 — DNS anomaly.** Show the long, high-entropy DNS name and its metadata-only evidence.
5. **1:55–2:25 — Exfiltration + encrypted metadata.** Show outbound/inbound ratio evidence and the TLS fingerprint novelty field, explicitly noting that no payload was decrypted.
6. **2:25–3:00 — Reliability reveal.** Show schema-compliant JSONL alerts, tests, and the benchmark command/report template. Finish with the key point: the monitoring enclave produces explainable intelligence without any route back into the protected network.

## Demo reliability
Pre-generate and commit the deterministic synthetic replay file. Run the local replay and dashboard; do not depend on external APIs or live traffic. Clearly label the traffic as synthetic. Never fake benchmark numbers, detection accuracy, or production integrations.
