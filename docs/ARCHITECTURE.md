# Architecture and engineering notes

## One-way trust boundary
All adapters are passive collectors or replay readers. The normalized event interface is intentionally unidirectional: source -> parser -> bounded feature state -> detector -> alert sink. There is no network client, response path, probe generator, inline enforcement hook, or payload decryption component.

## Streaming state
The prototype uses capped deques for recent events and per-pair inter-arrival timestamps. Production deployments should use explicit event-time windows, TTL expiry, keyed partitioning, and bounded cardinality sketches (for example HyperLogLog) for high-cardinality source/host/port counts. Late events should be accepted within a documented watermark or counted as late; the dashboard should show dropped/late counts.

## Throughput and latency benchmark
Run replay at controlled rates (for example 1k, 5k, and 10k events/s) on the target machine. Measure events/s, metadata Mbps represented, p50/p95 ingest-to-alert latency, CPU, RSS, queue depth, and dropped events. Use repeated runs and publish machine specifications and exact replay corpus. Do not claim a target until measured.

## Model maturity
Start with transparent heuristics as a baseline. Train LightGBM for labelled DNS and flow-feature data; use Isolation Forest for novelty triage; use periodicity statistics for beaconing. Calibrate supervised classifiers on held-out data. Evaluate false positives/hour and per-class precision/recall. A model score is not a probability without calibration.

## Alert evidence
Every alert includes the feature values that triggered it, model version, and a plain-language explanation. Evidence must be reproducible from retained metadata and configuration.
