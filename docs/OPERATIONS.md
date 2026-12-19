# DiodeGuard Operations and Deployment Boundary

This document describes how to run DiodeGuard's local production increment safely. It complements `docs/TAD.md`, `docs/ARCHITECTURE.md`, and `docs/SECURITY_REVIEW.md`.

## 1. Deployment boundary

- All ingest is **local read-only file access**: replay files, passive exports, or files dropped into a local spool directory. DiodeGuard does not open outbound connections, send probes, perform handshakes, decrypt payloads, block traffic, or invoke enforcement actions.
- In a real enclave, sensors/exporters deliver metadata across a one-way transfer or data diode into an enclave-owned spool directory. The dashboard, health endpoint, and optional copilot stay inside the enclave or an explicitly reviewed approved path.
- Alerts, logs, checkpoints, queue files, and signatures are local files. Review file-system permissions so only the DiodeGuard service account and authorized analysts can read alert/evidence data or write state/spool files.
- The only network-listening component is `scripts/health_server.py`, which **refuses non-loopback hosts** and serves read-only `GET`/`HEAD` `/health` and `/metrics`. It is unauthenticated and intended for local monitoring agents only; do not expose it on a LAN or proxy it to untrusted networks.
- The optional analyst copilot (`diodeguard/copilot.py`) is disabled by default and excluded from the detection path. Core detection, collector, worker, retention, signing, and health modules never depend on it.

## 2. Runtime configuration

Configuration is a JSON object validated by `RuntimeConfig` in `diodeguard/config.py`. Any field can be overridden with an environment variable `DIODEGUARD_<FIELD_NAME_UPPER>`, for example `DIODEGUARD_SPOOL_DIR`, `DIODEGUARD_ALERTS_PATH`, `DIODEGUARD_BASELINE_ENABLED=true`, `DIODEGUARD_RETENTION_MAX_ALERTS=50000`. Optional paths may be cleared with an empty string, `none`, or `null`. Invalid types, out-of-range limits, or empty required strings raise a clear error at startup.

Start from `docs/runtime_config.example.json`:

```json
{
  "version": 1,
  "source_id": "enclave-spool",
  "spool_dir": "var/spool",
  "collector_checkpoint_path": "var/state/collector_checkpoint.json",
  "queue_path": null,
  "alerts_path": "var/alerts.jsonl",
  "checkpoint_path": "var/state/pipeline_checkpoint.json",
  "health_state_path": "var/state/health.json",
  "poll_seconds": 1.0,
  "baseline_enabled": true,
  "sketch_threshold": 512,
  "sketch_bits": 16384,
  "retention_max_file_bytes": 52428800,
  "retention_max_alerts": 100000,
  "retention_max_age_days": 14,
  "retention_max_backups": 3
}
```

Key fields:

| Field | Default | Purpose |
|---|---|---|
| `source_id` | `jsonl-replay` | Label attached to alerts/collector streams. |
| `spool_dir` | `null` | Local read-only spool directory for `WorkerRuntime`. Worker requires `spool_dir` or `queue_path`. |
| `collector_checkpoint_path` | `null` | Atomic collector progress file; defaults to `.diodeguard-collector-checkpoint.json` inside the spool when null. |
| `queue_path` | `null` | Durable queue JSONL path; a `.state.json` sidecar is created next to it. |
| `queue_max_items` / `queue_max_bytes` | `10000` / 64 MiB | Bounded queue capacity; overflow increments drops and degrades health. |
| `queue_batch_size` | `1000` | Maximum records consumed into the pipeline per worker cycle. |
| `alerts_path` | `alerts.jsonl` | Append-only JSONL alert output. |
| `checkpoint_path` | `null` | Pipeline checkpoint path; if present at worker start, pipeline state is restored. |
| `health_state_path` | `null` | Atomic health snapshot path written by worker for the loopback health server. |
| `poll_seconds` | `1.0` | Idle sleep between worker cycles/queue refresh. |
| `max_events`, `max_keys`, `max_fanout`, `max_buffer` | `5000`, `4096`, `512`, `10000` | Bounded state ceilings. |
| `suppression_seconds`, `max_lateness_seconds`, `ttl_seconds` | `15`, `300`, `1800` | Deduplication, lateness allowance, and state TTL. |
| `baseline_enabled` | `false` | Enable online link/service Welford baselines in pipeline features. |
| `sketch_threshold`, `sketch_bits` | `512`, `16384` | Exact-to-sketch switchover and `LinearCountingSketch` size (`sketch_bits >= 64`). |
| `retention_*` | disabled / 3 backups | Alert retention by serialized bytes, count, and age with numbered backups. |
| `log_level` | `INFO` | Reserved configuration field. |

Relative paths resolve against the process working directory. Create parent directories for spool/state/output before starting (the worker and helper modules also create parent directories for their own outputs).

## 3. Collector

Process files already present in a spool directory once, then exit:

```bash
python scripts/collect.py --spool-dir var/spool \
  --checkpoint var/state/collector_checkpoint.json \
  --output var/alerts.jsonl --once
```

Poll the spool locally (no sockets):

```bash
python scripts/collect.py --spool-dir var/spool \
  --checkpoint var/state/collector_checkpoint.json \
  --output var/alerts.jsonl --poll-seconds 2 --max-cycles 10
```

Behavior notes:
- Supported patterns: `*.jsonl`, `*.ndjson`, `*.pcap`, `*.cap`, `*.nf`, `*.netflow`, `*.nfv5`, `*.nfv9`, `*.nfv10`, `*.ipfix`, `*.sflow`, `*.sf`. Hidden files and temp suffixes (`.tmp`, `.part`, `.swp`, `.lock`) are ignored.
- JSONL files are tailed by byte offset. An incomplete trailing line without a newline is left for the next cycle. Malformed lines increment parse errors and are skipped safely.
- Binary files are parsed through the passive adapter factory and recorded with size and SHA-256; unchanged completed files are skipped. If a file grows or changes, it is processed again.
- Input files are never modified or deleted.
- File progress is saved atomically (`.tmp` + replace) after processing; an interrupted checkpoint write does not corrupt the previous checkpoint.
- For sFlow inputs, pass `--sflow-base-epoch <epoch>` (the collector CLI supports it) because sFlow has no wall-clock timestamp.

## 4. Worker runtime

Run the config-driven worker for a bounded number of cycles:

```bash
python scripts/run_worker.py --config docs/runtime_config.example.json --cycles 3
```

Run continuously (sleeps `poll_seconds` only when a cycle produces no alerts, avoiding a busy loop):

```bash
python scripts/run_worker.py --config docs/runtime_config.example.json --forever
```

CLI overrides: `--spool-dir`, `--queue-path`, `--output`, `--checkpoint`, `--collector-checkpoint`, `--health-state`, `--poll-seconds`. A worker requires `spool_dir` or `queue_path`. If `checkpoint_path` exists at startup, the worker restores pipeline state before processing; otherwise it builds a fresh pipeline from config.

Each cycle:
1. Collects pending spool events (if configured) into the pipeline.
2. Drains up to `queue_batch_size` durable queue events (if configured) into the pipeline.
3. Appends emitted alerts to `alerts_path` via `JSONLAlertSink`.
4. Applies retention if any retention limit is configured.
5. Saves the pipeline checkpoint atomically (if configured), including stream state for collector and queue.
6. Builds a read-only health snapshot and writes `health_state_path` atomically (if configured).
7. Prints one JSON summary line with `cycle`, `alerts_written`, `processed_events`, `degraded`, `health_status`, and `checkpoint`.

### 4.1 Durable local queue

Use `DurableLocalQueue` from Python for producers that want durable bounded local buffering:

```python
from diodeguard.queue import DurableLocalQueue, drain_broker_into_pipeline
from diodeguard.config import RuntimeConfig

queue = DurableLocalQueue("var/queue.jsonl", max_items=10000, max_bytes=64 * 1024 * 1024)
if not queue.publish({"timestamp": "2026-12-19T10:00:00Z", "flow_id": "f-1", "src_ip": "198.51.100.1", "dst_ip": "203.0.113.2", "protocol": "TCP"}):
    print("queue full/drop", queue.stats())
```

The queue tracks `enqueued`, `consumed`, `dropped`, `malformed`, `depth`, pending bytes, and recovery counters in the state sidecar. It recovers complete records appended externally, truncates an incomplete trailing record before publishing, and reloads shared state in `_refresh()`. `InMemoryBroker` implements the same `Broker` interface for tests/embedded use. `drain_broker_into_pipeline(queue, pipeline, limit=N)` yields alerts.

### 4.2 Checkpoint and resume

CLI replay with checkpoint save and resume:

```bash
python -m diodeguard.cli --input data/demo_flows.jsonl --output var/alerts.jsonl --checkpoint-out var/state/replay_checkpoint.json
python -m diodeguard.cli --input data/demo_flows.jsonl --output var/alerts.jsonl --checkpoint-in var/state/replay_checkpoint.json
```

- Resuming appends alerts to `--output`.
- `--checkpoint-in` cannot be combined with `--config`; the checkpoint embeds pipeline/feature config.
- Checkpoints include feature windows, deduplicator, metrics, bounded buffer, optional baseline, last event/features, stream offset, and stream state.
- Checkpoints contain recent metadata/features and should be protected like alert evidence. Restore from a previous known-good checkpoint file if the newest one is damaged; writes are atomic so partial JSON should not occur unless storage itself corrupted the file.

## 5. Retention and rotation

```bash
python scripts/retention.py --alerts var/alerts.jsonl \
  --max-file-bytes 52428800 --max-alerts 100000 --max-age-days 14 --max-backups 3
```

- Age filtering uses each alert's `timestamp`; alerts with missing/unparseable timestamps are kept rather than guessed.
- Count and byte limits drop the oldest retained lines first.
- Malformed/blank lines are counted and removed.
- When anything is removed, the active file is rotated to a numbered backup (`alerts.jsonl.1` newest up to `max_backups`) and rewritten atomically. With `max_backups=0`, no backup is kept.
- Backups prevent unlimited growth only up to `max_backups`; monitor disk usage and adjust limits for your retention policy. The worker runs retention automatically when limits are configured.

## 6. Signing and verification

```bash
# Generate a 256-bit hex key file (keep it private, restrict ACLs)
python scripts/sign_artifact.py keygen --output var/keys/diodeguard.key

# Sign an alert stream, checkpoint, or model artifact
python scripts/sign_artifact.py sign --path var/alerts.jsonl --key-file var/keys/diodeguard.key --key-id prod-key-1

# Verify (non-zero exit on mismatch)
python scripts/sign_artifact.py verify --path var/alerts.jsonl --key-file var/keys/diodeguard.key
```

Alternatively set `DIODEGUARD_SIGNING_KEY` or pass `--key`. A detached `<artifact>.sig.json` manifest records artifact name, size, SHA-256, algorithm (`hmac-sha256`), signed timestamp, key fingerprint, and HMAC over the canonical manifest fields. Verification checks version, algorithm, artifact name, size, digest, and HMAC with constant-time comparison. If the artifact changes after signing (including rotation), re-sign it. HMAC is symmetric integrity/authenticity between holders of the shared key, not public-key identity attestation.

## 7. Health and metrics

Worker writes `health_state_path`; the loopback endpoint serves it read-only:

```bash
python scripts/health_server.py --state var/state/health.json --host 127.0.0.1 --port 8787
# or inspect a checkpoint directly:
python scripts/health_server.py --checkpoint var/state/pipeline_checkpoint.json
```

Endpoints:
- `GET /health` / `HEAD /health` → health snapshot JSON (`service`, `status` `ok`/`degraded`, `degraded`, `degraded_reasons`, `timestamp`, `uptime_seconds`, `source_id`, `persisted`, `pipeline`, `queue`, `collector`, `extra`).
- `GET /metrics` / `HEAD /metrics` → reduced `{service, timestamp, status, pipeline, queue, collector}` JSON.
- Other methods → `405` with `Allow: GET, HEAD`; request bodies are drained only up to 1 MiB or the connection closes.
- Unknown paths → `404`; unavailable/corrupt state → `503` with degraded error JSON.
- Responses include `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
- Only `127.0.0.1`, `localhost`, and `::1` are accepted; any other `--host` exits with an error. The endpoint is read-only and unauthenticated: restrict to localhost monitoring.

Health is `degraded` when pipeline metrics report degraded/malformed errors, queue stats report drops, or collector state includes errors. Treat `degraded` plus `degraded_reasons` as a monitoring alert.

## 8. Model training, bundle, and artifacts

```bash
# Export feature records (no raw payloads; missing values stay null)
python -m diodeguard.models.export --input data/demo_flows.jsonl --output var/features.jsonl

# Per-class bundle with synthetic fixture (clearly not production accuracy)
python scripts/train_models.py --output-dir var/models_bundle --synthetic-samples-per-class 120 --epochs 400

# Sign the manifest and evaluation report for provenance
python scripts/sign_artifact.py sign --path var/models_bundle/bundle.json --key-file var/keys/diodeguard.key
python scripts/sign_artifact.py sign --path var/models_bundle/evaluation_report.json --key-file var/keys/diodeguard.key
```

`scikit-learn`/`lightgbm` are optional and not in `requirements.txt`; install them only if you intend to train those model types. Inference for logistic, exported Isolation Forest, and exported LightGBM trees is pure Python. Training on synthetic fixtures is for code-path validation; production models require representative labeled traffic with time/site-separated validation and honest evaluation reporting.

## 9. Benchmarks and smoke checks

```bash
python -m pytest -q
python -m diodeguard.cli --input data/demo_flows.jsonl --output var/demo_alerts.jsonl
python scripts/benchmark.py --input data/demo_flows.jsonl --repeat 156 --output var/benchmark_sustained.json
python scripts/benchmark.py --synthetic-events 20000 --skip-memory-pass --output var/benchmark_synthetic.json
python scripts/stress_benchmark.py --events 20000 --buffer-capacity 64 --max-events 512 --max-keys 256 --output var/stress.json
python scripts/example_operations.py --output-dir var/ops_demo
```

Measured benchmark numbers are local synthetic results only; rerun on the target host and representative traffic before capacity planning.

## 10. Suggested local directory layout

```text
var/
  spool/                 # one-way input landing (read-only to DiodeGuard service)
  state/
    collector_checkpoint.json
    pipeline_checkpoint.json
    health.json
  queue.jsonl            # optional durable queue
  queue.jsonl.state.json
  alerts.jsonl
  alerts.jsonl.1 .. N
  models_bundle/
  keys/                  # restricted permissions
```

Run the worker under a dedicated least-privilege account with read-only access to input spool files, write access only to its own state/output/queue paths, and restricted read access to signing keys.

## 11. Troubleshooting

| Symptom | Likely cause | Action |
|---|---|---|
| Worker exits configuring error | Neither `spool_dir` nor `queue_path` set, or config validation failed | Check config JSON/types and `DIODEGUARD_*` overrides. |
| Health `degraded` | Malformed/parse errors, late drops, buffer overflow, queue drops, or collector errors | Inspect `degraded_reasons`, `pipeline.error_samples`, collector `last_error`, queue `dropped`, and retention/disk state. |
| Collector skips a binary file | Unsupported extension/magic or unresolved template | Rename with a supported suffix or use explicit adapter/CLI; verify the export format. |
| Collector keeps re-reading a changed file | Completed file's size/hash changed | Expected for appended/replaced captures; retain completed originals unchanged or move them outside the spool. |
| Checkpoint load fails | Corrupt/unsupported version or wrong path | Restore previous known-good checkpoint; files are written atomically via temp+replace. |
| Signature verify fails | Artifact changed, wrong key, wrong signature path, or malformed manifest | Ensure key matches `key_id`/source and re-sign after legitimate rotation; inspect the JSON error reason. |
| Health server returns 503 | State file missing/corrupt or checkpoint unreadable | Verify worker wrote health state or point to a valid checkpoint; check logs. |

## 12. Out of scope

Distributed brokers, authentication/RBAC for dashboard or health endpoint, TLS termination, automated key rotation/KMS, multi-node failover, direct sensor streaming protocols, pcapng, full vendor IE dictionaries, and production model validation against real labeled traffic are deployment-specific follow-ups. None of these omissions change the passive/read-only boundary: do not add outbound probing, blocking, decryption, or return-channel behavior.
