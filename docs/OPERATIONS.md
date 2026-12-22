# DiodeGuard Operations and Deployment Boundary

This document describes how to run DiodeGuard's local production increment safely. It complements `docs/TAD.md`, `docs/ARCHITECTURE.md`, and `docs/SECURITY_REVIEW.md`.

## 1. Deployment boundary & one-command launchers

- **One-command launchers (Windows / POSIX):**
  - `.\install.ps1` (`./install.sh`) — sets up environment & checks optional capture tools (`dumpcap`/`tshark`).
  - `.\start_soc.ps1` (or double-click `start_all.bat` / `dist\DiodeGuard.exe`) — launches the **React + FastAPI Passive SOC** at `http://127.0.0.1:8000` (pass `-Ui streamlit` for the Streamlit fallback). Optional sidecar `scripts/capture_spool.py` drops rotating `.pcapng` files into `var/spool/` outside `diodeguard/`.
  - `.\stop_all.bat` — stops background capture/server processes on Windows.
- **All data stays local under the repository folder** (`GET /api/storage`, zero OS temp staging, zero cloud): `var/state/feedback.jsonl`, `var/state/allowlist.json`, `var/state/alerts_live.jsonl` (SHA-256 hash-chained), `var/uploads/`, `var/spool/`, `var/corpus/`, `var/datasets/`, `var/reports/`, `var/exports/`, and `models_bundle/`.
- All ingest is **local read-only file access**: replay files, passive exports, or files dropped into a local spool directory. DiodeGuard does not open outbound connections, send probes, perform handshakes, decrypt payloads, block traffic, or invoke enforcement actions.
- In a real enclave, sensors/exporters deliver metadata across a one-way transfer or data diode into an enclave-owned spool directory. The dashboard, API (`127.0.0.1:8000`), health endpoint (`127.0.0.1:8787`), and optional copilot stay inside the enclave or an explicitly reviewed approved path.
- Alerts, logs, checkpoints, queue files, and signatures are local files. Review file-system permissions so only the DiodeGuard service account and authorized analysts can read alert/evidence data or write state/spool files.
- Network-listening components are strictly loopback-only (`127.0.0.1`/`localhost`/`::1`): `api/server.py` (primary React SOC + SSE console) and `scripts/health_server.py` (read-only `GET`/`HEAD` `/health` and `/metrics` with optional shared bearer token `--token`/`--token-file`/`DIODEGUARD_HEALTH_TOKEN` and optional user-supplied TLS >= 1.2). Neither should be exposed on a LAN or untrusted network.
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
  "retention_max_backups": 3,
  "log_level": "INFO",
  "log_path": "var/logs/worker.log",
  "log_max_bytes": 10485760,
  "log_backup_count": 5,
  "lock_path": "var/state/worker.lock",
  "min_free_bytes": 0,
  "siem_export_path": "var/exports/alerts.cef",
  "siem_export_format": "cef",
  "siem_export_append": true
}
```

Key fields:

| Field | Default | Purpose |
|---|---|---|
| `source_id` | `jsonl-replay` | Label attached to alerts/collector streams. |
| `spool_dir` | `null` | Local read-only spool directory for `WorkerRuntime`. Worker requires `spool_dir` or `queue_path`. |
| `collector_checkpoint_path` | `null` | Atomic collector progress file (including Zeek header state); defaults to `.diodeguard-collector-checkpoint.json` inside the spool when null. |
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
| `log_level` | `INFO` | Worker logger level (`DEBUG`, `INFO`, `WARNING`, `ERROR`, ...). |
| `log_path` | `null` | Rotating local log file; `null` logs to stderr. `log_level`, `log_max_bytes` (>= 1024), and `log_backup_count` (>= 0) control level and rotation. |
| `lock_path` | `null` | Advisory single-instance lock file; `scripts/run_worker.py` refuses to start while another worker holds it. |
| `min_free_bytes` | `0` | Disk-free floor checked by worker cycles (skip with `skipped: "low_disk"` and degraded health) and preflight when > 0. |
| `siem_export_path` | `null` | Local SIEM export file appended/overwritten per worker cycle when alerts are emitted. No network transport. |
| `siem_export_format` | `cef` | One of `cef`, `ecs`, `csv`, `jsonl`; validated at config load. |
| `siem_export_append` | `true` | Append to existing local export file (true) or overwrite it (false). |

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
- Supported patterns: `*.jsonl`, `*.ndjson`, `*.log`, `*.zeek`, `*.pcap`, `*.cap`, `*.pcapng`, `*.nf`, `*.netflow`, `*.nfv5`, `*.nfv9`, `*.nfv10`, `*.ipfix`, `*.sflow`, `*.sf`. Hidden files and temp suffixes (`.tmp`, `.part`, `.swp`, `.lock`) are ignored.
- JSONL and Zeek text files are tailed by byte offset. An incomplete trailing line without a newline is left for the next cycle. Malformed lines increment parse errors and are skipped safely. Zeek TSV header state (`#separator`, `#fields`, unset/empty markers, log path) is persisted in the collector checkpoint as `zeek_state` so tailing can resume mid-file; `.log`/`.zeek` text auto-detects as Zeek, while binary magic still routes to PCAP/NetFlow/IPFIX/sFlow. Unsupported Zeek log types (for example `http`) are counted in `skipped_records`/`skipped_log_types`.
- Binary files are parsed through the passive adapter factory and recorded with size and SHA-256; unchanged completed files are skipped. If a file grows or changes, it is processed again. Truncated/rewritten Zeek files restart safely from byte 0.
- Input files are never modified or deleted.
- File progress is saved atomically (`.tmp` + replace) after processing; an interrupted checkpoint write does not corrupt the previous checkpoint.
- For sFlow inputs, pass `--sflow-base-epoch <epoch>` (the collector CLI supports it) because sFlow has no wall-clock timestamp.

## 4. Worker runtime

Run the config-driven worker for a bounded number of cycles (optionally preflight first):

```bash
python scripts/preflight.py --config docs/runtime_config.example.json
python scripts/run_worker.py --config docs/runtime_config.example.json --cycles 3
```

Run continuously (sleeps `poll_seconds` only when a cycle produces no alerts, avoiding a busy loop):

```bash
python scripts/run_worker.py --config docs/runtime_config.example.json --forever
```

CLI overrides: `--spool-dir`, `--queue-path`, `--output`, `--checkpoint`, `--collector-checkpoint`, `--health-state`, `--lock-path`, `--poll-seconds`, `--skip-preflight`. A worker requires `spool_dir` or `queue_path`. If `checkpoint_path` exists at startup, the worker restores pipeline state before processing; otherwise it builds a fresh pipeline from config.

Startup and runtime hardening:
- **Preflight:** unless `--skip-preflight` is passed, the worker runs the same local path/permission/disk check as `scripts/preflight.py`; failures print the JSON report to stderr and exit `2`.
- **Logging:** `configure_logging` writes to `log_path` with rotating local files (`log_max_bytes`, `log_backup_count`) or stderr when `log_path` is unset.
- **Single-instance lock:** if `lock_path` is set, an OS advisory lock (`msvcrt` on Windows, `fcntl` elsewhere) blocks a second process and exits `3`; the lock is released on shutdown or by the OS on process exit. An in-process registry also prevents same-process duplicate locks.
- **Graceful shutdown:** SIGTERM, SIGINT, and SIGBREAK request a stop at the next poll slice; final cleanup releases the lock and logs shutdown. One unexpected cycle exception is logged, produces stderr JSON, exits `1` in bounded mode, and is contained in `--forever` mode.

Each cycle:
1. If `min_free_bytes > 0` and free disk space is below the floor, skip processing (`skipped: "low_disk"`), write degraded health without a checkpoint, and return counts as zero.
2. Collects pending spool events (if configured) into the pipeline, then drains up to `queue_batch_size` durable queue events (if configured). Exceptions in these stages are recorded in `errors` and do not abort the cycle.
3. Appends emitted alerts to `alerts_path` via `JSONLAlertSink`.
4. If `siem_export_path` is configured and alerts were emitted, appends/overwrites local SIEM-ready output (CEF/ECS/CSV/JSONL).
5. Applies retention if any retention limit is configured.
6. Saves the pipeline checkpoint atomically (if configured), including collector and queue stream state.
7. Builds a read-only health snapshot, writes `health_state_path` atomically (if configured), and records filesystem/health failures as degraded reasons without losing earlier work.
8. Prints one JSON summary line with `cycle`, `alerts_written`, `processed_events`, `degraded`, `health_status`, `checkpoint`, `skipped`, and `errors`. `WorkerRuntime.run_once()` returns full details including `pipeline`, `disk`, `export`, `retention`, `queue`, `collector`, and `health`.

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
# optional bearer auth via token file (or --token / DIODEGUARD_HEALTH_TOKEN; avoid CLI tokens in shell history):
python scripts/health_server.py --state var/state/health.json --port 8787 --token-file var/keys/health.token
# optional user-supplied TLS cert/key (TLS >= 1.2):
python scripts/health_server.py --state var/state/health.json --port 8787 \
  --token-file var/keys/health.token --tls-cert var/tls/health.crt --tls-key var/tls/health.key
```

Endpoints:
- `GET /health` / `HEAD /health` → health snapshot JSON (`service`, `status` `ok`/`degraded`, `degraded`, `degraded_reasons`, `timestamp`, `uptime_seconds`, `source_id`, `persisted`, `pipeline`, `queue`, `collector`, `extra`).
- `GET /metrics` / `HEAD /metrics` → reduced `{service, timestamp, status, pipeline, queue, collector}` JSON.
- Other methods → `405` with `Allow: GET, HEAD`; request bodies are drained only up to 1 MiB or the connection closes.
- Unknown paths → `404`; unavailable/corrupt state → `503` with degraded error JSON.
- When a bearer token is configured, requests without a valid `Authorization: Bearer <token>` header get `401` with `WWW-Authenticate: Bearer realm="diodeguard"` (comparison uses constant-time `hmac.compare_digest`; token validation rejects whitespace/control characters). `--token` and `--token-file` are mutually exclusive; `DIODEGUARD_HEALTH_TOKEN` is used if neither is given.
- TLS requires both `--tls-cert` and `--tls-key` pointing to readable files; the context enforces `TLSv1_2` minimum. Certificates are user-supplied and not generated by DiodeGuard.
- Responses include `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- Only `127.0.0.1`, `localhost`, and `::1` are accepted; any other `--host` exits with an error. The endpoint is read-only; without a token/TLS it is unauthenticated local-only, so restrict it to localhost monitoring agents.

Health is `degraded` when pipeline metrics report degraded/malformed errors, queue stats report drops, collector state includes errors, disk guard triggers, or a worker stage fails. Treat `degraded` plus `degraded_reasons` as a monitoring alert.

## 8. Model training, bundle, and artifacts

```bash
# Export feature records (no raw payloads; missing values stay null)
python -m diodeguard.models.export --input data/demo_flows.jsonl --output var/features.jsonl

# Per-class bundle with synthetic fixture (clearly not production accuracy)
python scripts/train_models.py --output-dir var/models_bundle --synthetic-samples-per-class 120 --epochs 400

# Synthetic ML simulation report (advisory mechanics demo; never alters heuristic alerts)
python scripts/simulate_ml.py --input data/demo_flows.jsonl --report var/reports/ml_simulation.json --samples-per-class 20 --epochs 40 --max-records 64

# Sign the manifest and evaluation report for provenance
python scripts/sign_artifact.py sign --path var/models_bundle/bundle.json --key-file var/keys/diodeguard.key
python scripts/sign_artifact.py sign --path var/models_bundle/evaluation_report.json --key-file var/keys/diodeguard.key
```

`scikit-learn`/`lightgbm` are optional and not in `requirements.txt`; install them only if you intend to train those model types. Inference for logistic, exported Isolation Forest, and exported LightGBM trees is pure Python. Training on synthetic fixtures is for code-path validation; production models require representative labeled traffic with time/site-separated validation and honest evaluation reporting.

The dashboard's **AI / ML Lab** tab runs the same synthetic simulation against the loaded replay's feature snapshots and labels results as advisory simulation output (`production_accuracy_claim: false`). The dashboard's **Traffic & Captures** tab can stage an uploaded Wireshark `.pcap`/`.pcapng`/`.cap` file as a content-hashed local temporary copy (100 MiB cap) for read-only metadata replay and inspection; it never captures a live interface or retains payload columns. Both paths read/write local files only.

## 9. Benchmarks and smoke checks

```bash
python -m pytest -q
python -m diodeguard.cli --input data/demo_flows.jsonl --output var/demo_alerts.jsonl
python scripts/benchmark.py --input data/demo_flows.jsonl --repeat 156 --output var/benchmark_sustained.json
python scripts/benchmark.py --synthetic-events 20000 --skip-memory-pass --output var/benchmark_synthetic.json
python scripts/stress_benchmark.py --events 20000 --buffer-capacity 64 --max-events 512 --max-keys 256 --output var/stress.json
python scripts/soak_test.py --events 2000 --output var/soak.json
python scripts/example_operations.py --output-dir var/ops_demo
```

Measured benchmark/soak numbers are local synthetic results only; rerun on the target host and representative traffic before capacity planning. See `docs/REAL_WORLD_READINESS.md` for the latest recorded smoke evidence.

## 10. Real-data validation workflow

Start by measuring local passive exports read-only before trusting alerts:

```bash
python scripts/validate_data.py --input var/spool \
  --input-format auto --output var/reports/validation.json --strict
# optional label evaluation (field defaults to "label"; benign/threat/class spellings understood)
python scripts/validate_data.py --input var/labeled.jsonl --label-field label --output var/reports/labeled.json
```

`--input` accepts one or more files or directories; directories expand supported suffixes (`.jsonl`, `.ndjson`, `.log`, `.zeek`, `.pcap`, `.cap`, `.pcapng`, `.nf`, `.netflow`, `.nfv5`, `.nfv9`, `.nfv10`, `.ipfix`, `.sflow`, `.sf`). The report includes:
- Per-file and total format, size, optional SHA-256 (`--include-hash`), records seen, valid/invalid events, adapter parse errors, processing errors, skipped Zeek records/log types, alerts, and file errors.
- Field presence and missing-field rates for key metadata fields (missing values are never coerced to zero).
- Timestamp first/last, out-of-order count, min/max inter-event gaps; event-type, protocol, source/destination IP, and destination-port top counts.
- Bounded-state tracked counts vs limits, pipeline metrics, error samples, optional label metrics (`binary`, per-class `precision`/`recall`/`f1`/`false_positive_rate`, macro scores), and `strict_ok`.
- Explicit `production_accuracy_claim: false` and disclosures that metrics depend on supplied labels/representative traffic and that synthetic inputs are not production accuracy.

`--strict` exits `1` when `strict_ok` is false (invalid events, adapter parse errors, processing errors, or file errors). `--max-events N` caps records processed for quick inspection and sets `truncated: true` when reached. `--sflow-base-epoch` anchors sFlow timestamps when needed.

Zeek ingestion uses the same passive boundary: `--input-format zeek` or auto-detected `.log`/`.zeek` text/JSON; supported log types are `conn`, `dns`, and `ssl`; unknown/unsupported types are counted/skipped rather than guessed.

## 11. Local SIEM export

```bash
python scripts/export_alerts.py --input var/alerts.jsonl \
  --output var/exports/alerts.cef --format cef
python scripts/export_alerts.py --input var/alerts.jsonl \
  --output var/exports/alerts.ecs.jsonl --format ecs --append
```

Supported local formats: `cef`, `ecs`, `csv`, `jsonl`. CEF/ECS include metadata-only indicators (`metadata_only`, `payload_decrypted`) when present in evidence; CSV uses a fixed header/column order and writes one physical line per record; JSONL preserves the alert object. No exporter opens sockets or sends alerts anywhere. Worker integration uses `siem_export_path`, `siem_export_format`, and `siem_export_append`; if a format is invalid, config validation fails at startup. To deliver exports to an external SIEM, use an approved enclave one-way transfer/file drop process outside DiodeGuard.

## 12. Service packaging and single-instance operation

```bash
# Check local paths/permissions/disk floor; read-only, no state mutation
python scripts/preflight.py --config docs/runtime_config.example.json

# Render a definition for review (never installs, elevates, or starts)
python scripts/render_service.py --config docs/runtime_config.example.json \
  --output var/service/diodeguard.service --kind systemd --user diodeguard --group diodeguard
python scripts/render_service.py --config docs/runtime_config.example.json \
  --output var/service/install_diodeguard.ps1 --kind windows
```

- `render_service.py` auto-selects `windows` on Windows and `systemd` elsewhere unless `--kind` is given. Preflight failures block rendering unless `--skip-preflight` is passed. Output JSON reports `installed: false` and `elevated: false`.
- Systemd output includes `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `UMask=0077`, `ReadOnlyPaths` for the spool, and `ReadWritePaths` for configured output/state/log/queue/lock/export parents; review and adjust for the host before installing.
- Windows output is a `#Requires -RunAsAdministrator` PowerShell script that registers `New-Service` with `--forever`, sets restart-on-failure via `sc.exe failure`, and starts it. Run it only after review with administrator privileges.
- Single-instance protection: set `lock_path` (or pass `--lock-path`) so only one worker process can use the output/state/queue paths. A second worker exits `3` with JSON error details. Locks are advisory and released on graceful shutdown or process exit.
- Disk guard: set `min_free_bytes` to have each worker cycle check free space. When free space is below the floor, the cycle skips collection/processing (`skipped: "low_disk"`), reports degraded health, and avoids writing a checkpoint.
- Strict mode `--cycles N` returns non-zero if an unexpected worker cycle error occurs; `--forever` logs the error and continues after `poll_seconds` unless a shutdown signal arrives.

## 13. Soak and continuity checks

```bash
python scripts/soak_test.py --events 2000 --seed 1337 \
  --max-events 512 --max-keys 256 --max-fanout 128 --restore-at 1000 \
  --output var/reports/soak.json
```

The harness runs deterministic synthetic metadata (`synthetic: true`, explicit disclosure), builds an uninterrupted baseline, then runs a second pipeline with a checkpoint save/restore at `restore_at` under `tracemalloc`. It reports `ok`, throughput under tracemalloc, latency percentiles (`p50`/`p95`/`p99`/`max`/`mean`), memory current/peak, bounded-state limits vs tracked counts, alert counts by class, invariants (schema validity, metadata-only DNS/TLS evidence, `payload_decrypted: False`, no `payload` field), and checkpoint `continuity_ok` requiring exact restored state, matching alert digest and metrics, and full event processing. It exits `1` when `ok` is false. Results are local synthetic checks only, not production capacity or accuracy claims.

## 14. Suggested local directory layout

```text
var/
  spool/                 # one-way input landing (read-only to DiodeGuard service)
  state/
    collector_checkpoint.json
    pipeline_checkpoint.json
    health.json
    worker.lock
  logs/
    worker.log
    worker.log.1 .. N
  exports/
    alerts.cef           # optional local SIEM export
  reports/
    validation.json
    soak.json
  service/               # rendered unit/installer for review (not auto-installed)
  queue.jsonl            # optional durable queue
  queue.jsonl.state.json
  alerts.jsonl
  alerts.jsonl.1 .. N
  models_bundle/
  keys/                  # restricted permissions (signing + optional health token)
  tls/                   # user-supplied health server cert/key (restricted)
```

Run the worker under a dedicated least-privilege account with read-only access to input spool files, write access only to its own state/output/queue/log/export paths, and restricted read access to signing keys and health token/TLS files.

## 15. Troubleshooting

| Symptom | Likely cause | Action |
|---|---|---|
| Worker exits configuring error | Neither `spool_dir` nor `queue_path` set, or config validation failed | Check config JSON/types (including log/SIEM/disk fields) and `DIODEGUARD_*` overrides. |
| Worker exits `2` with preflight JSON | Required directory missing, unwritable output, or disk below `min_free_bytes` | Fix paths/permissions/free space or inspect `checks`/`errors`; create parent dirs first. |
| Worker exits `3` (`status: locked`) | Another worker holds `lock_path` | Stop the other worker or configure a distinct lock/state directory. |
| Cycle reports `skipped: low_disk` | Free bytes below `min_free_bytes` | Free disk space or lower/raise the threshold appropriately; retention/backups may need review. |
| Health `degraded` | Malformed/parse errors, late drops, buffer overflow, queue drops, collector errors, disk guard, or worker stage failure | Inspect `degraded_reasons`, `errors`, `pipeline.error_samples`, collector `last_error`, queue `dropped`, and retention/disk state. |
| Collector skips a binary/Zeek file | Unsupported extension/magic, unresolved template, or unsupported Zeek log type | Rename with a supported suffix or use explicit adapter/CLI; verify export format; inspect `skipped_log_types`. |
| Collector keeps re-reading a changed file | Completed file's size/hash changed or Zeek file truncated/rewritten | Expected for appended/replaced captures; retain completed originals unchanged or move them outside the spool. |
| Checkpoint load fails | Corrupt/unsupported version or wrong path | Restore previous known-good checkpoint; files are written atomically via temp+replace. |
| Validation `--strict` exits `1` | Invalid events, adapter parse errors, processing errors, or missing files | Inspect `totals`, per-file errors, `error_samples`, and Zeek skipped/log metadata; fix input or omit `--strict` for advisory reporting. |
| Soak exits `1` (`ok: false`) | Continuity digest/metrics mismatch, state limit exceeded, dropped events, degraded pipeline, or invariant failure | Inspect `checkpoint.error`, `invariants.failure_samples`, `bounded_state`, and metrics; treat as code/state regression. |
| Signature verify fails | Artifact changed, wrong key, wrong signature path, or malformed manifest | Ensure key matches `key_id`/source and re-sign after legitimate rotation; inspect the JSON error reason. |
| Health server returns 401 | Bearer token configured and request missing/wrong `Authorization: Bearer ...` | Pass the configured token from `--token-file` or `DIODEGUARD_HEALTH_TOKEN`; verify no whitespace/control chars. |
| Health server returns 503 | State file missing/corrupt or checkpoint unreadable | Verify worker wrote health state or point to a valid checkpoint; check logs. |
| Health server TLS fails to start | Missing/unreadable cert or key, or only one of `--tls-cert`/`--tls-key` provided | Supply both PEM files readable by the service account; TLS >= 1.2 is required. |

## 16. Out of scope

Distributed brokers, dashboard authentication/RBAC, user accounts/RBAC or automated token/certificate rotation for the health endpoint, automated key rotation/KMS, external SIEM transport, multi-node failover, direct sensor streaming protocols, live interface capture, full vendor IE dictionaries, and production model validation against real labeled traffic are deployment-specific follow-ups. The health endpoint's optional static bearer token and user-supplied TLS are local hardening only, not a replacement for enclave access controls. None of these omissions change the passive/read-only boundary: do not add outbound probing, blocking, decryption, or return-channel behavior.
