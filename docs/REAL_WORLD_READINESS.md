# Real-World Readiness Increment

**Scope:** the local increment added after the full TAD/roadmap build-out (`TODO.md`, `docs/TAD.md`).

This increment makes DiodeGuard easier to feed with real passive metadata, validate against local data, hand off to local SIEM workflows, run as a supervised local service, and exercise over longer synthetic runs. It does **not** change the passive/read-only boundary.

## 1. Contract preserved

- **No active behavior:** no probes, handshakes, packet sending, blocking, quarantine, payload decryption, or return channel. There is no network transport in the core or worker.
- **Metadata only:** TLS/DNS alerts retain `metadata_only: True`, TLS retains `payload_decrypted: False`, and alerts never contain `payload` fields. Missing fields stay `None`.
- **Deterministic core:** detection is independent of any LLM; the optional copilot remains the only module with outbound HTTP helpers.
- **Local files only:** ingest, validation, SIEM export, service state, and soak checks read/write local files. The only listening endpoint remains the optional loopback-only read-only health server.

## 2. What was added

| Area | Implementation | Notes |
|---|---|---|
| Zeek ingestion | `diodeguard/adapters/zeek.py`; factory/CLI/collector integration | Parses Zeek TSV (`#separator`, `#fields`, unset `-`, empty `(empty)`) and JSON (`_path`) logs for `conn`, `dns`, and `ssl`; other known Zeek log types are counted/skipped. Collector tails `.log`/`.zeek` text files by byte offset and persists Zeek header state in `zeek_state` checkpoints. |
| Real-data validation | `diodeguard/validation.py`, `scripts/validate_data.py` | Read-only parse coverage, missing-field rates, timestamp anomalies, protocol/IP/port distributions, alerts by class, bounded-state check, and optional label metrics (precision/recall/F1/FPR). `--strict` exits non-zero on invalid events, parse errors, processing errors, or file errors. Reports state `production_accuracy_claim: false`. |
| Local SIEM export | `diodeguard/exporters.py`, `scripts/export_alerts.py`; worker `siem_export_*` config | CEF, ECS-style JSON, CSV, or normalized JSONL local files; append or overwrite; CSV output avoids blank lines. No network exporters. |
| Service packaging and operations | `diodeguard/service.py`, `scripts/preflight.py`, `scripts/render_service.py`, hardened `scripts/run_worker.py` | Preflight checks paths/permissions/free space without mutation; systemd and Windows service renderers only generate files and never install/elevate; worker adds rotating logs, single-instance OS lock (with in-process guard), disk-free guard, bounded error containment, and SIGTERM/SIGINT/SIGBREAK graceful shutdown. |
| Soak and continuity harness | `diodeguard/soak.py`, `scripts/soak_test.py` | Deterministic synthetic traffic over longer runs; measures latency percentiles, tracemalloc memory, bounded-state ceilings, alert invariants, and checkpoint save/restore continuity against an uninterrupted baseline (digest + metrics equality). |
| Health endpoint hardening | `scripts/health_server.py` | Still loopback-only and read-only, now with optional bearer token (`--token`, `--token-file`, `DIODEGUARD_HEALTH_TOKEN`, constant-time comparison) and optional user-supplied TLS cert/key (TLS >= 1.2). |
| Worker resilience | `diodeguard/worker.py` | Per-cycle error containment across collection/queue, alert writing, SIEM export, retention, checkpoint, and health write; degraded health reports explicit reasons; low-disk cycles skip processing without writing a checkpoint. |
| Wireshark capture support | `diodeguard/adapters/pcap.py`, adapter factory/validation/collector, `dashboard/logic.py` | Passive `pcapng` support in addition to classic PCAP (big/little endian, Section/Interface/Enhanced/Simple/obsolete Packet blocks, `if_tsresol`/`if_tsoffset`, unknown-block skip) and dashboard upload staging as content-hashed local temp copies under a 100 MiB cap; metadata only, no payload decryption. |
| Dashboard and synthetic ML simulation | `dashboard/app.py`, `diodeguard/models/simulation.py`, `scripts/simulate_ml.py` | Dark SOC-style console (Monitor, Alerts & Evidence, Traffic & Captures, AI / ML Lab, Benchmark & Safety) and a clearly labeled synthetic ML simulation that scores loaded replay snapshots and exports a JSON report without altering heuristic alerts. |

## 3. Local verification evidence

These are local checks on the repository machine; synthetic results are not production capacity or accuracy claims.

- **Test suite:** `python -m pytest --ignore=grill_lab -q` → **`241 passed, 1 warning`**.
- **Real-world & lab evidence:**
  - `var/datasets/mawi_2025_slice.pcap` (`147,778` real ISP packets captured over `1.063s` of a **`~926 Mbps` original link**): **`325.35 pkt/s`** single-core raw Python replay (`p95 = 4.40 ms`, `56.8 MB` RAM, `var/reports/mawi_bench.json`; `public_high_noise` cut first-10k alerts `10 → 5`). See [HIGH_SPEED_INGEST.md](HIGH_SPEED_INGEST.md) for 1 Gbps+ sharding.
  - `var/spool/live_wifi.pcapng` (`676` real Wi-Fi packets) & live Wi-Fi / mobile hotspot: **`0` parse errors, `0` false alerts** (`v2.8.3` fixed HTTPS-reply beacon, DNS-53 recon, and IPv6 NDP).
  - `models_bundle/` (`11,596` rows, **`83.44%` real:** `IoT-23` + `CTU-13 S10` + `real-dga-674k` + `MAWI-2025` benign + `live_wifi` benign + `heavy_wire_corpus`, domain-invariant per-class features): Macro **F1 `0.9012`**, **Precision `0.9244`**, **Recall `0.8810`**, **FPR `0.0046`** · **`0.00%` FPR** on `live_wifi.pcapng` & unseen `MAWI-2025` (`2000..3000`) (`production_accuracy_claim: false`).
  - `api/` + `web/` React SOC: E2E browser verified in Dark & Light modes (`0` console errors, `0` HTTP 4xx/5xx); `diodeguard/correlator.py` (`DG+S` Suricata consensus) and `diodeguard/policy.py` (audited reversible allowlist + local triage) wired end-to-end.
- **CLI/demo replay:** 64 events processed, 10 alerts across all six classes, 22 duplicates suppressed.
- **Zeek smoke:** Zeek DNS TXT log accepted with `--input-format zeek` (auto-detected as `zeek`), one DNS tunneling alert with `metadata_only: True`, no `payload`; `validate_data.py --strict` returned `strict_ok: true`; CEF export started with `CEF:0|DiodeGuard|DiodeGuard|1.0|`.
- **Worker/preflight/SIEM smoke:** preflight OK; worker cycle 1 processed 1 event, wrote 1 alert and 1 appended CEF export; cycle 2 wrote 0 new alerts with cumulative processed count still 1; health state written; single-instance lock, logs, and graceful stop verified in tests.
- **Soak smoke:** 400 deterministic synthetic events with restore at 200 and bounded state (`max_events=128`, `max_keys=128`, `max_fanout=64`): `ok: true`, continuity true, alert invariants true, 24 alerts, p50 1.19 ms / p95 2.92 ms under tracemalloc, peak ~2.0 MB.
- **Health smoke:** bearer token enforced (401 without token, 200 with token); optional TLS handshake verified with a locally generated self-signed cert.
- **Dashboard regression:** Streamlit AppTest replay processed 64/64 events with 10 alerts and 0 exceptions. Additional checks cover pcapng replay with auto-format detection/event caps, upload staging validation/dedup, and the synthetic ML simulation report/CLI (`production_accuracy_claim: false`).

## 4. Real-data workflow (local only)

```bash
# Inspect a real passive export first (no mutation)
python scripts/validate_data.py --input var/spool --input-format auto \
  --output var/reports/validation.json --strict

# Replay/collect Zeek or other passive metadata
python -m diodeguard.cli --input var/spool/dns.log --input-format zeek \
  --output var/alerts.jsonl

# Export alerts to a local SIEM drop file (CEF/ECS/CSV/JSONL)
python scripts/export_alerts.py --input var/alerts.jsonl \
  --output var/siem/alerts.cef --format cef --append

# Preflight and run the service-style worker
python scripts/preflight.py --config docs/runtime_config.example.json
python scripts/run_worker.py --config docs/runtime_config.example.json --cycles 3

# Generate (not install) a service definition for review
python scripts/render_service.py --config docs/runtime_config.example.json \
  --output var/service/diodeguard.service --kind systemd

# Exercise soak/restore behavior on synthetic metadata
python scripts/soak_test.py --events 2000 --output var/reports/soak.json
```

For real data, review file permissions and redact/limit exported fields per site policy before moving alerts to any SIEM. Label-based validation metrics are only meaningful with representative labels and are not a production accuracy claim by themselves.

## 5. Health endpoint options

```bash
# Loopback only; read-only GET/HEAD /health and /metrics
python scripts/health_server.py --state var/state/health.json --port 8787 \
  --token-file var/keys/health.token

# Optional TLS using user-supplied certificate/key files
python scripts/health_server.py --state var/state/health.json --port 8787 \
  --token-file var/keys/health.token \
  --tls-cert var/tls/health.crt --tls-key var/tls/health.key
```

- Without `--token`, `--token-file`, or `DIODEGUARD_HEALTH_TOKEN`, the endpoint remains unauthenticated and must stay on loopback for local agents only.
- Tokens are shared static secrets; no user accounts/RBAC, token rotation, or certificate issuance are provided. Keep token/cert files permission-restricted.
- Non-loopback bind hosts are rejected. HTTP response headers include `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`; unauthorized requests return `401` with `WWW-Authenticate: Bearer`.

## 6. Service safety notes

- `scripts/render_service.py` writes a generated unit/installer only (`installed: false`, `elevated: false`); installing a Windows service or systemd unit requires deliberate administrator/root action outside DiodeGuard.
- The Windows renderer emits a PowerShell script with `#Requires -RunAsAdministrator` that calls `New-Service`; review paths and service account before use.
- `lock_path` protects against two worker processes sharing state (OS advisory lock). The lock is released on graceful shutdown and automatically by the OS if the process terminates.
- `min_free_bytes` makes the worker skip a cycle (`skipped: "low_disk"`) and report degraded health when free disk space falls below the configured floor; preflight checks the same threshold when configured.
- Logging rotation is handled by `RotatingFileHandler` (`log_max_bytes` >= 1024, `log_backup_count` >= 0). Logs contain operational messages and error strings, not raw payloads or signing keys.

## 7. Real-data validation report contents

Each report includes: `report_version`, `generated_at`, disclosure text, `production_accuracy_claim: false`, per-file and total parse/valid/invalid/error counts, adapter parse errors, skipped Zeek log types, file errors, field presence and missing-field rates, event type/protocol/top IP/port distributions, timestamp first/last/out-of-order/gap stats, alerts by class, bounded-state status, optional label metrics (`binary`, `per_class`, `macro`), error samples, and `strict_ok`.

`validate_data.py --input` accepts files or directories (supported suffixes include `.jsonl`, `.ndjson`, `.log`, `.zeek`, `.pcap`, `.cap`, `.pcapng`, `.nf`, `.netflow`, `.nfv5`, `.nfv9`, `.nfv10`, `.ipfix`, `.sflow`, `.sf`). `--include-hash` computes SHA-256 per input for provenance.

## 8. Remaining gaps and external closeout

- **GitHub remote closeout completed:** local work was pushed to `origin/main` (`34666ef` and follow-up docs update), PR #1 was merged, and issue #2 was updated and closed.
- **Dashboard authentication/RBAC:** still absent; keep Streamlit local/restricted.
- **Health auth/TLS lifecycle:** static bearer token and user-managed certificates only; no automated rotation, issuance, RBAC, or audit log.
- **Distributed deployment:** single-host only; no distributed queue/broker, HA failover, or KMS/HSM integration.
- **Production validation:** real labeled traffic from the target enclave is still required before operational accuracy or capacity claims. Local synthetic/benchmark/soak outputs are not production metrics. The ML Lab simulation trains on generated synthetic features and scores exported replay snapshots for mechanics demonstration only; its validation metrics and advisory scores are not calibrated probabilities or production accuracy and never change heuristic alerts.
- **Optional ML packages:** `scikit-learn` and `numpy` are installed on the primary dev machine for training optional adapters and the pure-JSON DGA GBDT; `lightgbm`, `xgboost`, and `torch` remain optional and uninstalled. Pure-Python inference remains the runtime default with zero heavy ML dependencies.
