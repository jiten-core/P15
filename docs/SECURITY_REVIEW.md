# DiodeGuard Security and Safety Review

**Scope:** local repository implementation (`diodeguard/`, `dashboard/`, `scripts/`, tests) after the post-MVP roadmap build-out and the local real-world readiness plus Wireshark capture/dashboard/synthetic ML simulation increment (pcapng metadata, upload staging, redesigned Streamlit console, advisory synthetic ML simulation, Zeek ingestion, validation, local SIEM export, service packaging/locking/logging, soak checks, optional health auth/TLS).

**Review posture:** passive/read-only metadata analysis for one-way monitoring enclaves per `docs/PRD.md` and `docs/TAD.md`.

## 1. System boundary and data flow

```text
local replay/capture/export files or spool directory (read-only)
  -> passive adapters (JSONL, PCAP/pcapng, NetFlow v5/v9, IPFIX, sFlow v5, Zeek TSV/JSON)
  -> normalized metadata event (missing fields stay None; no payload retention)
  -> bounded rolling features (+ optional online link/service baselines)
  -> deterministic detectors -> validated JSONL alerts (local file)
  -> dashboard / local SIEM export files / local validation reports / optional signed manifests
```

- No probing, handshakes, source queries, blocking, quarantine, packet sending, inline enforcement, or payload decryption exists in the codebase.
- TLS/DNS alerts are metadata-only: evidence includes `metadata_only: True`; TLS evidence includes `payload_decrypted: False`; no alert carries a `payload` field. The PCAP/pcapng, sFlow, and Zeek parsers derive header/DNS/TLS metadata (including JA3-style fingerprint material when exported) and discard application payload bytes/fields.
- Core detection does not import or depend on the optional copilot or any LLM client.
- Input adapters and the spool collector only read local files and never modify or delete them.
- Validation, SIEM exporters, preflight/service rendering, and soak checks operate on local files/state only; service renderers generate files and never install, elevate, or start services.

## 2. Automated safety checks (`tests/test_safety.py`)

Five tests enforce the boundary in CI:

1. **Safety flags:** `safety.safety_summary()` reports `passive_only`, `read_only_ingest`, `no_decryption`, `no_active_probing`, `no_inline_enforcement`, `no_production_callbacks`, and `core_detection_independent_of_llm` all true.
2. **Forbidden imports/terms in core:** AST-scans `diodeguard/` modules (excluding the explicitly opt-in `copilot.py`) for imports of `socket`, `requests`, `httpx`, `aiohttp`, `paramiko`, `ftplib`, `smtplib`, `telnetlib`, `subprocess`, `cryptography`, `Crypto`, `OpenSSL`, and forbids control terms `probe_source`, `block_ip`, `quarantine_host`, `send_packet`, `decrypt_payload`.
3. **Core detection independence:** verifies `pipeline.py`, `detectors.py`, `features.py`, `schema.py`, `adapters/{jsonl,pcap,netflow}.py`, `models/train.py`, and `models/inference.py` do not import `copilot` or `openai`.
4. **Dependency boundary:** every core module may import only Python standard-library modules, except `models/train.py`, which may reference optional `sklearn`/`lightgbm`/`numpy` only via lazy imports (no top-level optional ML imports). `models/inference.py` must not import `sklearn` or `lightgbm` at all. Optional training paths raise clear `ImportError` messages when dependencies are missing.
5. **Copilot isolation:** copilot config defaults to disabled; `copilot.py` is the only core file mentioning `urllib`/`urlopen` outbound HTTP helpers; all other core modules are checked to have none.

Additional runtime tests in `tests/test_production.py` verify the health server only binds loopback hosts, serves read-only GET/HEAD endpoints, returns 405 for other methods (with bounded request-body drain), and 503 on unavailable state. `tests/test_realworld_ops.py`, `tests/test_soak_health.py`, and `tests/test_zeek_validation.py` verify Zeek parsing/tailing, validation label metrics and strict mode, local-only SIEM exporters, preflight/service rendering, cross-process single-instance lock, worker disk guard/error containment, soak invariants/continuity, and health bearer auth/TLS (TLS test runs when a local OpenSSL binary is available and is skipped otherwise). Collector/queue/signing tests verify read-only input handling, bounded capacity/recovery, and tamper detection.

## 3. Network exposure review

- **Core library (`diodeguard/`):** no sockets or outbound network clients except opt-in `copilot.py`, which sends sanitized structured alert fields to an explicitly configured endpoint only when enabled with credentials. New core modules (Zeek adapter, validation, exporters, service helpers, soak) use only stdlib local-file operations.
- **Loopback React SOC API (`api/server.py`, `api/state.py`, `api/live_capture.py`):** strictly outside `diodeguard/`. Refuses any bind host other than `127.0.0.1`/`localhost`; CORS restricted to localhost origins (`GET`/`POST`/`DELETE`); zero outbound calls, zero return path, zero payload keys (`_strip_payload_fields` defense-in-depth). Local mutations are restricted to: (1) `POST /api/triage` → `var/state/feedback.jsonl` (enum-validated labels, `network_action_taken: false`); (2) `POST/DELETE /api/allowlist` → `var/state/allowlist.json` (audited, reversible, never deletes alerts silently); (3) `POST /api/source/upload` → `var/uploads/` (≤ 100 MiB, allowlisted local path check); (4) `GET /api/mitigation/pack/{fmt}` → offline scripts stamped `advisory_only: true | executed: false` (never auto-executed; copies saved to `var/exports/`).
- **Optional firewall companion (`companion/block_agent.py`):** strictly outside `diodeguard/`; never imported by core or API. Uses explicit allowlists/safety checks and dry-run defaults; outside the passive monitoring boundary.
- **Health endpoint (`scripts/health_server.py`):** outside core detection path. Uses stdlib `ThreadingHTTPServer`, rejects any bind host other than `127.0.0.1`, `localhost`, `::1`, supports only read-only `GET`/`HEAD` on `/health` and `/metrics`, returns `405` for other methods, drains request bodies up to 1 MiB, and caps error details. Optional bearer auth (`--token`, `--token-file`, `DIODEGUARD_HEALTH_TOKEN`) compares tokens in constant time via `hmac.compare_digest` and returns `401` with `WWW-Authenticate: Bearer`; optional user-supplied TLS cert/key enforces TLS >= 1.2. Without a configured token it is unauthenticated; either mode must remain loopback-only and must not be exposed to untrusted networks. No token issuance, RBAC, or rotation is provided.
- **Dashboard (`dashboard/app.py`):** local Streamlit console with five tabs (Monitor, Alerts & Evidence, Traffic & Captures, AI / ML Lab, Benchmark & Safety). Source modes cover demo replay, local capture auto-detection, uploaded Wireshark `.pcap`/`.pcapng`/`.cap` files staged as content-hashed local temporary copies (size/suffix validated, never a socket or live capture), a refreshable passive adapter snapshot only when `DIODEGUARD_PASSIVE_ADAPTER` points to a local passive metadata file, and alert JSONL review. It reads local files, never writes outside local temp/output paths, and opens no outbound connections. The ML Lab's synthetic simulation is advisory-only and never alters heuristic alerts.
- **Collector/worker/benchmark/stress/model/validation/export/soak/service scripts:** local file I/O and stdout JSON only. `scripts/run_worker.py`/`render_service.py` generate service files but do not install, elevate, or start services. SIEM exporters write local files only and implement no transport.

## 4. Local data handling and integrity

- **Normalization/validation:** unknown/missing fields remain `None` and are listed in `missing_fields`; required alert fields and confidence semantics are validated before writing.
- **Bounded state:** event, key, history, fan-out, n-gram, buffer, queue, dedup, baseline, and sketch structures are bounded; overflow/eviction/drop counters are observable and degraded flags surface overload.
- **Atomic state writes:** checkpoints, collector checkpoints, queue sidecars, health state, retention rewrites, and signature manifests use temp file + atomic replace where applicable. Durable queue reports fsyncs complete records and recovers/truncates partial trailing records.
- **Collector:** read-only spool directory; never alters inputs. Partial JSONL/Zeek lines are held until complete; malformed inputs increment counters and do not crash the collector. Zeek TSV header/offset state is persisted in the checkpoint (`zeek_state`) and truncated/rewritten files restart from byte 0; unsupported Zeek log types are counted/skipped.
- **Validation reports:** read-only local processing; include metadata summaries, error samples, and optional SHA-256 hashes, not raw payloads. Reports explicitly set `production_accuracy_claim: false`; label metrics depend on supplied labels.
- **Local SIEM export:** CEF/ECS/CSV/JSONL files written only to configured local paths; field escaping is applied for CEF, missing optional values remain empty/null, and no network client/transport exists.
- **Service runtime hardening:** worker logging uses local rotating files; single-instance lock is an OS advisory lock on a local lock file; disk guard skips cycles and degrades health when free space is below `min_free_bytes`; stage failures are contained and reported in degraded health reasons. Preflight is read-only; service renderers only generate reviewable files.
- **Retention:** preserves retained alert lines verbatim, drops malformed/blank lines with counts, rotates numbered backups up to `max_backups`, and rewrites atomically.
- **Signing:** detached HMAC-SHA256 manifests include artifact name, byte size, SHA-256 digest, algorithm, timestamp, and key fingerprint; verification checks all fields with constant-time HMAC comparison. HMAC key handling: prefer `DIODEGUARD_SIGNING_KEY` or a permission-restricted key file over command-line `--key` (which may appear in shell history/process listings). HMAC is shared-secret integrity, not public-key identity attestation; protect keys and rotate/re-sign after compromise.
- **Model artifacts and ML simulation:** JSON only (no pickle or executable code loading); optional ML libraries are training-only; exported forest/GBDT trees are scored by bounded-step pure-Python traversals with cycle/step guards. Feature export preserves missing values as `null` and excludes payloads. The synthetic ML simulation (`diodeguard/models/simulation.py`, `scripts/simulate_ml.py`, dashboard ML Lab) trains on generated synthetic features, labels output `production_accuracy_claim: false`, keeps missing values `null`/imputed only as explicitly reported, emits advisory scores without payloads, and never changes deterministic heuristic alerts.
- **Dashboard upload staging:** uploaded capture bytes are validated by suffix/size (100 MiB cap) and stored as content-hashed local temp copies for read-only passive adapter replay; original uploads are not executed/decrypted, no live capture occurs, and the dashboard creates no sockets.
- **Health snapshots:** contain metrics/state summaries and error strings, not raw payloads or signing keys. Collector `last_error` includes filenames only.

## 5. Data minimization and claims

- Synthetic fixtures, synthetic traffic/feature generators, benchmark/soak harnesses, dashboard ML simulation reports, and validation notices explicitly identify synthetic or label-dependent metrics; synthetic metrics are not production accuracy or capacity claims. The dashboard ML simulation trains on generated synthetic feature distributions and scores replay snapshots for mechanics demonstration only; its perfect validation scores on separable synthetic data and top-class distributions are not production accuracy claims.
- Heuristic confidence is labeled `heuristic_score_uncalibrated`; model scores are labeled uncalibrated or calibrated according to held-out calibration metadata. No code upgrades confidence semantics silently.
- Benchmark/stress reports declare limits and note that measured numbers are local, workload-specific, and not production capacity guarantees.
- Evidence constraints remain metadata-only; missing fields are not treated as zero unless a ratio's completeness condition is explicitly satisfied.

## 6. Residual risks and operational hardening recommendations

1. **Health endpoint/dashboard authentication:** the loopback health endpoint supports an optional static bearer token and user-supplied TLS, but has no user accounts, RBAC, token issuance/rotation, or certificate lifecycle management; the Streamlit dashboard still has no authentication/RBAC. Keep bind addresses loopback/local-only, restrict host access, and place any remote access behind an explicitly reviewed enclave proxy (not part of this repo).
2. **Filesystem permissions:** alert evidence, checkpoints, queue files, models, validation/export/soak reports, logs, health token/TLS keys, and signing keys contain operational metadata. Run as a dedicated least-privilege user with restricted ACLs; apply OS-level disk encryption where required.
3. **Signing key management:** environment/file keys require secret management, rotation, and backups; HMAC cannot prove third-party identity. Pair with an enclave KMS/HSM or detached offline signing workflow if non-repudiation is required.
4. **Supply chain for optional ML:** installing `scikit-learn`/`lightgbm` adds third-party dependencies; pin/verify package sources and versions in environments that train those models. Inference remains pure Python on JSON artifacts.
5. **Parser robustness:** passive binary adapters perform bounds/truncation checks and count parse errors, but untrusted inputs should still be processed under OS resource limits and on hosts isolated from sensitive data. Adapters decode a defined metadata subset; unresolved templates/unknown IEs are skipped rather than misinterpreted.
6. **Retention/backup capacity:** backups grow with `max_backups`; monitor disk and configure retention limits appropriate for site policy. Rotation preserves old alert data in numbered backups until overwritten/removed by policy.
7. **Collector duplicate processing on modified binaries:** a binary whose size/hash changes is reprocessed (intentional). Keep completed captures immutable or move them out of spool after ingestion to avoid duplicate alerts.
8. **Optional copilot:** if explicitly enabled with external API credentials, only allowlisted structured alert fields are sent; review organizational policy/network egress controls before enabling. Core detection remains fully functional when disabled.
9. **No real production validation:** synthetic throughput/accuracy/benchmarks/soak checks and tests validate code paths only. Real-data validation reports measure parse coverage/missingness/labels supplied by the operator; perform site-specific validation, false-positive tuning, and capacity measurements on representative enclave hardware and traffic before relying on outputs operationally.
10. **External SIEM delivery and service installation:** SIEM exporters write local files only; any transfer to an external SIEM must use a reviewed enclave process. Service renderers produce files only; installing a unit or running the administrator PowerShell script is an explicit privileged action outside DiodeGuard that should be reviewed for account/path permissions.
11. **Static bearer token/TLS handling:** prefer `--token-file` or `DIODEGUARD_HEALTH_TOKEN` over `--token` to avoid shell history/process-list exposure; restrict token and private-key file permissions and rotate them outside DiodeGuard.

## 7. Review verification summary

Local regression at time of review: `python -m pytest --ignore=grill_lab -q` → **`241 passed, 1 warning`** across 37 test modules (including strict zero-network AST safety boundary tests across all **46/46** core files in `tests/test_safety.py`, loopback FastAPI/SSE/allowlist/triage/Follow Flow tests in `tests/test_api.py`, noise-reduction & live Wi-Fi/mobile-hotspot FP tests in `tests/test_noise_reduction.py`, Suricata correlator tests, policy tests, `companion/` guardrails, GBDT/cascade parity tests, adapter/collector/queue/signing/health/worker tests, and golden schema/forensic hash-chain tests). Live E2E browser audit verified Dark & Light modes with `0` console errors and `0` HTTP 4xx/5xx responses. No probes, blocking, decryption, inline enforcement, or return channel exists inside `diodeguard/` (`urllib.request` client lives strictly outside in `api/copilot_client.py`).
