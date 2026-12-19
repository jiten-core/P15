# DiodeGuard Security and Safety Review

**Scope:** local repository implementation (`diodeguard/`, `dashboard/`, `scripts/`, tests) after the post-MVP roadmap build-out.  
**Review posture:** passive/read-only metadata analysis for one-way monitoring enclaves per `docs/PRD.md` and `docs/TAD.md`.

## 1. System boundary and data flow

```text
local replay/capture/export files or spool directory (read-only)
  -> passive adapters (JSONL, PCAP, NetFlow v5/v9, IPFIX, sFlow v5)
  -> normalized metadata event (missing fields stay None; no payload retention)
  -> bounded rolling features (+ optional online link/service baselines)
  -> deterministic detectors -> validated JSONL alerts (local file)
  -> dashboard / local artifacts / optional signed manifests
```

- No probing, handshakes, source queries, blocking, quarantine, packet sending, inline enforcement, or payload decryption exists in the codebase.
- TLS/DNS alerts are metadata-only: evidence includes `metadata_only: True`; TLS evidence includes `payload_decrypted: False`; no alert carries a `payload` field. The PCAP and sFlow parsers derive header/TLS ClientHello metadata (including JA3-style fingerprint material) and discard application payload bytes.
- Core detection does not import or depend on the optional copilot or any LLM client.
- Input adapters and the spool collector only read local files and never modify or delete them.

## 2. Automated safety checks (`tests/test_safety.py`)

Five tests enforce the boundary in CI:

1. **Safety flags:** `safety.safety_summary()` reports `passive_only`, `read_only_ingest`, `no_decryption`, `no_active_probing`, `no_inline_enforcement`, `no_production_callbacks`, and `core_detection_independent_of_llm` all true.
2. **Forbidden imports/terms in core:** AST-scans `diodeguard/` modules (excluding the explicitly opt-in `copilot.py`) for imports of `socket`, `requests`, `httpx`, `aiohttp`, `paramiko`, `ftplib`, `smtplib`, `telnetlib`, `subprocess`, `cryptography`, `Crypto`, `OpenSSL`, and forbids control terms `probe_source`, `block_ip`, `quarantine_host`, `send_packet`, `decrypt_payload`.
3. **Core detection independence:** verifies `pipeline.py`, `detectors.py`, `features.py`, `schema.py`, `adapters/{jsonl,pcap,netflow}.py`, `models/train.py`, and `models/inference.py` do not import `copilot` or `openai`.
4. **Dependency boundary:** every core module may import only Python standard-library modules, except `models/train.py`, which may reference optional `sklearn`/`lightgbm`/`numpy` only via lazy imports (no top-level optional ML imports). `models/inference.py` must not import `sklearn` or `lightgbm` at all. Optional training paths raise clear `ImportError` messages when dependencies are missing.
5. **Copilot isolation:** copilot config defaults to disabled; `copilot.py` is the only core file mentioning `urllib`/`urlopen` outbound HTTP helpers; all other core modules are checked to have none.

Additional runtime tests in `tests/test_production.py` verify the health server only binds loopback hosts, serves read-only GET/HEAD endpoints, returns 405 for other methods (with bounded request-body drain), and 503 on unavailable state. Collector/queue/signing tests verify read-only input handling, bounded capacity/recovery, and tamper detection.

## 3. Network exposure review

- **Core library (`diodeguard/`):** no sockets or outbound network clients except opt-in `copilot.py`, which sends sanitized structured alert fields to an explicitly configured endpoint only when enabled with credentials.
- **Health endpoint (`scripts/health_server.py`):** outside core detection path. Uses stdlib `ThreadingHTTPServer`, rejects any bind host other than `127.0.0.1`, `localhost`, `::1`, supports only read-only `GET`/`HEAD` on `/health` and `/metrics`, returns `405` for other methods, drains request bodies up to 1 MiB, and caps error details. It has no authentication and must remain loopback-only; do not expose it to untrusted networks.
- **Dashboard (`dashboard/app.py`):** local Streamlit app; live mode is disabled unless `DIODEGUARD_PASSIVE_ADAPTER` points to a local passive metadata file, and it reads local files only. No outbound connections are opened.
- **Collector/worker/benchmark/stress/model scripts:** local file I/O and stdout JSON only.

## 4. Local data handling and integrity

- **Normalization/validation:** unknown/missing fields remain `None` and are listed in `missing_fields`; required alert fields and confidence semantics are validated before writing.
- **Bounded state:** event, key, history, fan-out, n-gram, buffer, queue, dedup, baseline, and sketch structures are bounded; overflow/eviction/drop counters are observable and degraded flags surface overload.
- **Atomic state writes:** checkpoints, collector checkpoints, queue sidecars, health state, retention rewrites, and signature manifests use temp file + atomic replace where applicable. Durable queue reports fsyncs complete records and recovers/truncates partial trailing records.
- **Collector:** read-only spool directory; never alters inputs. Partial JSONL lines are held until complete; malformed inputs increment counters and do not crash the collector.
- **Retention:** preserves retained alert lines verbatim, drops malformed/blank lines with counts, rotates numbered backups up to `max_backups`, and rewrites atomically.
- **Signing:** detached HMAC-SHA256 manifests include artifact name, byte size, SHA-256 digest, algorithm, timestamp, and key fingerprint; verification checks all fields with constant-time HMAC comparison. HMAC key handling: prefer `DIODEGUARD_SIGNING_KEY` or a permission-restricted key file over command-line `--key` (which may appear in shell history/process listings). HMAC is shared-secret integrity, not public-key identity attestation; protect keys and rotate/re-sign after compromise.
- **Model artifacts:** JSON only (no pickle or executable code loading); optional ML libraries are training-only; exported forest/GBDT trees are scored by bounded-step pure-Python traversals with cycle/step guards. Feature export preserves missing values as `null` and excludes payloads.
- **Health snapshots:** contain metrics/state summaries and error strings, not raw payloads or signing keys. Collector `last_error` includes filenames only.

## 5. Data minimization and claims

- Synthetic fixtures and synthetic traffic/feature generators are explicitly labeled as synthetic in docs, reports, and generated reports; synthetic metrics are not production accuracy.
- Heuristic confidence is labeled `heuristic_score_uncalibrated`; model scores are labeled uncalibrated or calibrated according to held-out calibration metadata. No code upgrades confidence semantics silently.
- Benchmark/stress reports declare limits and note that measured numbers are local, workload-specific, and not production capacity guarantees.
- Evidence constraints remain metadata-only; missing fields are not treated as zero unless a ratio's completeness condition is explicitly satisfied.

## 6. Residual risks and operational hardening recommendations

1. **Health endpoint/dashboard authentication:** the loopback health endpoint and Streamlit dashboard have no user authentication/RBAC. Keep bind addresses loopback/local-only, restrict host access, and place any remote access behind an explicitly reviewed enclave proxy (not part of this repo).
2. **Filesystem permissions:** alert evidence, checkpoints, queue files, models, and signing keys contain operational metadata. Run as a dedicated least-privilege user with restricted ACLs; apply OS-level disk encryption where required.
3. **Signing key management:** environment/file keys require secret management, rotation, and backups; HMAC cannot prove third-party identity. Pair with an enclave KMS/HSM or detached offline signing workflow if non-repudiation is required.
4. **Supply chain for optional ML:** installing `scikit-learn`/`lightgbm` adds third-party dependencies; pin/verify package sources and versions in environments that train those models. Inference remains pure Python on JSON artifacts.
5. **Parser robustness:** passive binary adapters perform bounds/truncation checks and count parse errors, but untrusted inputs should still be processed under OS resource limits and on hosts isolated from sensitive data. Adapters decode a defined metadata subset; unresolved templates/unknown IEs are skipped rather than misinterpreted.
6. **Retention/backup capacity:** backups grow with `max_backups`; monitor disk and configure retention limits appropriate for site policy. Rotation preserves old alert data in numbered backups until overwritten/removed by policy.
7. **Collector duplicate processing on modified binaries:** a binary whose size/hash changes is reprocessed (intentional). Keep completed captures immutable or move them out of spool after ingestion to avoid duplicate alerts.
8. **Optional copilot:** if explicitly enabled with external API credentials, only allowlisted structured alert fields are sent; review organizational policy/network egress controls before enabling. Core detection remains fully functional when disabled.
9. **No real production validation:** synthetic throughput/accuracy/benchmarks and tests validate code paths only. Perform site-specific validation, false-positive tuning, and capacity measurements on representative enclave hardware and traffic before relying on outputs operationally.

## 7. Review verification summary

Local regression at time of review: `python -m pytest -q` → **114 passed** (including the 5 safety boundary tests, adapter/collector/queue/signing/health/worker tests, and CLI/dashboard replay tests). No probes, blocking, decryption, enforcement, or return channel exists; remote GitHub push/PR merge is an external closeout step pending authentication.
