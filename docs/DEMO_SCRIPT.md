# Three-minute Golden Path

Preparation (once, from repository root):

```bash
pip install -r requirements.txt
python -m pytest -q
streamlit run dashboard/app.py
```

All demo traffic is the deterministic synthetic fixture `data/demo_flows.jsonl` (64 events). Confidence values are uncalibrated heuristic detector scores, not proof of compromise. DiodeGuard is passive/read-only: no probes, handshakes, decryption, blocking, or return channel.

1. **0:00–0:25 — Establish the constraint.** Show the architecture diagram in `docs/TAD.md` and state: read-only metadata in, explainable alerts out; one-way enclave boundary; core detection is deterministic and independent of any LLM. Mention the safety tests in `tests/test_safety.py` scan core modules for forbidden network/crypto/control imports, enforce stdlib-only core with lazy optional ML imports, and verify no outbound HTTP helpers outside the opt-in copilot.
2. **0:25–0:55 — Start replay.** In the dashboard sidebar choose **Replay (synthetic fixture)**; click **Start/Resume** (set replay speed to 20 events/tick for a quick run). Point out the replay badge, source label `synthetic-replay`, processed events/64, events/sec, pending lag/last processing ms, and alerts updating. Emphasize the banner: synthetic simulated traffic, not production.
3. **0:55–1:25 — DDoS / reconnaissance.** Open **Timeline** and **Alert feed**. Filter by `ddos` and `reconnaissance`. Show evidence for DDoS (rolling 1s/10s/60s flows, unique sources with `unique_sources_is_estimate` flag, source entropy) and reconnaissance (source host/port fan-out over scan windows). Mention deduplication status/key and that repeated alerts were suppressed.
4. **1:25–1:55 — C2 beaconing / DNS anomaly.** Select a `c2_beaconing` alert and inspect evidence: inter-arrival mean/CV, pair flow count, destination-set size. Select the `dga_dns_tunnelling` alert and show query length, entropy, n-gram rarity, record-type mix, and `metadata_only: true`.
5. **1:55–2:25 — Exfiltration + encrypted metadata.** Show the `data_exfiltration` alert with outbound/inbound ratio and sustained window evidence, then the `encrypted_session_anomaly` alert with TLS fingerprint prevalence/novelty, correlated signals, `metadata_only: true`, and `payload_decrypted: false`. Open **Evidence detail** to show exact feature JSON, missing fields, detector/model version, first/last seen, and confidence semantics. Optionally run the local-only advisory copilot summary.
6. **2:25–3:00 — Reliability reveal.** Show **Traffic behavior** plots (rate, directional bytes, DNS length/entropy, scan fan-out, beacon intervals), then **Benchmark panel** or run:

```bash
python -m diodeguard.cli --input data/demo_flows.jsonl --output alerts.jsonl
python scripts/benchmark.py --input data/demo_flows.jsonl
```

Show schema-valid JSONL alerts covering all six classes (10 alerts, 22 duplicates suppressed) and the measured benchmark report. Disclose measured local values honestly (single pass ~10.2k events/sec; sustained repeat 156× ~5.0k events/sec with run-to-run variation; high-diversity 20k synthetic corpus ~0.7k events/sec; all local synthetic, not production guarantees) and restate: explainable intelligence stays inside the monitoring enclave with no route back to the protected network.

## Extended roadmap walkthrough (optional, after the 3 minutes)

These short commands demonstrate the post-MVP increments end-to-end using local, synthetic data only:

```bash
# 1) Adapter coverage: explicit/auto formats for PCAP, NetFlow v5/v9, IPFIX, sFlow
python -m diodeguard.cli --help   # --input-format auto|jsonl|pcap|netflow|ipfix|sflow
python scripts/collect.py --spool-dir spool --checkpoint spool/collector.json --output alerts.jsonl --once

# 2) Checkpoint/resume
python -m diodeguard.cli --input data/demo_flows.jsonl --output alerts.jsonl --checkpoint-out state.json
python -m diodeguard.cli --input data/demo_flows.jsonl --output alerts.jsonl --checkpoint-in state.json

# 3) Model increment: feature export, per-class bundle + evaluation report
python -m diodeguard.models.export --input data/demo_flows.jsonl --output features.jsonl
python scripts/train_models.py --output-dir models_bundle --synthetic-samples-per-class 120 --epochs 400
```

Disclose that bundle/metric numbers from the synthetic generator are fixture-only and not production accuracy, and optional scikit-learn/LightGBM paths require those packages to train (exported trees score in pure Python without them).

```bash
# 4) Production increment demo: spool -> worker -> checkpoint/health/retention -> signed artifacts
python scripts/example_operations.py --output-dir ops_demo
# Or run the worker with the sample config and local paths:
python scripts/run_worker.py --config docs/runtime_config.example.json --cycles 3
# Read-only loopback health/metrics endpoint (separate terminal):
python scripts/health_server.py --state var/health.json --port 8787

# 5) Stress/overload demonstration (drop accounting + bounded state)
python scripts/stress_benchmark.py --events 20000 --buffer-capacity 64 --max-events 512 --max-keys 256
```

Highlight that the operations demo shows spool byte-offset tailing across cycles, an atomic pipeline checkpoint, health state, alert retention, and HMAC-SHA256 signature verification. Note the health endpoint is loopback-only and read-only; optional `--token-file`/`DIODEGUARD_HEALTH_TOKEN` and user-supplied `--tls-cert`/`--tls-key` can be added for local auth/TLS, but without a token it is unauthenticated local-only. The collector/worker never open outbound sockets.

```bash
# 6) Real-world readiness increment (all local files, synthetic/sample inputs)
# Zeek ingestion + strict validation report
python -m diodeguard.cli --input var/zeek/dns.log --input-format zeek --output var/alerts.jsonl
python scripts/validate_data.py --input var/zeek/dns.log --output var/reports/validation.json --strict
# Local SIEM export (CEF/ECS/CSV/JSONL; no network)
python scripts/export_alerts.py --input var/alerts.jsonl --output var/exports/alerts.cef --format cef --append
# Preflight, service definition render (never installed), and synthetic soak check
python scripts/preflight.py --config docs/runtime_config.example.json
python scripts/render_service.py --config docs/runtime_config.example.json --output var/service/diodeguard.service --kind systemd
python scripts/soak_test.py --events 2000 --output var/reports/soak.json
```

Emphasize that validation label metrics depend on supplied labels and are not production accuracy claims, soak metrics are local synthetic checks only, service renderers never install/elevate anything, and all new components preserve the passive/read-only, metadata-only, no-payload boundary.

## Demo reliability
- The fixture is deterministic and committed; replay is incremental event-by-event with bounded feature state.
- Core alerting/dashboard work offline without API keys; copilot is opt-in with local fallback.
- Clearly label traffic as synthetic and scores as heuristic; never fake benchmark numbers, accuracy, or production integrations.
- All roadmap demos are local-only: no probes, no blocking, no decryption, no outbound callbacks.
