# Three-minute Golden Path

Preparation (once, from repository root) — plug and play:

```bash
pip install -r requirements.txt
python -m pytest -q
python scripts/run_demo.py            # regenerates capture/bundle if missing, starts dashboard, opens browser
```

Windows judges can double-click `run_demo.bat` instead. Manual fallback: `streamlit run dashboard/app.py`.

Two demo inputs: `data/wire_demo.pcap` (71 genuine wire-format packets: DNS, TLS ClientHello, QUIC Initial, SYN burst, beacons — open the same file in Wireshark to cross-check the packets DiodeGuard parses) and the deterministic synthetic fixture `data/demo_flows.jsonl` (64 events, used for the remaining alert classes and replay controls). Confidence values are uncalibrated heuristic detector scores, not proof of compromise. DiodeGuard is passive/read-only: no probes, handshakes, decryption, blocking, or return channel.

1. **0:00–0:25 — Establish the constraint.** Show the architecture diagram in `docs/TAD.md` and state: read-only metadata in, explainable alerts out; one-way enclave boundary; core detection is deterministic and independent of any LLM. Mention the safety tests in `tests/test_safety.py` scan core modules for forbidden network/crypto/control imports, enforce stdlib-only core with lazy optional ML imports, and verify no outbound HTTP helpers outside the opt-in copilot. Click the sun/moon icon at the top of the sidebar once to show light/dark mode flipping together.
2. **0:25–0:55 — One-click wire-network demo.** Click **Load wire-network demo** in the sidebar (sets Local capture to `data/wire_demo.pcap` and finishes the replay). Point out the plain status items in the app bar (mode with a live dot while running, passive-only, no decryption, heuristic scores), processed events/71, events/sec, pending lag/last processing ms, KPI cards (71/71, 8 alerts, 3 classes), and the replay-complete banner. Mention the sidebar controls (**Pause**, **Reset**, **Step 1 event**, **Finish replay**, tick interval), the 5,000-event dashboard display cap, and that the identical packets open in Wireshark — DiodeGuard reads the same file passively. Emphasize the banner: local file replay, no packets sent or modified.
3. **0:55–1:25 — DDoS / C2 / DNS on wire packets.** Open **Monitor** (severity mix, alerts by class, confidence/severity-scaled **Alert timeline**) and **Alerts & Evidence**. Show the DDoS alert evidence (rolling 1s/10s/60s flows, unique sources with `unique_sources_is_estimate` flag, source entropy), the `c2_beaconing` alert (inter-arrival mean/CV, pair flow count), and the `dga_dns_tunnelling` alert (query length, entropy, n-gram rarity, record-type mix, `metadata_only: true`). Mention deduplication status/key and that repeated alerts were suppressed (56 suppressed on the wire capture).
4. **1:25–1:55 — Evidence detail.** In **Alerts & Evidence**, inspect one alert fully: feature JSON, provenance/deduplication, missing fields, detector/model version, first/last seen, confidence semantics; optionally run the local-only advisory copilot summary or download filtered alerts as JSONL. Then switch the source to **Demo replay (synthetic fixture)** and **Finish replay** to show the remaining classes: `data_exfiltration` (outbound/inbound ratio, sustained windows) and `encrypted_session_anomaly` (TLS fingerprint prevalence/novelty, correlated signals, `payload_decrypted: false`), plus reconnaissance fan-out evidence.
5. **1:55–2:30 — Wireshark-style traffic view + filters.** Load the wire demo again and open **Traffic & Captures**: entity/throughput summary, top destinations, then type Wireshark-style display filters in the explorer — `quic` (1 of 71), `dns.qry.name contains a8f3`, `tcp.dstport == 443`, `ip.src == 198.51.100.10`. Note there are no payload columns by design. Optionally set the source to **Passive adapter snapshot** with `DIODEGUARD_PASSIVE_ADAPTER` pointing at a spool copy and enable **Auto-refresh when the file changes** to show diode-fed updates landing without a click.
6. **2:30–3:00 — ML model + reliability reveal.** Open **AI / ML Lab**: show the shipped on-disk bundle (`models_bundle/`, see `docs/MODEL.md`), click **Score loaded replay/capture with this bundle**, and read the flagged table plus bundle-vs-heuristic agreement line (advisory only, never alters heuristic alerts). The **Synthetic ML simulation** below it trains an in-memory bundle for comparison. Finish in **Benchmark & Safety** or run the CLI below; restate measured-vs-claimed honesty (step below).

```bash
python -m diodeguard.cli --input data/demo_flows.jsonl --output alerts.jsonl
python scripts/benchmark.py --input data/demo_flows.jsonl
```

Show schema-valid JSONL alerts covering all six classes (10 alerts, 22 duplicates suppressed) and the measured benchmark report. Disclose measured local values honestly (single pass ~10.2k events/sec; sustained repeat 156× ~5.0k events/sec with run-to-run variation; high-diversity 20k synthetic corpus ~0.7k events/sec; all local synthetic, not production guarantees) and restate: explainable intelligence stays inside the monitoring enclave with no route back to the protected network.

## Extended roadmap walkthrough (optional, after the 3 minutes)

These short commands demonstrate the post-MVP increments end-to-end using local, synthetic data only:

```bash
# 1) Adapter coverage: explicit/auto formats for PCAP/pcapng, Zeek, NetFlow v5/v9, IPFIX, sFlow
python -m diodeguard.cli --help   # --input-format auto|jsonl|pcap|netflow|ipfix|sflow|zeek
python scripts/collect.py --spool-dir spool --checkpoint spool/collector.json --output alerts.jsonl --once

# 2) Checkpoint/resume
python -m diodeguard.cli --input data/demo_flows.jsonl --output alerts.jsonl --checkpoint-out state.json
python -m diodeguard.cli --input data/demo_flows.jsonl --output alerts.jsonl --checkpoint-in state.json

# 3) Model increment: feature export, per-class bundle + evaluation report, synthetic simulation
python -m diodeguard.models.export --input data/demo_flows.jsonl --output features.jsonl
python scripts/train_models.py --output-dir models_bundle --synthetic-samples-per-class 120 --epochs 400
python scripts/simulate_ml.py --input data/demo_flows.jsonl --report var/reports/ml_simulation.json --samples-per-class 20 --epochs 40 --max-records 64
```

Disclose that bundle/metric numbers from the synthetic generator are fixture-only and not production accuracy, and optional scikit-learn/LightGBM paths require those packages to train (exported trees score in pure Python without them). The simulation CLI/report (`production_accuracy_claim: false`) is an advisory mechanics demo trained on generated synthetic feature distributions; scores on replay snapshots are not calibrated probabilities or production accuracy and never alter heuristic alerts.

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

```bash
# 7) Wireshark capture support: classic PCAP or pcapng, read-only metadata replay
python -m diodeguard.cli --input sample.pcapng --input-format auto --output var/pcapng_alerts.jsonl
```

In the dashboard sidebar choose **Upload Wireshark capture** (`.pcap`/`.pcapng`/`.cap`) or **Local capture / export**; uploaded bytes are staged as a content-hashed local temp copy under a 100 MiB cap and parsed as passive metadata only. Open **Traffic & Captures** to show the Wireshark-style metadata explorer (display filters such as `quic`, `ip.src == 198.51.100.10`, `tcp.dstport == 443`; no payload columns). The shipped `data/wire_demo.pcap` opens in Wireshark itself — cross-check any packet there against the explorer row. Regenerate or scale it locally with `python scripts/make_wire_capture.py --extra-packets 5000` (dashboard replay display caps at 5,000 events with an explicit truncation warning; use the CLI/worker for full volumes). Never describe this as live capture, interface sniffing, or decryption.

## Demo reliability
- The fixture is deterministic and committed; replay is incremental event-by-event with bounded feature state.
- Core alerting/dashboard work offline without API keys; copilot is opt-in with local fallback.
- Clearly label traffic as synthetic and scores as heuristic; never fake benchmark numbers, accuracy, or production integrations. ML Lab simulation results are advisory-only and must be shown with their synthetic-simulation disclosure.
- Dashboard source controls are local files only (demo fixture, local path, uploaded capture copy, configured passive snapshot, or alert JSONL); no live interface capture or outbound calls.
- All roadmap demos are local-only: no probes, no blocking, no decryption, no outbound callbacks.

## Winning 5-Minute Stage Air-Gap Move
1. Turn **Airplane Mode / disconnect Wi-Fi** right in front of the judges (localhost stays active).
2. Click **Load wire-network demo** → show all alerts, **MITRE ATT&CK pill**, **Export offline mitigation rule pack** (`nftables`/`iptables`/`Suricata`/`Windows Firewall`), and **Correlate alerts with passive Suricata eve.json**.
3. Click **Load live spool (live_wifi.pcapng)** → prove **676 real Wi-Fi packets** run cleanly with **0 false-positive alerts**.
4. Open **AI / ML Lab** → switch between `models_bundle/`, `var/corpus/models_bundle_heavy/`, and `var/datasets/models_bundle_iot23/` (**IoT-23 Mirai**: `ddos` F1 `0.9937`, `c2_beaconing` F1 `0.9674`).
5. Open **Benchmark & Safety** → click **Verify hash chain** to prove forensic chain-of-custody integrity.
6. See full 12-slide outline and Q&A sheet in `docs/PITCH_DECK.md`.
