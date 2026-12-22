# DiodeGuard (P15) — Agent Guide

## Architecture Boundary (Non-Negotiable)
- `diodeguard/` is strictly passive, read-only, metadata-only, zero-socket, and zero-LLM-dependency. Verified by `tests/test_safety.py` (AST scan).
- `api/` (FastAPI loopback SOC) and `companion/` (optional out-of-band gateway firewall example, NOT part of the monitoring enclave) live strictly **outside** `diodeguard/`.
- Active allowlist path is `var/state/allowlist.json` (`var/allowlist.json` is legacy fallback only).

## Key Directories
- `diodeguard/` — core streaming pipeline, adapters (`jsonl`, `pcap`/`pcapng`, `netflow`, `ipfix`, `sflow`, `zeek`, `suricata`), detectors, pure-Python ML inference
- `api/` — FastAPI + SSE server (`http://127.0.0.1:8000`, loopback-only)
- `web/` — React 19 + Vite + TypeScript + Tailwind + Recharts SOC console
- `dashboard/` — Streamlit fallback UI
- `companion/` — optional standalone admin-side firewall companion (dry-run by default; requires `--apply --confirm`)
- `models_bundle/` — shipped per-class JSON models + `dga_gbdt.json` + `evaluation_report.json`
- `var/reports/` — benchmark, ablation, soak, validation, and full test matrix JSON reports

## Common Commands
- Install deps: `pip install -r requirements.txt` (or `.\install.ps1` / `./install.sh`)
- Run tests: `python -m pytest -q`
- CLI demo: `python -m diodeguard.cli --input data/demo_flows.jsonl --output var/alerts.jsonl`
- Start primary SOC (Windows): `.\start_soc.ps1` (Streamlit fallback: `.\start_soc.ps1 -Ui streamlit`)
- Build frontend: `cd web && npm run build`
- Full verification matrix: `python scripts/run_full_matrix.py`

## Threat Class Names (Exact Schema)
Use these exact identifiers everywhere (UI, docs, PPT, video):
- `ddos`
- `c2_beaconing`
- `dga_dns_tunnelling`
- `encrypted_session_anomaly`
- `reconnaissance`
- `data_exfiltration`

## Known Gotchas & Honesty Rules
- Never store packet payloads or decrypt TLS/QUIC. Keep missing fields as `None` (never coerce to `0`).
- Always distinguish **synthetic JSONL throughput** (`~5,025 ev/s`, `p95 = 0.41 ms`) from **raw single-core Python PCAP parsing** (`325.35 pkt/s`, `925.58 Mbps` represented on `mawi_2025_slice.pcap`).
- Always keep `production_accuracy_claim: false` disclosures intact and report synthetic vs real dataset shares honestly (`models_bundle/`: 9,720 rows, 80.25% real, 19.75% synthetic).
- Stage 1 deterministic rules detect all 6/6 classes on `data/demo_flows.jsonl`; Stage 2 ML bundle is advisory/complementary (currently flags 1/6 on the tiny 64-event demo fixture per `var/reports/ablation.json`).
