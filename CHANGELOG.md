# Changelog

All notable releases of **DiodeGuard** are documented here. See [GitHub Releases](https://github.com/jiten-core/P15/releases) for downloadable Windows packages and SHA-256 checksums.

## [v2.10.0] — 2026-12-24
- **Pure-Python C2 periodicity features** (`diodeguard/features.py`, `diodeguard/models/bundle.py`): added `pair_interval_autocorr` (lag `1..6` normalized autocorrelation) and `pair_gap_mad_ratio` (robust MAD/median gap ratio) with zero `numpy`/`scipy` dependencies.
- **High-speed 1 Gbps+ ingest guide & config:** added `docs/HIGH_SPEED_INGEST.md` and `docs/runtime_config.sharded.example.json` (upstream Zeek/Suricata + 5-tuple hash sharding across N workers).
- **Docs cleanup & standardization:** unified `README.md`, added `docs/README.md`, `LICENSE` (MIT), `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, and removed duplicate scratch docs.

## [v2.9.0] — 2026-12-23
- **Unified Hybrid SOC** (`web/src/App.tsx`, `web/src/components/MonitorTab.tsx`): removed separate Simple/Expert mode toggle; added plain-English status strip (`Your Network Looks Safe Right Now`) and **CAN see / NEVER sees** transparency strip directly inside **Monitor** while keeping all 5 expert tabs intact.
- **Long-running self-recovery** (`api/live_capture.py`): automatic `tshark` restart (up to 5 retries with 2.0s backoff) on unexpected exit.
- **One-click installer** (`install.ps1 -InstallAll`, `install.sh`): auto-installs missing Python 3.12, Node.js LTS, and Wireshark via `winget`, creates `.venv`, installs `requirements.txt`, builds `web/dist/` if missing, initializes `var/` folders, and runs preflight.

## [v2.8.3] — 2026-12-23
- **Mobile hotspot false-positive fixes** (`diodeguard/detectors.py`): under `balanced_live` / `public_high_noise`, ignores HTTPS server-reply keepalives (`443 → ephemeral`), IPv6 `fe80:` / `ICMPv6` NDP frames, and normal DNS-53 lookups after CDN browsing (`connection_failure_ratio < 0.4`).
- Added regression tests in `tests/test_noise_reduction.py` (**`241 passed`**).

## [v2.8.2] — 2026-12-23
- **Hotfix:** added missing `import json` in `dashboard/logic.py` (fixed HTTP 500 on `/api/overview` and `/api/stream` when `var/state/health.json` exists) + regression test `test_read_real_sensor_status_parses_health_json`.

## [v2.8.1] — 2026-12-23
- **Real benign high-rate negatives** (`scripts/build_real_bundle.py`, `models_bundle/`): added `live_wifi.pcapng` (676 rows) and `mawi_2025_slice.pcap` (1,200 rows), raising dataset to **`11,596` rows (`83.44%` real)**.
- Dropped benign Wi-Fi ML false positives from **`88.2% → 0.00%`** (`0/676`, held-out `0/203`), unseen `MAWI-2025` (`2000..3000`) to **`0.00%`** (`0/1,000`), and `data/wire_demo.pcap` to **`2/71 (2.82%)`**.

## [v2.8.0] — 2026-12-23
- **Domain-invariant per-class ML features** (`CLASS_FEATURE_WHITELIST` in `diodeguard/models/bundle.py`): removed dataset-shortcut leakage (`dst_port`, `missing_bytes_*`, `*_is_estimate`, `window_seconds`, `ARP`/`ICMP`, raw TLS hashes, cross-class leakage), cutting `wire_demo.pcap` ML flags by **69%** (`26/71 → 8/71`).
- **Live capture perf fixes:** moved SHA-256 JSONL disk writes outside `self.lock`, pruned `rate_buckets` once per second, and removed duplicate `_enriched_alerts()` in `get_overview()`.

## [v2.7.1] — 2026-12-23
- Fixed `"site can't be reached"` startup race (`scripts/start_soc.py` polls `/api/health` before opening browser).
- Fixed `worker: unreadable` on empty/partial `health.json` (`dashboard/logic.py`).
- Reduced SSE/UI lag (`1.0s` SSE interval + `3.0s` sensor cache).
- Fixed live incident triage filtering (`False Pos` / `Ack` / `Mute` update Monitor & charts immediately), `fmtDuration()` (`3m 60s → 4m`), and integer `unique_sources` text.

## [v2.7.0] — 2026-12-22
- Zero-filled rolling timeline, simplified sidebar (`Live Network`, `Full 6-Class Demo`, `Upload PCAP`), Nmap-style preset pills, and Wireshark-style `ip.src != ...` exclude pivot.

## [v2.6.0] — 2026-12-22
- Strict **46/46** zero-network core AST scan (moved `urllib.request` client out of `diodeguard/` into `api/copilot_client.py`), complete release zip packaging, and detector/UI polish from independent grill audit.

## [v2.5.0] — 2026-12-21
- Added 3 detection profiles (`standard`, `balanced_live`, `public_high_noise`), reversible Public Wi-Fi preset, composite risk ranking, and airy React + FastAPI Passive SOC redesign.
