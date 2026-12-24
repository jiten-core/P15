# DiodeGuard

**Passive, metadata-only cyber threat detection for unidirectional IP traffic.**  
*"Intelligence out, nothing in."*  
**Team ThreatZero** · Hack-A-Throne 2027 · Problem Statement **P15** (*AI-Based Detection of Cyber Threats in Unidirectional IP Traffic*)

[![Release](https://img.shields.io/badge/release-v2.10.4-111827?style=flat-square)](https://github.com/jiten-core/P15/releases/tag/v2.10.4)
[![Tests](https://img.shields.io/badge/pytest-242%20passed-10b981?style=flat-square)](#verification)
[![Safety](https://img.shields.io/badge/core%20AST%20scan-46%2F46%20zero--network-10b981?style=flat-square)](docs/CONSTRAINTS.md)
[![License](https://img.shields.io/badge/license-MIT-3b82f6?style=flat-square)](LICENSE)

DiodeGuard monitors a **one-way** stream of IP traffic (SPAN/mirror port, hardware data diode, or local replay files) to detect, classify, and score **all 6 required cyber threats** in near real time — with **zero return path**, **zero payload decryption**, and **zero stored payloads**.

![DiodeGuard Passive SOC Console — LIVE NETWORK (Light Mode, Real Wi-Fi, 16,146 Packets, 0 False Alerts)](docs/screenshots/monitor_light.png)

---

## Architecture (Strictly One-Way)

```mermaid
flowchart LR
  subgraph PROD["Production Network (Untouchable)"]
    GW["Gateway / Peering Link"] --> TAP["SPAN / Mirror Port"]
  end

  DIODE["Hardware Data Diode\n(1-Way Only)"]
  TAP -- "Read-Only Copy" --> DIODE

  subgraph SIDECAR["Passive Sidecars (Outside Core)"]
    WS["Wireshark dumpcap / tshark\nZeek logs · Suricata eve.json"]
  end

  subgraph CORE["diodeguard/ Enclave Core (0 Sockets · 0 Payloads)"]
    ING["Read-Only Adapters\nPCAP/pcapng · NetFlow · IPFIX\nsFlow · Zeek · Suricata"]
    FEAT["Event-Time Windows\nSketches · C2 Autocorr · Baselines"]
    S1["Stage 1: Math + Intel\n6 Detectors · Tranco · 97 JA3"]
    S2["Stage 2: Pure-Python ML\nAdvisory · 83.44% Real Data"]
    OUT["SHA-256 Alerts + Offline Rules\n(advisory_only · executed: false)"]
    ING --> FEAT --> S1
    S1 -- "Clear Hit" --> OUT
    S1 -- "Ambiguous" --> S2 --> OUT
  end

  DIODE -- "ONE WAY ->" --> WS --> ING
  CORE -. "X NO RETURN PATH\n(No probes, handshakes, or auto-blocks)" .-> PROD

  SOC["Unified Hybrid React + FastAPI SOC\n127.0.0.1:8000 (REST + SSE Live Stream)"]
  OUT --> SOC
```

![DiodeGuard 16:9 Unidirectional Passive SOC Architecture](docs/screenshots/07_architecture_slide_16x9.jpg)

- **`diodeguard/`** — pure-stdlib core, **0 sockets, 0 subprocesses, 0 `urllib` imports, 0 LLM dependencies** (`46/46` files verified by `tests/test_safety.py`).
- **`api/` & `web/`** — loopback-only FastAPI + SSE server and React + Vite + TypeScript + Tailwind + Recharts SOC console (strictly **outside** `diodeguard/`).
- **`dashboard/`** — Streamlit fallback UI.
- **`companion/`** — optional out-of-band firewall companion example (dry-run by default; **outside** the monitoring enclave).

---

## Supported Platforms

| Platform | Status | How to Run | Live Capture & Sensors |
|---|---|---|---|
| **Windows 10 / 11 (64-bit)** | **Primary** | Double-click `DiodeGuard.exe` (auto-setup) | `tshark`/`dumpcap` + Npcap (`LIVE NETWORK`), Suricata `7.0.10` (`winget`), Zeek if WSL2 installed |
| **Linux (Ubuntu / Debian / etc.)** | **Supported** | `./install.sh` then `python3 scripts/start_soc.py --open-browser` | Native `dumpcap`/`tshark`, Suricata, and Zeek |
| **macOS (Intel / Apple Silicon)** | **Supported** | `./install.sh` then `python3 scripts/start_soc.py --open-browser` | `tshark`/`dumpcap` (via Homebrew Wireshark) |

## How to Run (Simple Step-by-Step)

### Option 1: Fresh Windows PC (Recommended — One `DiodeGuard.exe`)
1. **Download the latest release:** [**Download Latest Windows Zip**](https://github.com/jiten-core/P15/releases/latest) *(always points to the newest version — currently `v2.10.4`)* and **extract the entire zip** (do not run from inside the zip viewer).
2. **Double-click `DiodeGuard.exe`** *(first run only — if SmartScreen appears, click **More info -> Run anyway**)*. It automatically installs:
   - Python 3.12 (if missing) + `.venv` + slim SOC runtime (`requirements-soc.txt`, ~15 MB — zero `numpy`/`scikit-learn`/`streamlit` bloat).
   - **Microsoft Visual C++ Redistributable x64** (prevents Wireshark `1603` errors).
   - **Wireshark (`dumpcap` / `tshark`)** (retries interactively if silent install fails).
   - **Suricata `7.0.10`** (`OISF.Suricata` via `winget`, passive `eve.json` cross-sensor `DG+S`).
   - **Zeek** (only if a WSL2 Linux distro is already installed; skipped cleanly on normal Windows with zero WSL popup).
   - **Built in (zero install needed):** `NetFlow v5/v9`, `IPFIX`, `sFlow v5`, `PCAP`/`pcapng`, `Zeek`/`Suricata` readers, `JSONL` replay.
3. **One-time Npcap step (for `LIVE NETWORK` on Windows):**
   - Free Npcap cannot be bundled or installed via `winget` due to Npcap's license, so `DiodeGuard.exe` automatically opens [**https://npcap.com/#download**](https://npcap.com/#download) when Npcap is missing.
   - Click **I Agree -> Install**, then press **Enter** in the console *(if `LIVE NETWORK` doesn't start immediately in that first session, close the window and double-click `DiodeGuard.exe` once more)*.
4. **Every launch after:** `DiodeGuard.exe` skips setup and waits until `/api/health`, `/`, and `/api/overview` are ready, then opens **`http://127.0.0.1:8000`** straight into **`LIVE NETWORK`**.

```text
Extract zip -> Double-click DiodeGuard.exe
  -> Python + .venv + slim SOC deps (~15 MB)
  -> VC++ Redistributable x64 + Wireshark + Suricata (+ Zeek if WSL2)
  -> One-time Npcap step (auto-opens npcap.com -> Install -> relaunch if needed)
  -> Waits for 200 OK -> Opens http://127.0.0.1:8000 (LIVE NETWORK)
```

> **Note:** **Nmap** is intentionally never bundled or installed (active probing violates P15). Demo, Upload PCAP, and Spool-watch modes work even without Npcap.

> **Why are other files in the zip alongside `DiodeGuard.exe`?** `DiodeGuard.exe` is the launcher/setup wizard; keeping `diodeguard/`, `api/`, `web/dist/`, `models_bundle/`, `data/`, and `scripts/` visible keeps the core inspectable for the `46/46` zero-network AST check and allows CLI/Linux/macOS usage.

### Option 2: From Source (Windows PowerShell)
```powershell
git clone https://github.com/jiten-core/P15.git
cd P15
.\install.ps1 -InstallAll   # Auto-installs Python/Wireshark (winget) + slim deps
.\start_soc.ps1               # Waits until ready, then opens http://127.0.0.1:8000
```

### Option 3: Linux / macOS
```bash
git clone https://github.com/jiten-core/P15.git
cd P15
./install.sh
python3 scripts/start_soc.py --open-browser
```

### Option 4: CLI Demo Only (No UI Required)
```bash
python -m diodeguard.cli --input data/demo_flows.jsonl --output var/alerts.jsonl
```

### Quick Troubleshooting
- **`LIVE NETWORK` didn't appear right after installing Npcap:** Close the window and **relaunch `DiodeGuard.exe` once** (Windows needs a fresh process to see the new Npcap driver service). If it still shows Demo mode, **restart your PC once** and launch `DiodeGuard.exe` again.
- **Wireshark installer says exit code `1603` / reboot pending:** `DiodeGuard.exe` automatically upgrades VC++ Redistributable x64 first and retries interactively. If Windows already had a pending update (`MsiSystemRebootPending`), **restart your PC once** and run `DiodeGuard.exe --reset-setup`.
- **Port `8000` already in use (`Errno 10048`):** Run `stop_all.bat` or close the previous DiodeGuard window first.
- **Re-run first-time setup anytime:** `DiodeGuard.exe --reset-setup` *(optional dev/ML extras: `--dev-extras`)*.
- **First-launch error details:** Check `var/logs/setup.log`.
- **Streamlit fallback UI:** Run `.\start_soc.ps1 -Ui streamlit`.

---

## External Tools, Integrations & What Each One Does

All external tools sit strictly **outside** `diodeguard/` so the detection core stays pure, passive, and zero-network.

| Tool / Integration | Role in DiodeGuard | Required? | Where Wired |
|---|---|---|---|
| **Wireshark (`dumpcap` / `tshark`)** | Passive live packet capture into rotating `.pcapng` spool files + live header/DNS/SNI metadata streaming (supports Windows Npcap `DLT_NULL` loopback). | Optional (for live capture) | `scripts/capture_spool.py`, `api/live_capture.py`, `diodeguard/adapters/pcap.py` |
| **Suricata (`eve.json`)** | Passive cross-sensor alert ingestion & correlation (**`DG+S`** consensus badge when DiodeGuard and Suricata agree). | Optional | `diodeguard/adapters/suricata.py`, `diodeguard/correlator.py` |
| **Zeek (`conn`/`dns`/`ssl` logs)** | High-speed C/C++ upstream metadata extractor for 1 Gbps+ links (TSV/JSON logs tailed read-only with persisted header state). | Optional (1 Gbps+ recommended) | `diodeguard/adapters/zeek.py`, [docs/HIGH_SPEED_INGEST.md](docs/HIGH_SPEED_INGEST.md) |
| **NetFlow v5/v9 · IPFIX · sFlow v5** | Binary flow-export ingestion for enterprise routers/switches without packet mirroring. | Built-in | `diodeguard/adapters/` |
| **Safe Lab Testing (`loopback_lab.py` / WSL2 netns)** | Harmless local attack generation strictly targeting **`127.0.0.1`** or isolated no-internet netns (`10.99.0.0/24`) — zero packets leave the host. *(Never runs Nmap/floods against Wi-Fi, LAN, or external IPs.)* | Optional (testing) | `scripts/lab/loopback_lab.py`, `scripts/lab/wsl_netns_lab.sh`, [docs/VM_LAB_GUIDE.md](docs/VM_LAB_GUIDE.md) |
| **Loopback REST + SSE API (`api/server.py`)** | Local-only API (`127.0.0.1:8000`) serving the React SOC, filtered incidents, traffic explorer, ML evaluation, triage, allowlist, and offline rule downloads. | Built-in (Primary UI) | `api/server.py`, `api/state.py` |
| **Offline Firewall/IDS Rule Packs** | Generates copy/download-only advisory snippets for **`nftables`**, **`iptables`**, **`Suricata`**, and **`Windows Firewall`** (`advisory_only: true`, `executed: false`). | Built-in (Advisory only) | `diodeguard/exporters.py`, `GET /api/mitigation/pack/{fmt}` |
| **Optional LLM Copilot** | Structured-alert summarizer only (never a detector; disabled by default unless an API key is explicitly provided). | Optional (Off by default) | `api/copilot_client.py` (outside `diodeguard/`) |

### Key Loopback API Endpoints (`http://127.0.0.1:8000`)
| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health`, `/api/safety` | Server health & machine-readable passive safety contract |
| `GET` | `/api/overview` | Real KPIs, sensor health, 6-class counts, timeline, protocol mix |
| `GET` | `/api/stream` | Live Server-Sent Events (SSE) stream (`1.0s` interval) |
| `GET` | `/api/incidents?tab=actionable` | Risk-ranked grouped incidents (`actionable`, `baseline_learning`, `muted`, `escalated`, `all`) |
| `GET` | `/api/traffic?mode=flows\|packets&filter=...` | Wireshark-style metadata explorer (0 payload columns, syntax validation) |
| `GET` | `/api/traffic/flow/{flow_key}` | Follow Flow metadata stream (packet sizes, inter-arrival timing, 0 payloads) |
| `GET` | `/api/ml`, `POST /api/ml/score` | Shipped ML bundle report + live advisory capture scoring |
| `GET` | `/api/benchmark`, `/api/storage` | Measured benchmark reports & local on-disk storage layout |
| `POST` | `/api/triage` | Persist local analyst labels (`ack`, `false_positive`, `escalated`, `open`) |
| `GET/POST/DELETE` | `/api/allowlist` | Audited, reversible mute rules (`var/state/allowlist.json`) |
| `GET` | `/api/mitigation/pack/{fmt}` | Download offline `nftables` / `iptables` / `suricata` / `winfw` advisory pack |

---

## SOC Console Walkthrough (Matched Light & Dark Modes — `LIVE NETWORK`)

Every pair below was captured live in **`LIVE NETWORK`** mode (`tshark://iface-4` on real Wi-Fi, `SSE Live`, `0` payload bytes stored, `1440×900`) in both Light and Dark themes.

### 1. Unified Hybrid Monitor
| Light Mode | Dark Mode |
|---|---|
| ![Monitor Light](docs/screenshots/monitor_light.png) | ![Monitor Dark](docs/screenshots/monitor_dark.png) |

### 2. Alerts & Evidence (5 Tabs + Reversible Allowlist)
| Light Mode | Dark Mode |
|---|---|
| ![Alerts Light](docs/screenshots/alerts_light.png) | ![Alerts Dark](docs/screenshots/alerts_dark.png) |

### 3. Traffic & Captures (`Flows / Packets`, `0` Payload Bytes)
| Light Mode | Dark Mode |
|---|---|
| ![Traffic Light](docs/screenshots/traffic_light.png) | ![Traffic Dark](docs/screenshots/traffic_dark.png) |

### 4. AI / ML Lab (`11,596` Rows, `83.44%` Real)
| Light Mode | Dark Mode |
|---|---|
| ![AI ML Lab Light](docs/screenshots/ml_lab_light.png) | ![AI ML Lab Dark](docs/screenshots/ml_lab_dark.png) |

### 5. Optional Advisory LLM Copilot (Outside Core — `v2.10.1`)
| Light Mode | Dark Mode |
|---|---|
| ![LLM Copilot Light](docs/screenshots/llm_copilot_light.png) | ![LLM Copilot Dark](docs/screenshots/llm_copilot_dark.png) |

### 6. Benchmark & Safety (Storage & Safety Contract)
| Light Mode | Dark Mode |
|---|---|
| ![Benchmark Light](docs/screenshots/benchmark_safety_light.png) | ![Benchmark Dark](docs/screenshots/benchmark_safety_dark.png) |

Full gallery index (`1440×900`): [docs/screenshots/INDEX.md](docs/screenshots/INDEX.md)

---

## 6 Threat Classes Detected

| # | Threat Class (Exact Schema ID) | What It Looks For | Stage 1 Math/Intel | Stage 2 ML (Advisory) |
|---|---|---|---|---|
| a | `ddos` | SYN floods, UDP reflection/amplification, spoofed bursts | Rolling 1s/10s/60s rates, entropy, QUIC/HTTPS guard | **F1 `0.992`**, FPR `0.000` |
| b | `c2_beaconing` | Periodic check-ins toward few destinations | Inter-arrival mean/CV, `pair_interval_autocorr`, MAD ratio | **F1 `0.746`**, FPR `0.018` |
| c | `dga_dns_tunnelling` | Random DGA domains & DNS tunneling | Entropy, Tranco 100k bigram, eTLD+1 allowlist | **F1 `0.994`**, FPR `0.000` + GBDT |
| d | `encrypted_session_anomaly` | Suspicious TLS/QUIC metadata (no decrypt) | `JA3`/`JA4`/`JA3S`, 97 abuse.ch hashes, QUIC headers | **F1 `0.684`**, FPR `0.010` *(synth)* |
| e | `reconnaissance` | Port scans & host sweeps | Rolling fan-out (ignores server replies & DNS-53 CDN) | **F1 `0.992`**, FPR `0.000` |
| f | `data_exfiltration` | Asymmetric outbound volume bursts | Out/in byte ratio, Welford z-score, volume floors | **F1 `1.000`**, FPR `0.000` *(synth)* |

Three built-in detection profiles: **`standard`** (fixtures & golden tests), **`balanced_live`** (home Wi-Fi / mobile hotspot), and **`public_high_noise`** (shared campus/airport/govt Wi-Fi).

---

## Honest Numbers (Throughput & ML)

> **`production_accuracy_claim: false`** — all numbers below are local measured results on named hardware (Windows 11 / Python 3.15), never claimed as target-enclave production accuracy.

### Throughput (Kept Strictly Separate)
- **Pipeline replay (pre-parsed JSONL):** **`~5,025 ev/s`** sustained (`p95 = 0.41 ms`, `867 KB` RAM) on `data/demo_flows.jsonl`.
- **Single-core raw Python PCAP parser:** **`325.35 pkt/s`** (`p95 = 4.40 ms`, `56.8 MB` RAM) tested on a **`1.063s` slice of a `~926 Mbps` MAWI 2025 ISP link** (`147,778` packets).
- **Real Wi-Fi `.pcapng`:** **`~2,785 pkt/s`** (`676` packets, `0` parse errors).
- **Scaling to 1 Gbps+:** run Zeek/Suricata C/C++ extraction upstream + sharded workers — see [docs/HIGH_SPEED_INGEST.md](docs/HIGH_SPEED_INGEST.md).

### ML Bundle (`models_bundle/` — `11,596` rows, **`83.44%` real**)
- **Two-Stage Hybrid Pipeline:** Stage 1 deterministic math + offline intel (`Tranco`, `97 JA3` hashes) handles clear hits immediately; Stage 2 runs **trained, calibrated ML models** only on ambiguous/borderline flows (advisory only — never overwrites Stage 1 alerts).
- **Trained Offline, Pure-Python at Runtime:** Models are trained offline with `scikit-learn` / `LightGBM` (`6` per-class logistic classifiers + `DGA` GBDT `60` trees + `Exfil` IsolationForest) and exported to plain JSON (`~260 KB`). Runtime inference needs **zero** ML libraries inside `diodeguard/`.

| Source | Type | Rows | Used For |
|---|---|---:|---|
| **Stratosphere IoT-23** (6 captures) | Real | 4,600 | `ddos`, `reconnaissance`, `c2_beaconing`, benign |
| **CTU-13 Scenario 10** (Rbot) | Real | 1,600 | `ddos` (800) + benign university flows (800) |
| **Real 25-Family DGA Pool** (`real-dga-674k`) | Real | 1,600 | `dga_dns_tunnelling` + benign DNS |
| **MAWI 2025 ISP Backbone** (`mawi_2025_slice.pcap`) | Real | 1,200 | High-rate benign negatives |
| **Live Wi-Fi Capture** (`live_wifi.pcapng`) | Real | 676 | Single-source HTTPS benign negatives |
| **Heavy Wire Corpus** (`heavy_labeled.pcap`) | Synthetic | 1,920 | `encrypted_session_anomaly`, `data_exfiltration`, same-source benign |

- **Macro held-out validation (`3,479` rows, domain-invariant per-class features):** **F1 `0.9012`** · **PR-AUC `0.8810`** · **Precision `0.9244`** · **Recall `0.8810`** · **FPR `0.0046`**.
- **Unseen real-traffic FPR checks:** `live_wifi.pcapng` **`0/676 (0.00%)`** · held-out last 30% **`0/203 (0.00%)`** · unseen `MAWI-2025` (`2000..3000`) **`0/1,000 (0.00%)`** · `data/wire_demo.pcap` **`2/71 (2.82%)`**.
- **Pure-Python inference:** zero runtime `scikit-learn`/`torch` dependency (`dga_gbdt.json`, 202 KB, `0.0` sklearn parity). Full details in [docs/MODEL_CARD.md](docs/MODEL_CARD.md).

### Optional Advisory LLM Copilot (BYO API Key or Local Model)
- **Strictly outside `diodeguard/`** (`api/copilot_client.py`) — the detection core stays **100% zero-LLM and zero-network** (`46/46` AST-clean).
- **Disabled by default** — DiodeGuard detects all 6 threat classes with zero LLM API key required.
- **Configure right in the UI:** Open **AI / ML Lab -> Optional Advisory LLM Copilot (Outside Core)** to connect a local model (**Ollama**, **LM Studio**) or any OpenAI-compatible API (**OpenAI**, **OpenRouter**, **Groq**, **Gemini**, or **Custom URL**).
- **Local & safe:** Saved locally in `var/state/llm_config.json` with API keys masked in responses (`GET/POST/DELETE /api/llm/config`, `POST /api/llm/test`). Strictly advisory only — summarizes structured alerts, never replaces Stage 1/2 detection, and never sends packet payloads.

---

## Documentation Hub

Everything is organized under [`docs/`](docs/README.md):

| Doc | Summary |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | One-way pipeline, adapters, enclave boundary, and SOC architecture |
| [docs/CONSTRAINTS.md](docs/CONSTRAINTS.md) | 1-page P15 constraint compliance audit with test evidence |
| [docs/MODEL_CARD.md](docs/MODEL_CARD.md) | Exact dataset provenance, domain-invariant features, CIC rejection test, and per-class ML metrics |
| [docs/HIGH_SPEED_INGEST.md](docs/HIGH_SPEED_INGEST.md) | 1 Gbps+ upstream Zeek/Suricata + sharded worker deployment |
| [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) | Threat model, 46/46 zero-network AST boundary, and loopback review |
| [docs/PROBLEM_STATEMENT.md](docs/PROBLEM_STATEMENT.md) | Exact mapping to the P15 problem statement requirements |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Preflight, worker runtime, retention, signing, and health ops |
| [docs/TAD.md](docs/TAD.md) | Deep Technical Architecture Document |
| [docs/VM_LAB_GUIDE.md](docs/VM_LAB_GUIDE.md) | Safe isolated no-internet WSL2 / VM multi-host lab guide |

---

## Verification

```bash
python -m pytest --ignore=grill_lab -q   # 242 passed, 1 warning (includes 46/46 AST safety scan)
cd web && npm run build                  # 0 TypeScript / Vite errors
```

---

## Team ThreatZero (Hack-A-Throne 2027 — Problem Statement P15)

Built by **Team ThreatZero** (4 × 1st-year Diploma IT students) for Hack-A-Throne 2027, Problem Statement **P15** (*AI-Based Detection of Cyber Threats in Unidirectional IP Traffic*).

---

## Roadmap
- Replace remaining **`1,920` synthetic rows (`16.56%`)** with real labeled TLS 1.3 / QUIC malware & enterprise exfiltration PCAPs (then evaluate optional 1D-CNN).
- Optional opt-in live `.pcapng` ring-file partial-EOF tolerance in `SpoolCollector` (keeping static PCAP tests strict).
- Optional auth/RBAC, KMS/HSM signing, and automated TLS cert rotation if deployed beyond loopback.

---

## Community & License
[MIT License](LICENSE) · [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md)
