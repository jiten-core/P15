# DiodeGuard

**Passive, metadata-only cyber threat detection for unidirectional IP traffic.**  
*"Intelligence out, nothing in."*

[![Release](https://img.shields.io/badge/release-v2.10.0-111827?style=flat-square)](https://github.com/jiten-core/P15/releases/tag/v2.10.0)
[![Tests](https://img.shields.io/badge/pytest-241%20passed-10b981?style=flat-square)](#verification)
[![Safety](https://img.shields.io/badge/core%20AST%20scan-46%2F46%20zero--network-10b981?style=flat-square)](docs/CONSTRAINTS.md)
[![License](https://img.shields.io/badge/license-MIT-3b82f6?style=flat-square)](LICENSE)

DiodeGuard monitors a **one-way** stream of IP traffic (mirror/SPAN port, hardware data diode, or replay files) to detect, classify, and score **all 6 required cyber threats** in near real time — with **zero return path**, **zero payload decryption**, and **zero stored payloads**.

![DiodeGuard Passive SOC Console](docs/screenshots/monitor_dark.png)

| Live Wi-Fi (Light, `0` False Alerts) | Incident Advisory Drawer | AI / ML Lab (`83.44%` Real) |
|---|---|---|
| ![Monitor Light](docs/screenshots/monitor_light.png) | ![Incident Drawer](docs/screenshots/incident_drawer_dark.png) | ![AI ML Lab](docs/screenshots/ml_lab_dark.png) |

| Alerts & Evidence | Traffic & Captures (0 Payloads) | Benchmark & Safety |
|---|---|---|
| ![Alerts Dark](docs/screenshots/alerts_dark.png) | ![Traffic Dark](docs/screenshots/traffic_dark.png) | ![Benchmark Dark](docs/screenshots/benchmark_safety_dark.png) |

---

## Architecture (Strictly One-Way)

```mermaid
flowchart LR
  subgraph PROD["Production Network (Untouchable)"]
    GW["Gateway / Peering Link"] --> TAP["SPAN / Mirror Port"]
  end

  DIODE["Hardware Data Diode\n(1-Way Only)"]
  TAP -- "Read-Only Copy" --> DIODE

  subgraph CORE["diodeguard/ Enclave Core (0 Sockets · 0 Payloads)"]
    ING["Adapters\nPCAP/pcapng · NetFlow · IPFIX\nsFlow · Zeek · Suricata"]
    FEAT["Event-Time Windows\nSketches · C2 Autocorr · Baselines"]
    S1["Stage 1: Math + Intel\n6 Detectors · Tranco · 97 JA3"]
    S2["Stage 2: Pure-Python ML\nAdvisory · 83.44% Real Data"]
    OUT["SHA-256 Alerts + Offline Rules\n(advisory_only · executed: false)"]
    ING --> FEAT --> S1
    S1 -- "Clear Hit" --> OUT
    S1 -- "Ambiguous" --> S2 --> OUT
  end

  DIODE -- "ONE WAY ->" --> ING
  CORE -. "X NO RETURN PATH\n(No probes, handshakes, or auto-blocks)" .-> PROD

  SOC["Unified Hybrid React + FastAPI SOC\n127.0.0.1:8000 (SSE Live Stream)"]
  OUT --> SOC
```

- **`diodeguard/`** — pure-stdlib core, **0 sockets, 0 subprocesses, 0 `urllib` imports, 0 LLM dependencies** (`46/46` files verified by `tests/test_safety.py`).
- **`api/` & `web/`** — loopback-only FastAPI + SSE server and React + Vite + TypeScript + Tailwind + Recharts SOC console (strictly **outside** `diodeguard/`).
- **`dashboard/`** — Streamlit fallback UI.
- **`companion/`** — optional out-of-band firewall example (dry-run by default; outside the monitoring enclave).

---

## Quick Start (3 Commands)

**Windows (PowerShell):**
```powershell
.\install.ps1 -InstallAll   # Installs Python/Node/Wireshark (via winget if missing), .venv & deps
.\start_soc.ps1               # Starts loopback API + React SOC at http://127.0.0.1:8000
```

**Linux / macOS:**
```bash
./install.sh
python3 scripts/start_soc.py
```

**CLI Demo (No UI Needed):**
```bash
python -m diodeguard.cli --input data/demo_flows.jsonl --output var/alerts.jsonl
```

---

## 6 Threat Classes Detected

| # | Threat Class (Exact Schema ID) | What It Looks For | Stage 1 Math/Intel | Stage 2 ML (advisory) |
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

### Throughput (Kept Strictly Separate!)
- **Pipeline replay (pre-parsed JSONL):** **`~5,025 ev/s`** sustained (`p95 = 0.41 ms`, `867 KB` RAM) on `data/demo_flows.jsonl`.
- **Single-core raw Python PCAP parser:** **`325.35 pkt/s`** (`p95 = 4.40 ms`, `56.8 MB` RAM) tested on a **`1.063s` slice of a `~926 Mbps` MAWI 2025 ISP link** (`147,778` packets).
- **Real Wi-Fi `.pcapng`:** **`~2,785 pkt/s`** (`676` packets, `0` parse errors).
- **Scaling to 1 Gbps+:** run Zeek/Suricata C/C++ extraction upstream + sharded workers — see [docs/HIGH_SPEED_INGEST.md](docs/HIGH_SPEED_INGEST.md).

### ML Bundle (`models_bundle/` — `11,596` rows, **`83.44%` real**)
| Source | Type | Rows | Used For |
|---|---|---:|---|
| **Stratosphere IoT-23** (6 captures) | Real | 4,600 | `ddos`, `reconnaissance`, `c2_beaconing`, benign |
| **CTU-13 Scenario 10** (Rbot) | Real | 1,600 | `ddos` (800) + benign university flows (800) |
| **Real 25-Family DGA Pool** (`real-dga-674k`) | Real | 1,600 | `dga_dns_tunnelling` + benign DNS |
| **MAWI 2025 ISP Backbone** (`mawi_2025_slice.pcap`) | Real | 1,200 | High-rate benign negatives |
| **Live Wi-Fi Capture** (`live_wifi.pcapng`) | Real | 676 | Single-source HTTPS benign negatives |
| **Heavy Wire Corpus** (`heavy_labeled.pcap`) | Synthetic | 1,920 | `encrypted_session_anomaly`, `data_exfiltration`, same-source benign |

- **Macro held-out validation (`3,479` rows, domain-invariant per-class features):** **F1 `0.9012`** · **Precision `0.9244`** · **Recall `0.8810`** · **FPR `0.0046`**.
- **Unseen real-traffic FPR checks:** `live_wifi.pcapng` **`0/676 (0.00%)`** · held-out last 30% **`0/203 (0.00%)`** · unseen `MAWI-2025` (`2000..3000`) **`0/1,000 (0.00%)`** · `data/wire_demo.pcap` **`2/71 (2.82%)`**.
- **Pure-Python inference:** zero runtime `scikit-learn`/`torch` dependency (`dga_gbdt.json`, 202 KB, `0.0` sklearn parity).

---

## Documentation Hub

Everything is organized under [`docs/`](docs/README.md):

| Doc | Summary |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | One-way pipeline, adapters, enclave boundary, and SOC architecture |
| [docs/CONSTRAINTS.md](docs/CONSTRAINTS.md) | 1-page P15 constraint compliance audit with test evidence |
| [docs/MODEL_CARD.md](docs/MODEL_CARD.md) | Full dataset provenance, feature selection, and per-class ML metrics |
| [docs/HIGH_SPEED_INGEST.md](docs/HIGH_SPEED_INGEST.md) | 1 Gbps+ upstream Zeek/Suricata + sharded worker deployment |
| [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) | Threat model, zero-network AST boundary, and loopback review |
| [docs/PROBLEM_STATEMENT.md](docs/PROBLEM_STATEMENT.md) | Exact mapping to the P15 problem statement requirements |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Preflight, worker runtime, retention, signing, and health ops |
| [docs/TAD.md](docs/TAD.md) | Deep Technical Architecture Document |
| [docs/VM_LAB_GUIDE.md](docs/VM_LAB_GUIDE.md) | Safe isolated no-internet WSL2 / VM multi-host lab guide |
| [docs/screenshots/](docs/screenshots/) | UI screenshots and architecture slide |

---

## Verification

```bash
python -m pytest --ignore=grill_lab -q   # 241 passed, 1 warning (includes 46/46 AST safety scan)
cd web && npm run build                  # 0 TypeScript / Vite errors
```

---

## Roadmap
- Replace remaining **`1,920` synthetic rows (`16.56%`)** with real labeled TLS 1.3 / QUIC malware & enterprise exfiltration PCAPs (then evaluate optional 1D-CNN).
- Optional opt-in live `.pcapng` ring-file partial-EOF tolerance in `SpoolCollector` (keeping static PCAP tests strict).
- Optional auth/RBAC, KMS/HSM signing, and automated TLS cert rotation if deployed beyond loopback.

---

## Community & License
[MIT License](LICENSE) · [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md)

Built by **Team ThreatZero** (Hack-A-Throne 2027 — Problem Statement P15).
