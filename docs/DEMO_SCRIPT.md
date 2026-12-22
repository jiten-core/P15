# DiodeGuard — Live Demo Script (3–5 Minutes)

## One-Command Launch (Primary: React + FastAPI Passive SOC)

```powershell
# First-time setup (Windows)
.\install.ps1

# Launch React + FastAPI Passive SOC on http://127.0.0.1:8000
.\start_soc.ps1
# Alternatives: double-click start_all.bat, run dist\DiodeGuard.exe, or Streamlit fallback:
.\start_soc.ps1 -Ui streamlit
```

All data stays locally under the repo folder (`var/state/`, `var/spool/`, `var/uploads/`, `var/exports/`, `var/reports/`, `models_bundle/`) — zero cloud, zero outbound sockets in `diodeguard/`, zero payloads stored.

---

## 3-Minute Golden Path Walkthrough

1. **0:00–0:30 — Safety Boundary & Live Wi-Fi Proof (`Monitor` tab)**
   - Point out the top bar: active mode (`LIVE NETWORK · 1-WAY`), real Sensor Health Strip (`tshark`, `spool`, `zeek`, `suricata`, `worker`, `disk`), `PASSIVE · NO DECRYPT · READ-ONLY` pill, `⌘K` Quick Search, and Dark/Light toggle.
   - Show live traffic scrolling on your own Wi-Fi/Ethernet via the monochrome rate curve + stacked alert histogram strip (zero floating scatter confetti). Point out **`0` false DDoS alerts** on normal HTTPS browsing.
   - Mention AST safety enforcement (`tests/test_safety.py`, **`226 passed`** total).

2. **0:30–1:15 — Real Multi-Sensor Lab (`Heavy Lab Corpus`)**
   - Click **Heavy Lab Corpus** in the left sidebar (`12,000`-packet labeled corpus + Suricata `eve.json`).
   - Show the **Grouped Incidents Consensus Feed** (`×count`, duration, **`DG+S`** cross-sensor badge) and the **3×2 MITRE ATT&CK sparkline grid**.
   - On **Selected Incident · Advisory Action**, click **`JSON`** to show the **Full Standardized Alert JSON** modal (`schema_version: 1.0`, `metadata_only: true`, `payload_decrypted: false`).
   - Click **`Ack`** (saved locally to `var/state/feedback.jsonl`) and **`Mute`** (saved reversibly to `var/state/allowlist.json`), then click one offline mitigation chip (`nftables` / `iptables` / `Suricata` / `WinFW` — copy + download, `advisory_only: true, executed: false`).

3. **1:15–1:55 — Structured Alert Schema & Admin Visibility (`Alerts & Evidence` tab)**
   - Expand **`Admin Visibility`** to show clearly what a network admin **can see** (headers, flags, DNS names, TLS `JA3`/`JA4`/`JA3S`, timing/sizes) vs. **never sees** (decrypted HTTPS, passwords, payloads, hex dumps).
   - Switch sub-tabs (`Actionable` · `Muted / Allowlisted` · `Escalated` · `All`), open **Manage Allowlist**, and click **`Undo`** to show instant reversibility.
   - Toggle **`Structured Fields` ↔ `Full Alert JSON`**, copy or download `.json`, and click **`Filtered JSONL`** (also saved locally under `var/exports/`).

4. **1:55–2:30 — Wireshark-Grade Metadata Explorer (`Traffic & Captures` tab)**
   - Click **`Follow Flow`** on an incident (or pick a row in Traffic & Captures) to show ordered packet timing (`Δt ms`), packet-size spark-bar, and **`0 payload bytes stored`**.
   - Click a segment of the **Protocol Hierarchy** stacked bar (`TCP` · `TLS` · `QUIC` · `DNS`), toggle **`Flows (5-tuple) ↔ Packets (raw)`**, click a quick chip (`quic`), type an invalid expression (`unknown_field == 123`) to show the red syntax validation border + hint, and open **`Conversations`**.

5. **2:30–3:00 — AI / ML Lab & Benchmark / Storage Proof**
   - Open **AI / ML Lab**: show **`models_bundle/`** (`9,720` rows, **`80.25%` real**, Macro F1 **`0.9235`**, `production_accuracy_claim: false`), Two-Stage Cascade telemetry, **DGA GBDT** (25 real families, `0.0` sklearn parity), and click **`Score Current Capture`**.
   - Open **Benchmark & Safety**: show measured throughput (**MAWI 2025 `925.58 Mbps` represented**, `p95 = 4.40 ms`), the **Safety Contract** pill row, and the **Local Storage Paths** table showing every on-disk path under `D:\P15`.

---

## Optional Air-Gap & Safe Lab Add-Ons
- **Tier 2 Windows Loopback Lab (zero packets leave PC):**
  ```powershell
  python scripts/lab/loopback_lab.py --capture
  ```
  Select **Live Spool** in the UI to inspect `var/spool/loopback_lab.pcapng` (`ddos`, `c2_beaconing`, `reconnaissance` detected on `127.0.0.1`).
- **Tier 3 Isolated WSL2 Multi-Host Lab:** see [VM_LAB_GUIDE.md](VM_LAB_GUIDE.md).
- **CLI Replay & Validation:**
  ```powershell
  python -m diodeguard.cli --input data/demo_flows.jsonl --output var/alerts.jsonl
  python scripts/validate_data.py --input var/spool/live_wifi.pcapng --strict
  ```
