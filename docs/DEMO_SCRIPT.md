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

## 3-Minute Golden Path Walkthrough (`v2.10.0` — Stay Under 2:55)

1. **0:00–0:48 — Problem, Safety Boundary & Live Wi-Fi Proof (`Monitor` tab)**
   - Briefly show the one-way architecture diagram (no probes, no decryption, no inline blocking) and all 6 threat classes.
   - Point out the top bar: active mode (`LIVE NETWORK` / `LIVE SPOOL`), `Live` SSE pill, compact **`Sensors OK`** dropdown pill, single **Time Window** selector, `PASSIVE · NO DECRYPT · READ-ONLY` pill, `⌘K` search, and Dark/Light toggle.
   - Show the **unified hybrid `Monitor`** (plain-English `"Your Network Looks Safe Right Now"` status strip + bottom **CAN see / NEVER sees** strip — no mode toggle needed!), **Profile** pills (`Home Wi-Fi` / `Public Wi-Fi` / `Demo`), and point out **`0` actionable false alarms** on live Wi-Fi & mobile hotspot backed by **`241 passed`** tests (46/46 zero-network core AST scan in `tests/test_safety.py`).

2. **0:48–1:30 — Heavy Lab Corpus, Risk Ranking & Slide-Over Drawer**
   - Click **Heavy Lab Corpus** (`standard` profile) → show the borderless 4-KPI strip, 1-line clickable MITRE strip, monochrome traffic curve + bottom alert histogram (zero confetti), **Protocol Mix** donut, and **Alerts by Class** horizontal bar.
   - Click a row in **Top Actionable Incidents** (`×count`, duration, **`DG+S`** badge, 1-line `Why`) to open the **slide-over Advisory Action drawer** showing `risk_score`, `triggered_rule`, **Why/Next**, `METADATA ONLY · NOT DECRYPTED`, **Full Alert JSON** toggle, **`False Pos` → `Undo` toast**, **`Ack`**, and offline `nftables`/`iptables`/`Suricata`/`WinFW` copy+download chips (`advisory_only: true, executed: false`).

3. **1:30–2:05 — Alerts & Evidence + Wireshark-Grade Explorer**
   - Open **Alerts & Evidence**: click a MITRE pill pivot, show the **5 incident tabs** (`Actionable · Baseline · Muted · Escalated · All`), **`Visibility`** legend (kept vs. discarded at ingest), and reversible **Allowlist** drawer (incl. **Public Wi-Fi Preset** toggle).
   - Click **`Follow Flow`** to jump into **Traffic & Captures**: full-width table, `Flows ↔ Packets` toggle, quick chips (`quic`), invalid filter syntax border, collapsible **Trend Charts**, slide-over **Conversations** and **Metadata Inspector** (`0 payload bytes`).

4. **2:05–2:55 — AI / ML Lab, Benchmark & Close**
   - Open **AI / ML Lab**: show **`models_bundle/`** (`11,596` rows, **`83.44%` real**, Macro F1 **`0.9012`**, **`0.00%` FPR** on real Wi-Fi & unseen MAWI-2025, `production_accuracy_claim: false`), Two-Stage Cascade telemetry, **DGA GBDT** (25 families, `0.0` sklearn parity), and click **`Score Current Capture`**.
   - Open **Benchmark & Safety**: show **`~5,025 ev/s` JSONL** (`p95 = 0.41 ms`), **`325.35 pkt/s` raw Python PCAP** (on a `1.063s` slice of a `~926 Mbps` MAWI 2025 ISP link), Safety Contract pills, and **Local Storage Paths** under `D:\P15`.
   - End on *"DiodeGuard `v2.10.0` — intelligence out, nothing in."*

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
