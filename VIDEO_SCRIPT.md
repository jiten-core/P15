# DiodeGuard — 3-Minute Demo Video Script
## Team ThreatZero | Hack-a-Throne 2027

**Record at:** 1920×1080 or 1280×720 | MP4 format | Clear audio | Max 3 minutes

---

## Setup Before Recording

```powershell
# 1. Start the SOC console
.\start_soc.ps1
# Wait for browser to open at http://127.0.0.1:8000

# 2. Have these ready:
#    - Browser at http://127.0.0.1:8000  (React SOC)
#    - Terminal window (for CLI commands)
```

---

## Minute 1: Problem + Live Demo (0:00 – 1:00)

### 0:00 – 0:15 | Introduce the problem (voice over)
**Say:** "Critical infrastructure networks use data diodes — a one-way link with zero return path. 
Every existing SOC tool fails here because they need probes, handshakes, or inline blocking. 
DiodeGuard solves this: AI-based threat detection that is completely passive, reads only, 
and never touches the production network."

### 0:15 – 0:45 | Show the live SOC console
- Point to the top bar: **PASSIVE · NO DECRYPT · READ-ONLY** pill
- Point to the Sensor Health Strip (tshark, spool, zeek, suricata, worker, disk)
- Click **Heavy Lab Corpus** in the sidebar (12k labeled packets)
- Show the **Grouped Incidents Feed** — point to the ×count deduplication and **DG+S** badge

### 0:45 – 1:00 | Show one alert in detail
- Click an incident to expand it
- Click **Full Alert JSON** — show:
  - `schema_version`, `threat_class`, `confidence`, `evidence_features`
  - `metadata_only: true`, `payload_decrypted: false`
  - `prev_hash` (SHA-256 chain)
- **Say:** "Every alert carries forensic chain-of-custody. No payload bytes. Ever."

---

## Minute 2: Six Detectors + AI/ML (1:00 – 2:00)

### 1:00 – 1:20 | Show all 6 threat classes firing
- In the Incidents feed, scroll through to show:
  - `ddos` (SYN flood / UDP reflection)
  - `c2_beaconing` (slow periodic callback)
  - `dga_dns_tunnelling` (DGA domain)
  - `encrypted_session_anomaly` (JA3/JA4 hit)
  - `reconnaissance` (port sweep)
  - `data_exfiltration` (outbound ratio spike)
- **Say:** "Six threat classes, all from metadata only — no decryption."

### 1:20 – 1:40 | Wireshark-grade Explorer
- Click **Traffic & Captures** tab
- Show **Flows ↔ Packets** toggle
- Click **Follow Flow** on a row — show delta-t ms, packet sizes, **0 payload bytes stored**
- Type `dns` in the filter bar — show autocomplete and Protocol Hierarchy

### 1:40 – 2:00 | AI / ML Lab
- Click **AI / ML Lab** tab
- Show the model bundle stats: **Macro F1 0.9235, PR-AUC 0.9684**
- Show **production_accuracy_claim: false** disclaimer
- Click **Score Current Capture** — show per-class advisory scores

---

## Minute 3: Real Data + Proof (2:00 – 3:00)

### 2:00 – 2:20 | Benchmark & Safety panel
- Click **Benchmark & Safety** tab
- Show Safety Contract pills: **PASSIVE | NO DECRYPT | READ-ONLY | 226 TESTS**
- Show throughput: **5,025 ev/s (JSONL replay)**, **325.35 pkt/s raw PCAP / 925.58 Mbps represented (MAWI 2025)**
- Show **Local Storage Paths** table — all paths under D:\P15

### 2:20 – 2:40 | Chain of custody + advisories
- Go back to an alert — click **Advisory Mitigation**
- Show the nftables/iptables/Suricata/WinFW rule chip
- Click to copy — show `advisory_only: true, executed: false`
- Click **Manage Allowlist** — show the reversible mute + undo button

### 2:40 – 3:00 | CLI proof + closing
- Switch to terminal, run:
```powershell
python -m diodeguard.cli --input data/demo_flows.jsonl --output var/alerts.jsonl
```
- Show output: **10 alerts, 22 suppressed, 0 errors, 64 events processed**
- **Say:** "DiodeGuard: passive, metadata-only, AI-powered. 226 tests passing.
  Works behind any data diode. Team ThreatZero — Hack-a-Throne 2027."

---

## Quick Recording Tips
- Use OBS Studio or Windows Game Bar (Win+G) for screen recording
- Keep microphone close — judges need clear audio
- Don't rush — 3 minutes is enough to cover all key points
- The demo script maps exactly to the presentation slides
- GitHub repo: https://github.com/jiten-core/P15
