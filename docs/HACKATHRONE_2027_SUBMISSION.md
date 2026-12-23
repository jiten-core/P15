# HACK-A-THRONE 2027 — Screening Round Submission Kit (DiodeGuard `v2.7.1`)

**Problem Statement:** *AI-Based Detection of Cyber Threats in Unidirectional IP Traffic*  
**Project:** **DiodeGuard (`v2.7.1`)** — *"Intelligence out, nothing in."*  
**Repository & Release:** `https://github.com/jiten-core/P15` · https://github.com/jiten-core/P15/releases/tag/v2.7.1

> **Honesty notice:** Every metric below is reproduced locally in this repository (`production_accuracy_claim: false`). Never claim target-enclave production accuracy on public or lab datasets.

---

## 1. Quick Screening Compliance Checklist

- [ ] **Team size:** 4 or 5 members (if 5, Member 5 **must** be a 1st-year student; ≥1 first-year earns bonus points).
- [ ] **Official PPT template (DO NOT upload the custom 12-slide pitch PDF):** Downloaded from Hack-a-Throne 2027 form — **do not delete or rearrange required slides**.
- [ ] **Presentation export:** **PDF only, ≤ 10 MB**.
- [ ] **Demo video:** **≤ 3:00 min** (aim for **`2:50–2:55`**), 1080p, clear audio, **≤ 10 GB**.
- [ ] **Exact match:** Problem statement name, `v2.7.1` metrics, and 6 threat classes match across Form, PDF, Video, and GitHub.
- [ ] **GitHub repo:** Public (`https://github.com/jiten-core/P15`).
- [ ] **Payment proof:** ₹500 refundable screenshot (PDF/image, ≤ 10 MB). Pay **once**. Team leader joins WhatsApp after submit.

---

## 2. Copy-Paste Slide Content (Slides 1–6)

> Paste each block into the **matching required slide** of the official Hack-a-Throne 2027 template. Keep bullets concise — pair with the Mermaid diagrams in Section 3 and 1–2 real screenshots of `http://127.0.0.1:8000`.

### Slide 1 — Title / Team / Problem Statement
- **Title:** **DiodeGuard (`v2.7.1`)**
- **Subtitle:** *AI-Based Detection of Cyber Threats in Unidirectional IP Traffic*
- **Tagline:** *"Intelligence out, nothing in."*
- **Key Strip:** `Passive · Read-Only · Metadata-Only · No Decryption · Zero Return Path · Streaming`
- **Footer:** Problem Statement: AI-Based Detection of Cyber Threats in Unidirectional IP Traffic · Team: ThreatZero · GitHub: `github.com/jiten-core/P15`

### Slide 2 — Problem Understanding & Real-World Constraints
**Headline:** *Standard SOC tools fail behind a hardware data diode.*

- Critical-infrastructure operators mirror gateway/peering traffic through **one-way data diodes** into air-gapped monitoring enclaves.
- **Hard physical constraints (must be proven, not ignored):**
  1. **Read-only ingest** — zero probes, zero handshakes, zero return packets, zero inline auto-blocking.
  2. **No decryption** — TLS/QUIC analyzed strictly from unencrypted metadata (`JA3`/`JA4`/`JA3S`, `SNI`, sizes, timing).
  3. **Streaming, not batch** — alerts fire as packets arrive with bounded RAM/state, not after file completion.
  4. **Real-world noise** — busy shared/campus/govt Wi-Fi floods naive detectors with mDNS, QUIC/443, CDN DNS, and server-reply false positives.
  5. **Forensic integrity** — standardized JSON alerts with explainable evidence and chain of custody.

*Visual:* Paste **Diagram A (One-Way Data Diode Boundary)** from Section 3.

### Slide 3 — Proposed Solution: DiodeGuard `v2.7.1`
**Headline:** *Six streaming threat detectors + hybrid ML + calm, ranked incidents — strictly one-way.*

- **Detects all 6 required threats (a–f) in near real time:**
  - **(a) DDoS & UDP reflection:** SYN floods, spoofed-source entropy, reflector ports (`53,123,161,389,1900,11211`), QUIC-safe gating, cold-start warm-up.
  - **(b) Botnet C2 beaconing:** Inter-arrival mean/CV periodicity + byte consistency (ignores pure ACKs, NTP, tiny keepalives, mDNS).
  - **(c) DGA & DNS tunneling:** Entropy + Tranco Top-100k bigram perplexity + eTLD+1 CDN allowlist + **25-family pure-JSON DGA GBDT**.
  - **(d) Encrypted malware (no decrypt):** `JA3`/`JA4`/`JA3S` correlation, **97 real abuse.ch SSLBL hashes**, QUIC long/short headers, timing/size shape.
  - **(e) Recon & port scanning:** Rolling host/port initiation fan-out (ignores pure ACKs & UDP `53/123/443` server replies).
  - **(f) Data exfiltration:** Out/in ratio + sustained volume floors (`5 MB` / `25 MB` live) + Welford baseline + benign-only `IsolationForest`.
- **Actionable intelligence (never active blocking):** Plain-English `why_it_fired` + `suggested_next_step`, composite risk ranking, SHA-256 `prev_hash` forensic chain, and **advisory-only** offline rule packs (`nftables`, `iptables`, `Suricata`, `WinFW` — `executed: false`).

### Slide 4 — Technical Architecture & Innovation
**Headline:** *AST-enforced zero-socket core + Two-Stage Hybrid AI + 3 Deployment Profiles.*

- **Two-Stage Hybrid Engine:** Stage 1 deterministic math + offline intel (`tranco_ngram.json`, `ja3_blocklist.json`) bypasses ML on clear hits; Stage 2 runs **zero-dependency pure-Python ML** (`models_bundle/`, `dga_gbdt.json` `0.0` sklearn parity).
- **3 Real-World Detection Profiles:**
  - `standard` — synthetic fixtures & golden regressions.
  - `balanced_live` — home Wi-Fi / mobile hotspot.
  - `public_high_noise` — busy campus/airport/govt Wi-Fi (+ reversible **Public Wi-Fi Infrastructure Allowlist** preset).
- **Multi-Sensor Passive Ingest:** `PCAP/pcapng` (incl. Windows `DLT_NULL`), `NetFlow v5/v9`, `IPFIX`, `sFlow v5`, `Zeek`, and **Suricata `eve.json`** → cross-sensor consensus (`DG` / `DG+S` / `DG+Z+S`).
- **Airy React + FastAPI Loopback SOC (`127.0.0.1:8000`):** SSE live stream, monochrome curve + alert histogram (zero confetti), 5 incident tabs (`Actionable · Baseline · Muted · Escalated · All`), Wireshark-grade Explorer (`Flows ↔ Packets`, `Follow Flow`, `0` payloads), slide-over drawers, Undo toast.

*Visual:* Paste **Diagram B (Two-Stage Streaming Pipeline)** from Section 3.

### Slide 5 — Measured Results, Real Data & Proof of Feasibility
**Headline:** *Tested on real malware datasets, real ISP backbone traffic, and live Wi-Fi — honestly disclosed.*

| Metric / Proof | Measured Result | Source |
|---|---|---|
| **Shipped ML Bundle (`models_bundle/`)** | **9,720 rows (80.25% real:** 4,600 IoT-23 + 1,600 CTU-13 S10 + 1,600 real DGA + 1,920 wire PCAP) · **122 features** · **Macro F1 `0.9235`** · **PR-AUC `0.9684`** · **FPR `0.0049`** | Chronological 70/30 split (`production_accuracy_claim: false`) |
| **Pure-JSON DGA GBDT (`202 KB`)** | Seen (21 fam) **F1 `0.846`** · Unseen LOFO (4 fam) **F1 `0.534`** · **`FPR ≤ 1%`** · **`0.0`** sklearn parity | `models_bundle/dga_gbdt.json` |
| **Sustained Throughput (JSONL)** | **~5,025 ev/s** · **`p95 = 0.41 ms`** · `867 KB` RAM (peak soak `7.3 MB`) | `data/demo_flows.jsonl` (156× repeat) |
| **Real ISP Backbone (MAWI 2025)** | **147,778 pkts** · **`325.35 pkt/s`** raw PCAP (**`925.58 Mbps` represented**) · **`p95 = 4.40 ms`** · `56.8 MB` RAM | `var/reports/mawi_bench.json` |
| **Live Noise Reduction** | Shared live Wi-Fi: **`89 → 0` actionable** (`2` muted) · `live_wifi.pcapng`: **`0`** · `heavy_labeled.pcap`: **`170 → 85 (-50%) → 33 (-80.6%)`** · `mawi_2025` (10k): **`10 → 5 (-50%)`** | Live `tshark` & PCAP benchmark |
| **Automated Safety & Test Suite** | **`238/238` pytest passed** (46/46 zero-network core AST scan `test_safety.py`, golden `test_schema.py`, live triage filtering, benign hotspot/public-Wi-Fi & 6/6 positive attack tests) · **`npm run build` exit 0** | CI + local Windows 11 run |

### Slide 6 (Optional — Team's Choice) — One-Command Launch, Safe Lab & Honest Roadmap
**Headline:** *Runs today with one click — and we are transparent about what comes next.*

- **Shipped & downloadable (`v2.7.1`):** `.\install.ps1` → `.\start_soc.ps1` / `start_all.bat` / standalone **`DiodeGuard.exe`** (all data strictly local in `var/`).
- **Safe 3-Tier Testing Lab (never attacks external networks):**
  1. **Tier 1:** 12,000-packet `heavy_labeled.pcap` + Suricata `eve.json` (`DG+S` consensus).
  2. **Tier 2:** Windows `127.0.0.1` loopback live capture (`DLT_NULL`, `291` pkts → `ddos`/`c2`/`recon`).
  3. **Tier 3:** Isolated no-internet WSL2 netns topology (`10.99.0.0/24`).
- **Known Limitations & Next Steps (Honest Engineering):**
  - Replace remaining **`19.75%` synthetic rows** (`encrypted_session_anomaly`, `data_exfiltration`) with real labeled TLS 1.3/QUIC malware & enterprise exfil PCAPs (then evaluate optional 1D-CNN).
  - Add upstream Zeek/Suricata or horizontal sharding for sustained **1 Gbps+** links (single-core Python PCAP parses `~325 pkt/s` raw).
  - No built-in auth/RBAC because the console is strictly loopback-only (`127.0.0.1`).

---

## 3. Mermaid Diagrams (Paste into https://mermaid.live → Export PNG/SVG for Slides)

### Diagram A — One-Way Data Diode Boundary (Slide 2)
```mermaid
flowchart LR
  subgraph PROD["Production / Critical Infra Network"]
    GW["Gateway / Peering Link"]
    TAP["SPAN / Mirror Port"]
    GW --> TAP
  end

  DIODE["Hardware Data Diode\n(1-Way Optical / Read-Only)"]
  TAP -- "Metadata / PCAP Copy Only" --> DIODE

  subgraph ENCLAVE["DiodeGuard Air-Gapped Enclave (0 Sockets)"]
    ING["Read-Only Adapters\nPCAP · NetFlow · IPFIX · sFlow · Zeek · Suricata"]
    CORE["Pure-Python Detection Core\nNo Decrypt · No Payloads · Bounded RAM"]
    OUT["SHA-256 Chained Alerts\n+ Offline Advisory Rule Packs"]
    ING --> CORE --> OUT
  end

  DIODE -- "ONE WAY ONLY" --> ING
  CORE -. "X  NO RETURN PATH\n(No probes, handshakes, or auto-blocks)" .-> PROD

  UI["Localhost React SOC\n127.0.0.1:8000 (SSE)"]
  OUT --> UI
```

### Diagram B — Two-Stage Hybrid Streaming Pipeline (Slide 4)
```mermaid
flowchart TD
  SRC["Passive Stream\nPCAP/pcapng · NetFlow · IPFIX · sFlow · Zeek · Suricata"]
  NORM["Normalize & Discard Payloads\nJA3/JA4/JA3S · QUIC · DNS · Flags · Timing"]
  FEAT["Bounded Event-Time Windows + Sketches\nTTL · LinearCountingSketch · Welford Baseline"]
  PROF["Detection Profile Gate\nstandard | balanced_live | public_high_noise"]
  S1["Stage 1: Math + Offline Intel\n6 Detectors · Tranco 100k · 97 abuse.ch JA3"]
  S2["Stage 2: Pure-Python ML (Advisory)\n9,720-Row Bundle · DGA GBDT · IForest"]
  CORR["Cross-Sensor Correlator (DG+Z+S)\n+ Risk Ranking + Audited Allowlist"]
  SINK["JSONLAlertSink (SHA-256 prev_hash)\n+ Offline nftables/iptables/Suricata/WinFW"]
  SOC["React + FastAPI SOC (127.0.0.1:8000)\nActionable · Baseline · Muted · Escalated · All"]

  SRC --> NORM --> FEAT --> PROF --> S1
  S1 -- "Clear Hit (ML Bypassed)" --> CORR
  S1 -- "Ambiguous / Telemetry" --> S2 --> CORR
  CORR --> SINK --> SOC
```

---

## 4. Timestamped 2:55 Demo Recording Script (Max Allowed: 3:00!)

**Prep before hitting Record:**
- Browser: Chrome/Edge at **`1440×900`**, Dark mode, already open to **`http://127.0.0.1:8000`**, zoom `100%`, bookmarks bar hidden.
- Check live Wi-Fi streaming works (`Live` SSE pill visible).
- Close unrelated notifications/apps. Record **1080p**, crisp mic, speak slightly faster than casual conversation.

| Time | Screen / Click | Voiceover Cue |
|---|---|---|
| `0:00–0:20` | **Slide 1 + Diagram A** | "Hi, we're *[Team]*, presenting **DiodeGuard** for *AI-Based Detection of Cyber Threats in Unidirectional IP Traffic*. Behind a hardware data diode, you have **one direction only** — no probes, no handshakes, no TLS decryption, no auto-blocking." |
| `0:20–0:45` | **Diagram B** (quick flash of 6 threats + `v2.7.1`) | "DiodeGuard enforces that strictly: our core package is pure Python with **zero sockets, zero subprocesses, and zero stored payloads**, verified by AST tests in **238 passing pytest checks** (46/46 core files clean). It detects all 6 required threats using a Two-Stage Hybrid engine across 3 real-world profiles." |
| `0:45–1:20` | **Monitor tab (`Live Network`, `balanced_live`)** | "Here is the live React + FastAPI console on `127.0.0.1:8000`, streaming metadata from our own Wi-Fi right now — zero payloads, compact **Sensors OK** dropdown, **Live** SSE pill. Before our noise-reduction fixes, shared campus Wi-Fi triggered 89 noisy alerts from mDNS and DNS replies; with `balanced_live` and the reversible **Public Wi-Fi preset**, it drops to **0 actionable false alarms**." *(Toggle preset briefly → Undo toast)* |
| `1:20–2:00` | **Switch source → `Heavy Lab Corpus` (`standard`) → Click incident row** | "Now let's load our 12,000-packet **Heavy Lab Corpus** correlated with Suricata `eve.json`. You get a borderless KPI strip, clickable MITRE counts, a pure monochrome rate curve with bottom alert bars — zero confetti — plus **Protocol Mix** and **Alerts by Class**. Clicking any ranked incident opens this slide-over drawer with `risk_score`, `triggered_rule`, plain-English **Why/Next**, `METADATA ONLY`, **Ack**, **False Pos** with a 5-second **Undo** toast, and **advisory-only** offline `nftables`/`iptables`/`Suricata`/`WinFW` packs (`executed: false`)." |
| `2:00–2:25` | **Alerts & Evidence → `Follow Flow` → Traffic & Captures** | "**Alerts & Evidence** separates `Actionable`, `Baseline`, `Muted`, `Escalated`, and `All`, with a **Visibility** legend proving what's never stored. Clicking **Follow Flow** jumps straight into our Wireshark-grade explorer — `Flows ↔ Packets`, `quic` filter chip, syntax validation, packet-size shape, and **0 payload bytes**." |
| `2:25–2:55` | **AI / ML Lab → Benchmark & Safety → Close** | "In **AI / ML Lab**, our shipped `models_bundle/` uses **9,720 rows (80.25% real IoT-23, CTU-13, and 25-family DGA)**, Macro F1 **0.9235**, `0.0`-parity pure-JSON GBDT, and explicitly flags `production_accuracy_claim: false`. **Benchmark & Safety** shows **925.58 Mbps represented** on real **MAWI 2025** ISP traffic (`p95 = 4.40 ms`), all local storage paths, and our SHA-256 chain. **DiodeGuard `v2.7.1` — intelligence out, nothing in.** Thanks!" |

---

## 5. High-Probability Judge Q&A (Short, Winning Answers)

1. **"How do we know you didn't break the one-way rule?"**  
   `tests/test_safety.py` AST-scans every file in `diodeguard/` and fails CI if `socket`, `requests`, `httpx`, `subprocess`, `cryptography`, or blocking terms appear. The React/FastAPI UI lives outside `diodeguard/` and binds strictly to `127.0.0.1`.
2. **"How do you catch malware inside HTTPS/QUIC without decryption?"**  
   We inspect unencrypted handshake metadata only (`JA3`, `JA4`, `JA3S`, `SNI`, QUIC header version/DCID length), check **97 real abuse.ch SSLBL hashes**, and correlate timing/packet-size anomalies. Payload bytes are discarded at ingest (`payload_decrypted: false`, `payload_bytes_stored: 0`).
3. **"Why not just use Suricata or train one big classifier on CICIDS2017?"**  
   Signatures miss slow beacons and novel anomalies; a single batch classifier misses low-rate DNS/recon and fails streaming. DiodeGuard combines **6 streaming behavioral detectors + offline intel + calibrated pure-Python ML**, and correlates Suricata `eve.json` for `DG+S` consensus.
4. **"What happens on noisy campus/public Wi-Fi?"**  
   Our `balanced_live` and `public_high_noise` profiles + reversible Public Wi-Fi preset eliminate mDNS `*.local`, UDP/53 server replies, QUIC/443 bursts, and CDN subdomain noise — proven live (`89 → 0` actionable alerts on shared Wi-Fi, `10 → 5` on MAWI 2025 10k).
5. **"Why don't you auto-block attackers?"**  
   Because the problem statement explicitly forbids return paths behind a data diode. Instead we generate deduplicated, reviewable offline `nftables`/`iptables`/`Suricata`/`WinFW` rule packs tagged `advisory_only: true, executed: false`.
6. **"Are those production accuracy numbers?"**  
   No — every report sets `production_accuracy_claim: false`. Metrics come from leak-free chronological 70/30 splits (`80.25%` real data). Retraining on labeled target-enclave traffic is required for production claims.
7. **"Can it run at 10 Gbps?"**  
   Single-core pure-Python raw PCAP parses **`~325 pkt/s`** (`925.58 Mbps` represented on MAWI 2025, `p95 = 4.40 ms`), and repeated JSONL hits **`~5,025 ev/s`**. For sustained 1 Gbps+ links, we state honestly that you place Zeek/Suricata or sharded workers upstream.
