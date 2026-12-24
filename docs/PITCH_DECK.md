# DiodeGuard — 12-Slide Hackathon Pitch Deck & Judge Q&A

**Tagline:** *"AI-based threat detection that works behind a data diode — intelligence out, nothing in."*

---

## 12-Slide Outline (~5 Minutes)

| # | Slide Title | Core Message | Visual / Proof |
|---|---|---|---|
| 1 | **DiodeGuard** | Passive, metadata-only cyber threat detection for unidirectional IP traffic. | One-way enclave architecture diagram |
| 2 | **The Problem** | Critical-infrastructure monitoring sits behind SPAN/data diodes with zero return path. Active SOC tools assume probes, handshakes, and inline blocks — all impossible here. | Production ⇢ Data Diode ⇢ Enclave (red X on return path) |
| 3 | **Constraints as Features** | (a) Read-only ingest · (b) No decryption · (c) Streaming · (d) Measured throughput · (e) Standardized alerts + forensics. | [CONSTRAINTS.md](CONSTRAINTS.md) |
| 4 | **Architecture** | `PCAP/pcapng · NetFlow · IPFIX · sFlow · Zeek · Suricata` → Two-Stage Hybrid (`Math + Intel` gate → calibrated pure-Python ML) → cross-sensor consensus (`DG+Z+S`) → SHA-256 hash-chained alerts + offline rule packs. | Pipeline flow diagram |
| 5 | **Real Data & Noise Control** | **11,596-row bundle (83.44% real):** `4,600` **IoT-23** + `1,600` **CTU-13 S10** + `1,600` **real 25-family DGA** + `1,200` **MAWI-2025 benign** + `676` **live Wi-Fi benign** + `1,920` wire PCAP. **`0.00%` FPR** on real Wi-Fi & unseen MAWI-2025 (`2000..3000`); live shared-Wi-Fi noise cut **`89 → 0` actionable**. | Dataset & before/after matrix |
| 6 | **Six Threat Detectors + 3 Profiles** | `standard` / `balanced_live` / `public_high_noise` across: (a) DDoS (QUIC-safe, UDP reflection, warm-up) · (b) C2 beacon CV (`≥8`/`≥12` intervals) · (c) DGA + eTLD+1 CDN allowlist + `.local` skip · (d) **JA3/JA4/JA3S + 97 abuse.ch hashes + QUIC** (no novelty-only FPs) · (e) Scan fan-out (server/UDP-53 reply safe) · (f) Exfil (`5 MB`/`25 MB` floor + Welford baseline). | Feature-to-threat matrix |
| 7 | **Two-Stage Hybrid AI/ML** | Pure-Python inference; chronological 70/30 splits; zero IP/`flow_id` features. **`models_bundle/`:** Macro F1 **`0.9235`**, PR-AUC **`0.9684`**, FPR **`0.0049`**. **DGA GBDT (`202 KB`, 0.0 sklearn parity):** Seen F1 **`0.846`**, LOFO Unseen F1 **`0.534`**. **Exfil IForest:** F1 **`0.923`**. | [MODEL_CARD.md](MODEL_CARD.md) |
| 8 | **Streaming & Throughput** | Bounded RAM/TTL/sketches (`7.3 MB` 5k soak peak). Measured locally: **`~5,025 ev/s`** pre-parsed JSONL (`p95 = 0.41 ms`) · **`~2,785 pkt/s`** real Wi-Fi `.pcapng` · **`325.35 pkt/s`** single-core raw Python PCAP (`p95 = 4.40 ms`, `56.8 MB` RAM) on a `1.063s` slice of a `~926 Mbps` MAWI 2025 ISP link. See [HIGH_SPEED_INGEST.md](HIGH_SPEED_INGEST.md) for 1 Gbps+ sharding. | Benchmark & Safety tab |
| 9 | **Airy React + FastAPI Passive SOC** | Obsidian Dark/Light console at `http://127.0.0.1:8000` (SSE live stream, Streamlit fallback): borderless 4-KPI strip, 1-line clickable MITRE strip, monochrome traffic + alert histogram (zero confetti), **Protocol Mix** donut & **Alerts by Class** bar, 5 incident tabs (**incl. `Baseline`**), risk-ranked `Why/Next` rows, slide-over drawers, Profile switcher, **Public Wi-Fi preset**, Undo toast, Wireshark-grade Explorer (`0` payloads). | Live browser |
| 10 | **Chain of Custody & Response** | Append-only SHA-256 `prev_hash` alert log (`var/state/alerts_live.jsonl`) + detached HMAC manifests + audited reversible allowlist (`var/state/allowlist.json`) + offline `nftables`/`iptables`/`Suricata`/`WinFW` rule packs (`advisory_only: true`, `executed: false`). | Alerts & Evidence + Benchmark tab |
| 11 | **Safe Multi-Tier Attack Lab** | Tier 1: 12k heavy corpus + Suricata `eve.json` · Tier 2: Windows `127.0.0.1` loopback live capture (`DLT_NULL`, `291` pkts → `ddos`/`c2`/`recon`) · Tier 3: Isolated no-internet WSL2 netns (`10.99.0.0/24`). | [VM_LAB_GUIDE.md](VM_LAB_GUIDE.md) |
| 12 | **Shipped & Verified (`v2.10.0`)** | One-click `.\install.ps1 -InstallAll`, `.\start_soc.ps1`, unified hybrid React SOC (zero mode toggle), `tshark` auto-restart, C2 autocorrelation features, 1 Gbps+ sharded ingest config. **`241` passed** pytest tests (46/46 zero-network core AST scan). | GitHub Release `v2.10.0` |

---

## Judge Q&A Cheat Sheet

| Question | Direct Answer |
|---|---|
| **"Sources are spoofed — do you blame innocent IPs?"** | No. High source-IP entropy is itself the spoofing signal; alerts target the victim and traffic pattern rather than blaming spoofed source IPs. |
| **"How do you inspect TLS/QUIC without decryption?"** | TLS ClientHello/ServerHello (`JA3`, `JA4`, `JA3S`, `SNI`) and QUIC long/short-header metadata are unencrypted handshake metadata; payload bytes are discarded immediately. ECH falls back to size/timing summaries. |
| **"Why not just run Suricata?"** | Signatures catch known patterns. DiodeGuard adds behavioral streaming + calibrated ML + baselines for slow beacons and anomalies — and correlates Suricata `eve.json` for `DG+S` consensus. |
| **"Why don't you auto-block attackers?"** | Problem Statement Constraint (a) forbids return paths and inline blocking behind a data diode. DiodeGuard exports deduplicated offline `nftables`/`iptables`/`Suricata`/`WinFW` rule packs (`advisory_only: true`, `executed: false`) for human review. |
| **"How do you prove chain of custody?"** | Every alert written by `JSONLAlertSink` carries SHA-256 `prev_hash` chaining (`verify_alert_chain`), complemented by detached HMAC-SHA256 manifests (`diodeguard/signing.py`). |
| **"What if normal Wi-Fi or campus/public Wi-Fi triggers false alerts?"** | Three detection profiles (`standard`, `balanced_live`, `public_high_noise`) plus an audited, reversible **Public Wi-Fi preset**. Tested on real shared Wi-Fi via `tshark`: mDNS `*.local`, UDP/53 replies, QUIC/443, and CDN subdomains dropped actionable alerts from **`89 → 0`** (`2` muted). |
| **"Are those production accuracy numbers?"** | No — every report sets `production_accuracy_claim: false`. Our metrics come from chronological held-out splits on local public/wire datasets (**`83.44%` real** in `models_bundle/`); target-enclave retraining is required for field claims. |
