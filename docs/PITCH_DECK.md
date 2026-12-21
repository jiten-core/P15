# DiodeGuard — 12-Slide Hackathon Pitch Deck & Judge Q&A

**Tagline:** *"AI-based threat detection that works behind a data diode — intelligence out, nothing in."*

---

## 12-Slide Outline (~5 Minutes)

| # | Slide Title | Core Message | Visual / Proof |
|---|---|---|---|
| 1 | **DiodeGuard** | Passive, metadata-only cyber threat detection for unidirectional IP traffic. | One-way enclave architecture diagram |
| 2 | **The Problem** | Critical-infrastructure monitoring sits behind SPAN/data diodes with zero return path. Active SOC tools assume probes, handshakes, and inline blocks—all impossible here. | Production ⇢ Data Diode ⇢ Enclave (red X on return path) |
| 3 | **Constraints as Features** | (a) Read-only ingest · (b) No decryption · (c) Streaming · (d) Measured throughput · (e) Standardized alerts + forensics. | Link to [CONSTRAINTS.md](file:///d:/P15/docs/CONSTRAINTS.md) |
| 4 | **Architecture** | `PCAP/pcapng · NetFlow · IPFIX · sFlow · Zeek · Suricata` → bounded event-time windows → 6 detectors + ML fusion + cross-sensor consensus → hash-chained alerts + offline rule packs. | Pipeline flow diagram |
| 5 | **Real Data & Validation** | Real **676-packet Wi-Fi capture** (`0` FP alerts), **23,145 real Stratosphere IoT-23 Mirai flows**, **12k 2-wave heavy corpus**, plus catalog for CIC-DDoS2019 / CIC-IDS2017 / UNSW-NB15 / Tranco. | Dataset summary table |
| 6 | **Six Threat Detectors** | (a) DDoS: SYN ratio + source entropy + **UDP reflection** (`53,123,161,389,1900,11211`) · (b) C2 beacon CV · (c) DGA entropy + n-gram · (d) **JA3/JA4/JA3S + QUIC** · (e) Scan fan-out · (f) Exfil ratio + Welford baseline. | Feature-to-threat matrix |
| 7 | **AI/ML & Honest Metrics** | Pure-Python inference; time-ordered splits; calibrated scores. **IoT-23 Mirai:** `ddos` F1 **`0.9937`**, `c2_beaconing` F1 **`0.9674`**. **Heavy corpus:** Macro F1 **`0.926`**, FPR **`0.000`**. | Ablation table ([MODEL_CARD.md](file:///d:/P15/docs/MODEL_CARD.md)) |
| 8 | **Streaming & Throughput** | Bounded RAM/TTL/sketches (`5.4 MB` soak peak). Measured end-to-end: **~5.0k/s** synthetic repeat · **~2.7k/s** real Wi-Fi `.pcapng` (`p95 = 0.66 ms`) · **~2.2k/s** 12k wire `.pcap` (`p95 = 0.75 ms`). | Benchmark & Safety screenshot |
| 9 | **SOC Console (Light/Dark)** | Live Sensor Health Strip, Wireshark-style metadata explorer with filter chips (`All`, `TLS / JA4`, `QUIC`, `DNS`, `SYN`, `TCP`), MITRE pills, and analyst triage feedback. | Live screenshot |
| 10 | **Chain of Custody & Response** | Append-only SHA-256 `prev_hash` alert log + detached HMAC manifests + offline `nftables`/`iptables`/`Suricata`/`Windows Firewall` rule packs (never auto-blocked inline). | Verify Hash Chain screenshot |
| 11 | **Live Air-Gap Demo** | **Disable outbound networking except localhost live on stage** → run `wire_demo.pcap` + `live_wifi.pcapng` + IoT-23 bundle scoring → inspect evidence + verify hash chain. | Live browser |
| 12 | **Production Ready Today** | One-command `.\install.ps1` and `.\start_soc.ps1 -LiveInterface "4"`. 178+ automated tests green including AST safety enforcement. | Repo QR + summary |

---

## Judge Q&A Cheat Sheet

| Question | Direct Answer |
|---|---|
| **"Sources are spoofed — do you blame innocent IPs?"** | No. High source-IP entropy is itself the spoofing signal; alerts target the victim and traffic pattern rather than attributing to spoofed source IPs. |
| **"How do you inspect TLS/QUIC without decryption?"** | TLS ClientHello/ServerHello (`JA3`, `JA4`, `JA3S`, `SNI`) and QUIC Initial long-header metadata are unencrypted handshake metadata; payload bytes are discarded immediately. ECH falls back to size/timing summaries. |
| **"Why not just run Suricata?"** | Signatures catch known attacks. DiodeGuard adds behavioral streaming + ML + baselines for zero-days and slow beacons—and ingests Suricata `eve.json` for `multi_sensor_confirmed` consensus. |
| **"Why don't you auto-block attackers?"** | Problem Statement Constraint (a) explicitly forbids return paths and inline blocking behind a data diode. Instead, DiodeGuard exports deduplicated offline `nftables`/`iptables`/`Suricata`/`Windows Firewall` rule packs for human review. |
| **"How do you prove chain of custody?"** | Every alert written by `JSONLAlertSink` carries SHA-256 `prev_hash` chaining (`verify_alert_chain`), complemented by detached HMAC-SHA256 manifests (`diodeguard/signing.py`). |
| **"What if the diode drops packets?"** | Detectors rely on ratios and entropies robust to sampling/loss; out-of-order and late-drop counters expose `degraded` state cleanly (`2,405` late accepted / `428` late dropped on real IoT-23). |
| **"Are those production accuracy numbers?"** | No—we explicitly set `production_accuracy_claim: false` on every report. Our IoT-23 Mirai numbers (`0.9937` DDoS F1, `0.9674` C2 F1) come from held-out chronological splits on a real public capture, and our pipeline supports retraining on enclave-specific captures. |
