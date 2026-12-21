# DiodeGuard — Isolated Multi-Host VM / WSL2 Attack Lab Guide

> **Safety Boundary:** All simulated attacks run strictly inside an **isolated, no-internet, no-host-LAN** Linux network namespace (`10.99.0.0/24`) or against Windows Loopback (`127.0.0.1` only). **Never** point simulation scripts at Wi-Fi, campus, corporate, or public IPs.

## Three-Tier Safe Lab Architecture

| Tier | Script / Artifact | Scope | Purpose |
|---|---|---|---|
| **Tier 1** | `scripts/make_heavy_corpus.py` | Offline PCAP file (`var/corpus/heavy_labeled.pcap`) | 12,000-packet 2-wave labeled wire corpus + `heavy_suricata_eve.json` (`DG+S` consensus) |
| **Tier 2** | `scripts/lab/loopback_lab.py` | Windows `127.0.0.1` **only** (Npcap Loopback) | Real live-wire TCP/UDP/DNS/TLS simulation captured by `dumpcap` → `var/spool/loopback_lab.pcapng` |
| **Tier 3** | `scripts/lab/wsl_netns_lab.sh` | Isolated Linux netns `10.99.0.0/24` (0 uplink) | True multi-host `attacker → bridge → victim` mirrored one-way via `tc mirred` → `tcpdump` |

## Running Tier 2 (Windows Loopback — Zero Packets Leave This PC)

```powershell
python scripts/lab/loopback_lab.py --capture
```

Then open **http://127.0.0.1:8000**, select **Live Spool** (or upload `var/spool/loopback_lab.pcapng`), and watch real detections stream live with zero payload storage.

## Running Tier 3 (WSL2 / Linux VM Multi-Host Enclave)

```bash
# 1. Create isolated 3-namespace bridge (no internet, no host LAN)
sudo bash scripts/lab/wsl_netns_lab.sh setup

# 2. Run harmless attack recipes strictly inside 10.99.0.0/24
sudo bash scripts/lab/wsl_netns_lab.sh run-attacks

# 3. Point DiodeGuard (read-only mount) at ./var/spool/wsl_lab/

# 4. Clean teardown
sudo bash scripts/lab/wsl_netns_lab.sh teardown
```

## Judge Proof Points
- `dg_sensor` has **no IP address**, `promisc on`, and receives a **one-way `tc mirred` copy** — zero return path.
- `tcpdump -s 256` drops bulk payloads at capture; DiodeGuard discards remaining payload bytes immediately inside `PCAPAdapter`.
- All alerts stay strictly `metadata_only: true`, `payload_decrypted: false`, and offline mitigation rules remain `advisory_only: true`, `executed: false`.
