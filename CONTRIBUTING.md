# Contributing to DiodeGuard

Thank you for contributing to **DiodeGuard**. Please read the non-negotiable architectural boundary rules before opening a PR.

## Non-Negotiable Rules
1. **`diodeguard/` is strictly passive and zero-network.** No `socket`, `requests`, `httpx`, `urllib`, `subprocess`, TLS decryption, packet injection, or LLM imports inside `diodeguard/` (enforced by `tests/test_safety.py`).
2. **Metadata only.** Never store packet payloads or decrypt TLS/QUIC. Keep missing numeric fields as `None` (never coerce to `0`).
3. **Exact threat class IDs:** `ddos`, `c2_beaconing`, `dga_dns_tunnelling`, `encrypted_session_anomaly`, `reconnaissance`, `data_exfiltration`.
4. **Honesty first.** Always keep `production_accuracy_claim: false` on local/public dataset reports, disclose synthetic vs. real row shares, and separate pre-parsed JSONL throughput from raw single-core Python PCAP replay speed.
5. **Advisory-only mitigations.** Firewall/IDS exports (`nftables`, `iptables`, `Suricata`, `WinFW`) must remain `advisory_only: true`, `executed: false`.

## Local Setup
```powershell
.\install.ps1 -InstallAll
```

## Checks Required Before PR
```bash
# Core, API, schema, noise-reduction, and 46/46 AST safety scan
python -m pytest --ignore=grill_lab -q

# React SOC frontend build (when changing web/)
cd web && npm run build
```

## Pull Request Checklist
- [ ] All tests pass (`pytest`) and `tests/test_safety.py` is green.
- [ ] `web/` builds with `0` TypeScript/Vite errors (if modified).
- [ ] Docs updated if CLI flags, API endpoints, metrics, or threat schemas changed.
- [ ] No real secrets, API keys, or private packet captures committed.
