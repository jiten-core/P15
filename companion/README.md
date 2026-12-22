# Out-of-Band Firewall Blocking Companion *(OPTIONAL — NOT PART OF THE DATA-DIODE ENCLAVE)*

> **Unidirectional Compliance Notice:** This script is **NOT** imported by `diodeguard/` or `api/`, receives **NO** return path across the data diode, and never runs automatically. It is provided solely as a standalone **admin-side reference example** showing how a separate production gateway operator could manually consume exported JSONL alerts *outside* the air-gapped monitoring enclave.

`companion/block_agent.py` lives **strictly outside `diodeguard/`** so DiodeGuard's monitoring enclave remains 100% passive, read-only, and compliant with Constraint (a) of the data-diode specification (`PASSIVE_ONLY = True`, `NO_INLINE_ENFORCEMENT = True`).

Think of it as the **admin-side gateway firewall agent** sitting outside the data diode:
- **Dry-run by default** (prints exact commands, changes nothing).
- Requires **both `--apply` and `--confirm`** to actually modify OS firewall rules.
- Refuses loopback, multicast, link-local, RFC1918 private LAN IPs (unless `--allow-private`), and anything in `var/state/allowlist.json` (with fallback merge from legacy `var/allowlist.json`).
- Writes every preview, skip, block, and unblock to `var/state/block_audit.jsonl`.

## Usage (Windows / Linux)

```powershell
# Preview exact block rule for one IP (safe dry-run)
python companion/block_agent.py --ip 203.0.113.50

# Preview block rules for critical alerts from an exported alert log
python companion/block_agent.py --alerts var/alerts_chained.jsonl --min-severity critical

# Apply a real Windows Firewall block (Run PowerShell as Administrator)
python companion/block_agent.py --ip 203.0.113.50 --apply --confirm

# Remove the block rule
python companion/block_agent.py --unblock 203.0.113.50 --apply --confirm

# Inspect recent audit trail
python companion/block_agent.py --list-audit
```

Linux supports `--backend nftables` or `--backend iptables`.