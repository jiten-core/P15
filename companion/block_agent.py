#!/usr/bin/env python3
"""Out-of-band Firewall Blocking Companion (STRICTLY OUTSIDE ``diodeguard/``).

DiodeGuard's monitoring enclave is passive, read-only, and never blocks traffic
inline (Constraint (a) of the data-diode specification).

This standalone admin-side tool represents the *separate production gateway
firewall* outside the data diode. It reads approved alerts or explicit IPs and
generates or (only when explicitly requested with ``--apply --confirm``) runs
host firewall block rules with full audit logging and safety guards.

Examples:
    # Preview exact firewall commands (safe default: dry-run, touches nothing)
    python companion/block_agent.py --ip 203.0.113.50

    # Preview rules for high/critical alerts from an exported alert log
    python companion/block_agent.py --alerts var/alerts_chained.jsonl --min-severity critical

    # Actually apply a Windows Firewall block (requires BOTH flags + Admin)
    python companion/block_agent.py --ip 203.0.113.50 --apply --confirm

    # Remove a previously applied rule
    python companion/block_agent.py --unblock 203.0.113.50 --apply --confirm
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import platform
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_AUDIT = ROOT / "var" / "state" / "block_audit.jsonl"
DEFAULT_ALLOWLIST = ROOT / "var" / "state" / "allowlist.json"
LEGACY_ALLOWLIST = ROOT / "var" / "allowlist.json"

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_allowlist_nets(path: Path | None) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    if path is None:
        return []
    candidates = [path]
    if path == DEFAULT_ALLOWLIST and LEGACY_ALLOWLIST.is_file() and LEGACY_ALLOWLIST != path:
        candidates.append(LEGACY_ALLOWLIST)
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for candidate in candidates:
        if not candidate.is_file():
            continue
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
        except Exception:
            continue
        for raw in data.get("cidrs") or []:
            try:
                nets.append(ipaddress.ip_network(str(raw).strip(), strict=False))
            except ValueError:
                continue
    return nets


def check_ip_safety(
    ip_text: str,
    *,
    allowlist_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = (),
    allow_private: bool = False,
) -> tuple[bool, str]:
    """Return (allowed_to_block, reason). Guards against self-lockout."""
    try:
        addr = ipaddress.ip_address(str(ip_text).strip())
    except ValueError:
        return False, "invalid_ip"
    if addr.is_loopback:
        return False, "refused_loopback"
    if addr.is_unspecified or addr.is_multicast:
        return False, "refused_special_address"
    if addr.is_link_local:
        return False, "refused_link_local"
    for net in allowlist_nets:
        if addr in net:
            return False, f"allowlisted:{net}"
    if addr.is_private and not allow_private:
        return False, "refused_private_lan_ip"
    return True, "ok"


def build_block_commands(
    ip_text: str,
    *,
    backend: str,
    unblock: bool = False,
) -> list[list[str]]:
    """Build exact OS firewall CLI commands for a single validated IP."""
    addr = str(ipaddress.ip_address(ip_text.strip()))
    rule_base = f"DiodeGuard_Block_{addr.replace(':', '_')}"
    if backend == "windows":
        if unblock:
            return [
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_base}_IN"],
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_base}_OUT"],
            ]
        return [
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_base}_IN", "dir=in", "action=block", f"remoteip={addr}",
            ],
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_base}_OUT", "dir=out", "action=block", f"remoteip={addr}",
            ],
        ]
    if backend == "nftables":
        if unblock:
            return [["nft", "delete", "rule", "inet", "filter", "input", "ip", "saddr", addr, "drop"]]
        return [["nft", "add", "rule", "inet", "filter", "input", "ip", "saddr", addr, "drop"]]
    if backend == "iptables":
        flag = "-D" if unblock else "-I"
        return [
            ["iptables", flag, "INPUT", "-s", addr, "-j", "DROP"],
            ["iptables", flag, "OUTPUT", "-d", addr, "-j", "DROP"],
        ]
    raise ValueError(f"unsupported firewall backend: {backend!r}")


def collect_ips_from_alerts(
    alerts_path: Path,
    *,
    min_severity: str = "high",
    min_confidence: float = 0.75,
) -> list[dict[str, Any]]:
    """Read candidate source IPs from a DiodeGuard JSONL alert log."""
    min_rank = SEVERITY_RANK.get(min_severity.lower(), 3)
    seen: dict[str, dict[str, Any]] = {}
    with alerts_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                continue
            sev = str(alert.get("severity") or "").lower()
            conf = float(alert.get("confidence") or 0.0)
            src_ip = str(alert.get("src_ip") or "").strip()
            if not src_ip or SEVERITY_RANK.get(sev, 0) < min_rank or conf < min_confidence:
                continue
            if src_ip not in seen:
                seen[src_ip] = {
                    "ip": src_ip,
                    "threat_class": alert.get("threat_class"),
                    "severity": sev,
                    "confidence": conf,
                    "flow_id": alert.get("flow_id"),
                }
    return list(seen.values())


def append_audit(audit_path: Path, entry: dict[str, Any]) -> None:
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    record = {"timestamp": _utc_now(), **entry}
    with audit_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")


def default_backend() -> str:
    return "windows" if platform.system().lower().startswith("win") else "nftables"


def process_targets(
    targets: list[dict[str, Any]],
    *,
    backend: str,
    apply: bool,
    confirm: bool,
    unblock: bool = False,
    allow_private: bool = False,
    allowlist_path: Path | None = DEFAULT_ALLOWLIST,
    audit_path: Path = DEFAULT_AUDIT,
) -> dict[str, Any]:
    """Evaluate, preview, or apply firewall actions with full audit trail."""
    if apply and not confirm:
        raise ValueError("Refusing to modify firewall without BOTH --apply and --confirm.")
    allowlist_nets = _load_allowlist_nets(allowlist_path)
    results: list[dict[str, Any]] = []
    for t in targets:
        ip = str(t.get("ip") or "").strip()
        ok, reason = check_ip_safety(
            ip, allowlist_nets=allowlist_nets, allow_private=allow_private
        )
        if not ok:
            rec = {"ip": ip, "action": "skipped", "reason": reason, "commands": []}
            append_audit(audit_path, rec)
            results.append(rec)
            continue
        cmds = build_block_commands(ip, backend=backend, unblock=unblock)
        if not apply:
            rec = {
                "ip": ip,
                "action": "dry_run_unblock" if unblock else "dry_run_block",
                "backend": backend,
                "reason": t.get("threat_class") or "manual",
                "commands": [" ".join(c) for c in cmds],
            }
            append_audit(audit_path, rec)
            results.append(rec)
            continue
        exit_codes: list[int] = []
        outputs: list[str] = []
        for cmd in cmds:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            exit_codes.append(proc.returncode)
            outputs.append((proc.stdout + proc.stderr).strip()[:300])
        rec = {
            "ip": ip,
            "action": "unblocked" if unblock else "blocked",
            "backend": backend,
            "reason": t.get("threat_class") or "manual",
            "commands": [" ".join(c) for c in cmds],
            "exit_codes": exit_codes,
            "outputs": outputs,
            "ok": all(code == 0 for code in exit_codes),
        }
        append_audit(audit_path, rec)
        results.append(rec)
    return {
        "mode": "apply" if apply else "dry_run",
        "backend": backend,
        "audit_log": str(audit_path),
        "count": len(results),
        "results": results,
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Out-of-band Firewall Companion (separate from passive diodeguard/ enclave)."
    )
    parser.add_argument("--ip", action="append", default=[], help="Explicit IP to block (repeatable)")
    parser.add_argument("--unblock", action="append", default=[], help="Explicit IP to unblock (repeatable)")
    parser.add_argument("--alerts", default=None, help="Read candidate source IPs from alerts.jsonl")
    parser.add_argument("--min-severity", default="high", choices=("low", "medium", "high", "critical"))
    parser.add_argument("--min-confidence", type=float, default=0.75)
    parser.add_argument("--backend", default=default_backend(), choices=("windows", "nftables", "iptables"))
    parser.add_argument("--allow-private", action="store_true", help="Allow blocking RFC1918 lab IPs")
    parser.add_argument("--allowlist", default=str(DEFAULT_ALLOWLIST))
    parser.add_argument("--audit-log", default=str(DEFAULT_AUDIT))
    parser.add_argument("--apply", action="store_true", help="Actually execute OS firewall commands")
    parser.add_argument("--confirm", action="store_true", help="Required alongside --apply")
    parser.add_argument("--list-audit", action="store_true", help="Show recent audit entries and exit")
    args = parser.parse_args(argv)

    audit_path = Path(args.audit_log)
    if args.list_audit:
        if not audit_path.is_file():
            print("[]")
            return
        lines = [ln for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        print(json.dumps([json.loads(ln) for ln in lines[-30:]], indent=2))
        return

    targets: list[dict[str, Any]] = []
    unblock = False
    if args.unblock:
        unblock = True
        targets = [{"ip": ip, "threat_class": "manual_unblock"} for ip in args.unblock]
    else:
        targets.extend({"ip": ip, "threat_class": "manual_block"} for ip in args.ip)
        if args.alerts:
            targets.extend(
                collect_ips_from_alerts(
                    Path(args.alerts),
                    min_severity=args.min_severity,
                    min_confidence=args.min_confidence,
                )
            )
    if not targets:
        parser.error("Provide --ip, --unblock, --alerts, or --list-audit.")

    try:
        summary = process_targets(
            targets,
            backend=args.backend,
            apply=args.apply,
            confirm=args.confirm,
            unblock=unblock,
            allow_private=args.allow_private,
            allowlist_path=Path(args.allowlist) if args.allowlist else None,
            audit_path=audit_path,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
