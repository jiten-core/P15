from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load_block_agent():
    spec = importlib.util.spec_from_file_location("block_agent", ROOT / "companion" / "block_agent.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_refuses_loopback_private_and_allowlisted(tmp_path: Path) -> None:
    ba = _load_block_agent()
    allow = tmp_path / "allow.json"
    allow.write_text(json.dumps({"cidrs": ["203.0.113.0/24"]}), encoding="utf-8")
    audit = tmp_path / "audit.jsonl"

    res = ba.process_targets(
        [
            {"ip": "127.0.0.1"},
            {"ip": "192.168.1.10"},
            {"ip": "203.0.113.55"},
            {"ip": "93.184.216.34"},
        ],
        backend="windows",
        apply=False,
        confirm=False,
        allowlist_path=allow,
        audit_path=audit,
    )
    by_ip = {r["ip"]: r for r in res["results"]}
    assert by_ip["127.0.0.1"]["reason"] == "refused_loopback"
    assert by_ip["192.168.1.10"]["reason"] == "refused_private_lan_ip"
    assert by_ip["203.0.113.55"]["reason"].startswith("allowlisted:")
    assert by_ip["93.184.216.34"]["action"] == "dry_run_block"
    assert any("netsh advfirewall" in c for c in by_ip["93.184.216.34"]["commands"])
    assert len(audit.read_text(encoding="utf-8").splitlines()) == 4


def test_apply_requires_confirm(tmp_path: Path) -> None:
    ba = _load_block_agent()
    with pytest.raises(ValueError, match="--confirm"):
        ba.process_targets(
            [{"ip": "198.51.100.42"}],
            backend="windows",
            apply=True,
            confirm=False,
            audit_path=tmp_path / "audit.jsonl",
        )


def test_collect_ips_from_alerts_filters_severity_and_confidence(tmp_path: Path) -> None:
    ba = _load_block_agent()
    alerts = tmp_path / "alerts.jsonl"
    alerts.write_text(
        "\n".join(
            [
                json.dumps({"src_ip": "198.51.100.1", "severity": "low", "confidence": 0.99, "threat_class": "recon"}),
                json.dumps({"src_ip": "198.51.100.2", "severity": "high", "confidence": 0.50, "threat_class": "ddos"}),
                json.dumps({"src_ip": "198.51.100.3", "severity": "critical", "confidence": 0.95, "threat_class": "ddos"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    found = ba.collect_ips_from_alerts(alerts, min_severity="high", min_confidence=0.75)
    assert [t["ip"] for t in found] == ["198.51.100.3"]


def test_unblock_commands_for_all_backends() -> None:
    ba = _load_block_agent()
    assert "delete" in " ".join(ba.build_block_commands("93.184.216.34", backend="windows", unblock=True)[0])
    assert "delete" in " ".join(ba.build_block_commands("93.184.216.34", backend="nftables", unblock=True)[0])
    assert "-D" in ba.build_block_commands("93.184.216.34", backend="iptables", unblock=True)[0]
