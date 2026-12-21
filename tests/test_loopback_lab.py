from __future__ import annotations

import importlib.util
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load_lab():
    spec = importlib.util.spec_from_file_location("loopback_lab", ROOT / "scripts" / "lab" / "loopback_lab.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_loopback_lab_hard_refuses_non_loopback_targets() -> None:
    mod = _load_lab()
    assert mod.assert_loopback_only("127.0.0.1") == "127.0.0.1"
    assert mod.assert_loopback_only("::1") == "::1"
    for bad in ("192.168.1.1", "10.0.0.5", "8.8.8.8", "93.184.216.34"):
        with pytest.raises(ValueError, match="REFUSED non-loopback"):
            mod.assert_loopback_only(bad)


def test_loopback_lab_encodes_dns_and_tls_metadata_packets() -> None:
    mod = _load_lab()
    dns_pkt = mod._encode_dns_query("xkqjz9928malware.dga.local", qtype=16)
    assert b"xkqjz9928malware" in dns_pkt
    tls_pkt = mod._tls_client_hello_sample()
    assert tls_pkt[0] == 0x16 and tls_pkt[5] == 0x01
