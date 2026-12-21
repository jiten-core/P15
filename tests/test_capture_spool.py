from __future__ import annotations

import importlib.util
from pathlib import Path


def _load_capture_spool():
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "capture_spool.py"
    spec = importlib.util.spec_from_file_location("capture_spool", script_path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_find_capture_binary_checks_explicit_env_and_search_dirs(tmp_path):
    mod = _load_capture_spool()
    ws_dir = tmp_path / "Wireshark"
    ws_dir.mkdir()
    fake_exe = ws_dir / "dumpcap.exe"
    fake_exe.write_bytes(b"")

    assert mod.find_capture_binary("dumpcap", explicit_path=fake_exe) == fake_exe
    assert mod.find_capture_binary("dumpcap", explicit_path=tmp_path / "missing.exe") is None

    found_env = mod.find_capture_binary(
        "dumpcap",
        env={"PATH": "", "WIRESHARK_DIR": str(ws_dir)},
        search_dirs=(),
    )
    assert found_env == fake_exe

    found_dir = mod.find_capture_binary(
        "dumpcap",
        env={"PATH": ""},
        search_dirs=(str(ws_dir),),
    )
    assert found_dir == fake_exe


def test_build_capture_command_supports_rotation_and_duration(tmp_path):
    mod = _load_capture_spool()
    cmd = mod.build_capture_command(
        tmp_path / "dumpcap.exe",
        interface="4",
        output_path=tmp_path / "live.pcapng",
        duration=30,
        rotate_seconds=10,
        ring_files=6,
        packet_count=500,
        capture_filter="tcp or udp",
    )
    assert cmd[1:5] == ["-i", "4", "-w", str(tmp_path / "live.pcapng")]
    assert "-a" in cmd and "duration:30" in cmd
    assert "-b" in cmd and "duration:10" in cmd
    assert "files:6" in cmd
    assert "-c" in cmd and "500" in cmd
    assert "-f" in cmd and "tcp or udp" in cmd
