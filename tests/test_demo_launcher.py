from __future__ import annotations

import importlib.util
from pathlib import Path

from diodeguard.adapters import PCAPAdapter

ROOT = Path(__file__).resolve().parents[1]


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_wire_capture_generator_scales_with_extra_packets(tmp_path):
    module = _load_script("make_wire_capture")
    baseline = module.build_frames()
    scaled = module.build_frames(extra_packets=25)
    assert len(scaled) == len(baseline) + 25

    output = tmp_path / "scaled.pcap"
    module.write_pcap(output, scaled)
    events = list(PCAPAdapter(output, source_id="scale-test").iter_events())
    assert len(events) == len(scaled)


def test_run_demo_plan_and_dry_run(capsys):
    module = _load_script("run_demo")
    steps = module.plan()
    joined = "\n".join(steps)
    assert "wire capture present" in joined  # data/wire_demo.pcap ships in repo
    assert "ML bundle present" in joined  # models_bundle/ ships in repo
    assert "streamlit run dashboard/app.py" in joined

    assert module.main(["--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "dry-run: nothing started" in out
