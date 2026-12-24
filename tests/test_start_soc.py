from __future__ import annotations

import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def _load_start_soc():
    spec = importlib.util.spec_from_file_location("start_soc", ROOT / "scripts" / "start_soc.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_resolve_root_when_frozen_in_dist(monkeypatch, tmp_path: Path) -> None:
    repo = tmp_path / "DiodeGuard"
    (repo / "dashboard").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    (repo / "dashboard" / "app.py").write_text("# app\n", encoding="utf-8")
    (repo / "scripts" / "run_worker.py").write_text("# worker\n", encoding="utf-8")
    fake_exe = repo / "dist" / "DiodeGuard.exe"
    fake_exe.parent.mkdir(parents=True)
    fake_exe.write_bytes(b"")

    mod = _load_start_soc()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(fake_exe))
    assert mod.resolve_project_root() == repo


def test_resolve_python_prefers_venv_when_frozen(monkeypatch, tmp_path: Path) -> None:
    repo = tmp_path / "DiodeGuard"
    venv_py = repo / ".venv" / "Scripts" / "python.exe"
    venv_py.parent.mkdir(parents=True)
    venv_py.write_bytes(b"")
    fake_exe = repo / "DiodeGuard.exe"
    fake_exe.write_bytes(b"")

    mod = _load_start_soc()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(fake_exe))
    monkeypatch.setattr(mod, "_python_works", lambda _p: True)
    assert mod.resolve_python_executable(repo) == str(venv_py)
