from __future__ import annotations

import ast
from pathlib import Path
import sys

import pytest

from diodeguard import safety
from diodeguard.copilot import CopilotConfig

ROOT = Path(__file__).resolve().parents[1]
CORE_DIR = ROOT / "diodeguard"
FORBIDDEN_IMPORTS = {
    "socket", "requests", "httpx", "aiohttp", "paramiko", "ftplib", "smtplib",
    "telnetlib", "subprocess", "cryptography", "Crypto", "OpenSSL",
}
FORBIDDEN_TERMS = ("probe_source", "block_ip", "quarantine_host", "send_packet", "decrypt_payload")


def core_python_files():
    for path in CORE_DIR.rglob("*.py"):
        if path.name == "copilot.py":
            continue
        yield path


def test_safety_boundary_flags_are_passive_and_read_only():
    summary = safety.safety_summary()
    assert summary["passive_only"] is True
    assert summary["read_only_ingest"] is True
    assert summary["no_decryption"] is True
    assert summary["no_active_probing"] is True
    assert summary["no_inline_enforcement"] is True
    assert summary["no_production_callbacks"] is True
    assert summary["core_detection_independent_of_llm"] is True


def test_core_has_no_forbidden_network_crypto_or_control_imports():
    for path in core_python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    assert root not in FORBIDDEN_IMPORTS, f"{path} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                module = (node.module or "").split(".")[0]
                assert module not in FORBIDDEN_IMPORTS, f"{path} imports from {node.module}"
        source = path.read_text(encoding="utf-8")
        for term in FORBIDDEN_TERMS:
            assert term not in source, f"{path} contains forbidden control term {term}"


def test_core_detection_does_not_import_copilot_or_llm_clients():
    for relative in (
        "pipeline.py", "detectors.py", "features.py", "schema.py",
        "adapters/jsonl.py", "adapters/pcap.py", "adapters/netflow.py",
        "models/train.py", "models/inference.py",
    ):
        path = CORE_DIR / relative
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "copilot" not in alias.name
                    assert "openai" not in alias.name
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                assert "copilot" not in module
                assert "openai" not in module


OPTIONAL_ML_MODULES = {"sklearn", "lightgbm", "numpy"}


def test_core_modules_use_only_stdlib_and_lazy_optional_ml_dependencies():
    stdlib = set(sys.stdlib_module_names)
    for path in core_python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        is_optional_ml_path = path.as_posix().endswith("models/train.py")
        allowed = stdlib | (OPTIONAL_ML_MODULES if is_optional_ml_path else set())
        for node in ast.walk(tree):
            roots: set[str] = set()
            if isinstance(node, ast.Import):
                roots = {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                roots = {node.module.split(".")[0]}
            unexpected = sorted(root for root in roots if root not in allowed)
            assert not unexpected, f"{path} imports non-stdlib module(s) {unexpected}"

    train_path = CORE_DIR / "models" / "train.py"
    train_tree = ast.parse(train_path.read_text(encoding="utf-8"))
    top_level_roots: set[str] = set()
    for node in train_tree.body:
        if isinstance(node, ast.Import):
            top_level_roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            top_level_roots.add(node.module.split(".")[0])
    assert not (top_level_roots & OPTIONAL_ML_MODULES)
    inference_path = CORE_DIR / "models" / "inference.py"
    inference_tree = ast.parse(inference_path.read_text(encoding="utf-8"))
    inference_roots: set[str] = set()
    for node in ast.walk(inference_tree):
        if isinstance(node, ast.Import):
            inference_roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            inference_roots.add(node.module.split(".")[0])
    assert "sklearn" not in inference_roots
    assert "lightgbm" not in inference_roots


def test_copilot_is_opt_in_and_only_network_capable_module():
    assert CopilotConfig().enabled is False
    copilot_path = CORE_DIR / "copilot.py"
    source = copilot_path.read_text(encoding="utf-8")
    assert "urllib.request" in source
    # Only copilot should mention outbound HTTP helpers.
    for path in core_python_files():
        text = path.read_text(encoding="utf-8")
        assert "urlopen" not in text, f"unexpected outbound HTTP helper in {path}"
        assert "urllib" not in text, f"unexpected urllib usage in {path}"
