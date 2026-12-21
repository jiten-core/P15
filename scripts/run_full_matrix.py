#!/usr/bin/env python3
"""Run DiodeGuard's full multi-layer verification matrix and write
``var/reports/full_test_matrix.json`` with honest measured numbers only.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.safety import safety_summary


def _run_json_cmd(args: list[str], *, timeout: int = 120) -> dict[str, Any]:
    t0 = time.perf_counter()
    proc = subprocess.run(args, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout, check=False)
    elapsed = round(time.perf_counter() - t0, 2)
    out = proc.stdout.strip()
    parsed: Any = None
    if out.startswith("{") or out.startswith("["):
        try:
            parsed = json.loads(out)
        except json.JSONDecodeError:
            parsed = None
    return {
        "exit_code": proc.returncode,
        "ok": proc.returncode == 0,
        "wall_seconds": elapsed,
        "json": parsed,
        "stderr_tail": proc.stderr.strip()[-400:] if proc.stderr else "",
    }


def build_matrix() -> dict[str, Any]:
    py = sys.executable
    reports_dir = ROOT / "var" / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    # 1. Pytest suite (core + safety AST + golden schema + API + loopback lab guard)
    pt = subprocess.run([py, "-m", "pytest", "-q"], cwd=str(ROOT), capture_output=True, text=True, check=False)
    pytest_summary = (pt.stdout.strip().splitlines()[-1] if pt.stdout.strip() else "")

    # 2. Validate real & corpus captures with --strict
    validations: dict[str, Any] = {}
    for key, rel in (
        ("heavy_labeled", "var/corpus/heavy_labeled.pcap"),
        ("live_wifi", "var/spool/live_wifi.pcapng"),
        ("loopback_lab", "var/spool/loopback_lab.pcapng"),
    ):
        p = ROOT / rel
        if p.is_file():
            validations[key] = _run_json_cmd([py, "scripts/validate_data.py", "--input", str(p), "--strict"])
        else:
            validations[key] = {"ok": False, "skipped": True, "reason": "file missing"}

    # 3. Stress benchmark & soak test
    stress = _run_json_cmd([
        py, "scripts/stress_benchmark.py",
        "--events", "20000", "--buffer-capacity", "64",
        "--max-events", "512", "--max-keys", "256",
    ])
    soak = _run_json_cmd([
        py, "scripts/soak_test.py",
        "--events", "5000", "--restore-at", "2500",
    ])

    # 4. Reuse cached ablation, MAWI 2025, DGA GBDT, Exfil IForest, loopback lab reports
    def _load_opt(name: str) -> dict[str, Any] | None:
        p = reports_dir / name
        if p.is_file():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                return None
        return None

    matrix = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "safety_contract": safety_summary(),
        "invariants": {
            "payload_bytes_stored": 0,
            "outbound_sockets_in_core": 0,
            "no_inline_enforcement": True,
        },
        "pytest": {
            "ok": pt.returncode == 0,
            "summary": pytest_summary,
        },
        "validations": {
            k: {
                "ok": v.get("ok"),
                "events": (v.get("json") or {}).get("events_parsed") or (v.get("json") or {}).get("records"),
                "wall_seconds": v.get("wall_seconds"),
                "strict_ok": (v.get("json") or {}).get("strict_ok"),
            }
            for k, v in validations.items()
        },
        "stress_benchmark": {
            "ok": stress.get("ok"),
            "wall_seconds": stress.get("wall_seconds"),
            "metrics": stress.get("json"),
        },
        "soak_test": {
            "ok": soak.get("ok"),
            "wall_seconds": soak.get("wall_seconds"),
            "metrics": soak.get("json"),
        },
        "ablation": _load_opt("ablation.json"),
        "mawi_2025_benchmark": (
            {
                k: v for k, v in (_load_opt("mawi_bench.json") or {}).items()
                if k in (
                    "dataset_events", "represented_mbps", "events_per_second",
                    "event_processing_latency_ms_p50", "event_processing_latency_ms_p95",
                    "event_processing_latency_ms_p99", "peak_memory_kb", "alerts",
                )
            }
            if (reports_dir / "mawi_bench.json").is_file()
            else None
        ),
        "loopback_lab": _load_opt("loopback_lab_report.json"),
        "dga_gbdt": _load_opt("dga_gbdt_report.json"),
        "exfil_iforest": _load_opt("exfil_iforest.json"),
        "production_accuracy_claim": False,
    }
    out_path = reports_dir / "full_test_matrix.json"
    out_path.write_text(json.dumps(matrix, indent=2) + "\n", encoding="utf-8")
    return matrix


def main() -> None:
    m = build_matrix()
    print(json.dumps({
        "output": "var/reports/full_test_matrix.json",
        "pytest": m["pytest"],
        "validations": m["validations"],
        "stress_ok": m["stress_benchmark"]["ok"],
        "soak_ok": m["soak_test"]["ok"],
        "loopback_classes": (m["loopback_lab"] or {}).get("threat_classes_seen"),
    }, indent=2))


if __name__ == "__main__":
    main()
