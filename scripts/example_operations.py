from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.config import RuntimeConfig
from diodeguard.signing import generate_key, load_key_file, sign_file, verify_file
from diodeguard.synthetic import generate_traffic_lines, write_traffic_jsonl
from diodeguard.worker import WorkerRuntime


def run_example(output_dir: str | Path, *, key_file: str | Path | None = None) -> dict:
    """Run a self-contained local operations demo: spool -> worker -> checkpoint /
    health / retention / HMAC-signed artifacts. Uses synthetic fixtures only."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    spool = out / "spool"
    spool.mkdir(parents=True, exist_ok=True)
    spool_file = write_traffic_jsonl(spool / "flows.jsonl", 256, seed=11)

    config = RuntimeConfig(
        source_id="ops-demo",
        spool_dir=str(spool),
        checkpoint_path=str(out / "state" / "pipeline_checkpoint.json"),
        collector_checkpoint_path=str(out / "state" / "collector_checkpoint.json"),
        alerts_path=str(out / "alerts.jsonl"),
        health_state_path=str(out / "health.json"),
        baseline_enabled=True,
        retention_max_alerts=500,
        retention_max_file_bytes=2_000_000,
        retention_max_backups=2,
        poll_seconds=0.0,
    )
    config_path = out / "runtime_config.json"
    config_path.write_text(json.dumps(config.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    worker = WorkerRuntime(config)
    first = worker.run_once()

    # Append a deterministic continuation slice to prove byte-offset tailing.
    with spool_file.open("ab") as handle:
        for line in generate_traffic_lines(384, seed=11)[256:]:
            handle.write(line.encode("utf-8") + b"\n")
    second = worker.run_once()
    third = worker.run_once()

    key = load_key_file(key_file) if key_file else generate_key()
    alerts_path = Path(config.alerts_path)
    checkpoint_path = Path(config.checkpoint_path or "")
    signature_paths = [sign_file(alerts_path, key, key_id="ops-demo")]
    if checkpoint_path.exists():
        signature_paths.append(sign_file(checkpoint_path, key, key_id="ops-demo"))
    verified = {
        str(path): verify_file(path, key)
        for path in (alerts_path, checkpoint_path)
        if path.exists()
    }
    return {
        "synthetic": True,
        "disclosure": (
            "Local synthetic operations demo only; counts are not production "
            "accuracy or capacity claims."
        ),
        "output_dir": str(out),
        "config": str(config_path),
        "cycles": [
            {
                "cycle": item["cycle"],
                "alerts_written": item["alerts_written"],
                "processed_events": item["pipeline"]["processed"],
                "health_status": item["health"]["status"],
            }
            for item in (first, second, third)
        ],
        "health_state": str(config.health_state_path),
        "signatures": [str(path) for path in signature_paths],
        "verified": verified,
        "all_verified": all(verified.values()) and bool(verified),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run a local DiodeGuard operations demo")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--key-file", default=None)
    args = parser.parse_args()
    summary = run_example(args.output_dir, key_file=args.key_file)
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
