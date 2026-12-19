from __future__ import annotations

import argparse
from dataclasses import replace
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.config import RuntimeConfig, load_runtime_config
from diodeguard.worker import WorkerRuntime


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the local DiodeGuard spool/queue worker with checkpoints and health state"
    )
    parser.add_argument("--config", default=None, help="runtime JSON config path")
    parser.add_argument("--spool-dir", default=None)
    parser.add_argument("--queue-path", default=None)
    parser.add_argument("--output", default=None, help="alert JSONL output override")
    parser.add_argument("--checkpoint", default=None, help="pipeline checkpoint path override")
    parser.add_argument("--collector-checkpoint", default=None)
    parser.add_argument("--health-state", default=None)
    parser.add_argument("--cycles", type=int, default=1)
    parser.add_argument("--poll-seconds", type=float, default=None)
    parser.add_argument("--forever", action="store_true")
    args = parser.parse_args()

    try:
        config = load_runtime_config(args.config) if args.config else RuntimeConfig()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(f"cannot load config: {exc}")
    overrides = {}
    if args.spool_dir is not None:
        overrides["spool_dir"] = args.spool_dir
    if args.queue_path is not None:
        overrides["queue_path"] = args.queue_path
    if args.output is not None:
        overrides["alerts_path"] = args.output
    if args.checkpoint is not None:
        overrides["checkpoint_path"] = args.checkpoint
    if args.collector_checkpoint is not None:
        overrides["collector_checkpoint_path"] = args.collector_checkpoint
    if args.health_state is not None:
        overrides["health_state_path"] = args.health_state
    if args.poll_seconds is not None:
        overrides["poll_seconds"] = args.poll_seconds
    if overrides:
        config = replace(config, **overrides)
        config.validate()
    try:
        worker = WorkerRuntime(config)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))

    index = 0
    while args.forever or index < max(0, args.cycles):
        result = worker.run_once()
        index += 1
        print(json.dumps({
            "cycle": result["cycle"],
            "alerts_written": result["alerts_written"],
            "processed_events": result["pipeline"]["processed"],
            "degraded": result["pipeline"]["degraded"],
            "health_status": result["health"]["status"],
            "checkpoint": result["checkpoint"],
        }, sort_keys=True), flush=True)
        if args.forever and result["alerts_written"] == 0:
            # Avoid a busy loop when no new local files/events are present.
            time.sleep(max(0.0, config.poll_seconds))


if __name__ == "__main__":
    main()
