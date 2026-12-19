from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.collector import SpoolCollector, run_collector, watch_forever
from diodeguard.alerts import JSONLAlertSink
from diodeguard.pipeline import PipelineConfig, StreamPipeline


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Collect passive capture files dropped into a local read-only spool directory"
    )
    parser.add_argument("--spool-dir", required=True)
    parser.add_argument("--checkpoint", default=None)
    parser.add_argument("--output", default="alerts.jsonl")
    parser.add_argument("--source-prefix", default="spool")
    parser.add_argument("--sflow-base-epoch", type=float, default=None)
    parser.add_argument("--once", action="store_true", help="process currently visible files and exit")
    parser.add_argument("--poll-seconds", type=float, default=1.0)
    parser.add_argument("--max-cycles", type=int, default=None)
    args = parser.parse_args()

    total_alerts = 0
    if args.once:
        collector = SpoolCollector(
            args.spool_dir,
            checkpoint_path=args.checkpoint,
            source_prefix=args.source_prefix,
            base_epoch=args.sflow_base_epoch,
        )
        pipeline = StreamPipeline(config=PipelineConfig(source_id=args.source_prefix))
        with JSONLAlertSink(args.output, append=True) as sink:
            for alert in run_collector(collector, pipeline):
                sink.write(alert)
                total_alerts += 1
        print(json.dumps({
            "wrote_alerts": total_alerts,
            "output": args.output,
            "collector": collector.summary(),
            "pipeline": pipeline.metrics_snapshot(),
        }, indent=2, sort_keys=True))
        return

    with JSONLAlertSink(args.output, append=True) as sink:
        for batch in watch_forever(
            args.spool_dir,
            checkpoint_path=args.checkpoint,
            source_prefix=args.source_prefix,
            base_epoch=args.sflow_base_epoch,
            poll_seconds=args.poll_seconds,
            max_cycles=args.max_cycles,
        ):
            for alert in batch:
                sink.write(alert)
                total_alerts += 1
            if batch:
                print(json.dumps({"wrote_alerts": len(batch), "total_alerts": total_alerts}))


if __name__ == "__main__":
    main()
