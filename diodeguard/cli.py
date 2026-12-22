from __future__ import annotations

import argparse
import json

from .adapters import AdapterError, create_adapter, detect_adapter_format
from .alerts import JSONLAlertSink
from .baselines import LinkServiceBaseline
from .checkpoint import load_pipeline_checkpoint, save_pipeline_checkpoint
from .config import RuntimeConfig, load_runtime_config
from .pipeline import StreamPipeline, run_adapter


def _apply_runtime_overrides(pipeline: StreamPipeline, args: argparse.Namespace) -> None:
    if args.source_id:
        pipeline.config.source_id = args.source_id
    if args.suppression_seconds is not None:
        pipeline.config.suppression_seconds = max(0.0, float(args.suppression_seconds))
        pipeline.deduplicator.window_seconds = pipeline.config.suppression_seconds
    if getattr(args, "profile", None):
        pipeline.config.detection_profile = str(args.profile)
        pipeline.config.sensitivity_profile = str(args.profile)
    if args.baseline_enabled is not None:
        pipeline.config.baseline_enabled = bool(args.baseline_enabled)
        if args.baseline_enabled and pipeline.baseline is None:
            pipeline.baseline = LinkServiceBaseline()
        elif not args.baseline_enabled:
            pipeline.baseline = None


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay passive network metadata into DiodeGuard")
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", default="alerts.jsonl")
    parser.add_argument(
        "--input-format",
        choices=("auto", "jsonl", "pcap", "netflow", "ipfix", "sflow", "zeek"),
        default="auto",
        help=(
            "passive input adapter format (auto sniffs PCAP/NetFlow v5/v9/IPFIX/sFlow/Zeek "
            "files and defaults to JSONL)"
        ),
    )
    parser.add_argument("--source-id", default=None)
    parser.add_argument(
        "--suppression-seconds", type=float, default=None,
        help="alert suppression window; defaults to config/15 seconds",
    )
    parser.add_argument(
        "--sflow-base-epoch",
        type=float,
        default=None,
        help="optional collection timestamp (epoch seconds) for sFlow datagrams, which carry no wall clock",
    )
    parser.add_argument("--config", default=None, help="runtime JSON config file")
    parser.add_argument(
        "--checkpoint-in", default=None,
        help="resume pipeline feature/dedup/baseline/metrics state from a checkpoint",
    )
    parser.add_argument(
        "--checkpoint-out", default=None,
        help="save pipeline state after replay for a later restart",
    )
    parser.add_argument(
        "--profile",
        choices=("standard", "balanced_live", "public_high_noise"),
        default=None,
        help="detection sensitivity profile (default: standard)",
    )
    parser.add_argument(
        "--baseline-enabled",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="enable or disable link/service baseline learning",
    )
    args = parser.parse_args()

    if args.checkpoint_in and args.config:
        parser.error("--config and --checkpoint-in cannot be combined; checkpoint state carries its own config")

    if args.checkpoint_in:
        try:
            pipeline = load_pipeline_checkpoint(args.checkpoint_in)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            parser.error(f"cannot load checkpoint: {exc}")
        _apply_runtime_overrides(pipeline, args)
    else:
        try:
            config = load_runtime_config(args.config) if args.config else RuntimeConfig()
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            parser.error(f"cannot load config: {exc}")
        pipeline = config.build_pipeline()
        _apply_runtime_overrides(pipeline, args)

    actual_format = (
        detect_adapter_format(args.input)
        if args.input_format == "auto"
        else args.input_format
    )
    adapter_source = (
        args.source_id
        or (pipeline.config.source_id if (args.config or args.checkpoint_in) else None)
    )
    try:
        adapter = create_adapter(
            args.input,
            format=args.input_format,
            source_id=adapter_source,
            base_epoch=args.sflow_base_epoch,
        )
    except ValueError as exc:
        parser.error(str(exc))
    source_id = args.source_id or adapter.source_id
    count = 0
    try:
        with JSONLAlertSink(args.output, append=bool(args.checkpoint_in)) as sink:
            for alert in run_adapter(adapter, pipeline):
                sink.write(alert)
                count += 1
    except AdapterError as exc:
        parser.error(str(exc))
    if args.checkpoint_out:
        save_pipeline_checkpoint(
            pipeline,
            args.checkpoint_out,
            stream_offset=pipeline.metrics.processed,
            stream_state={
                "source": source_id,
                "input_format": actual_format,
                "output": args.output,
            },
        )
    summary = {
        "wrote_alerts": count,
        "output": args.output,
        "source": source_id,
        "input_format": actual_format,
        "processed_events": pipeline.metrics.processed,
        "malformed": pipeline.metrics.malformed,
        "parse_errors": adapter.parse_errors,
        "suppressed_duplicates": pipeline.metrics.alerts_suppressed,
        "degraded": pipeline.metrics.degraded,
        "baseline_enabled": pipeline.baseline is not None,
        "checkpoint_out": args.checkpoint_out,
        "stream_offset": pipeline.metrics.processed,
    }
    print(f"Wrote {count} alerts to {args.output}")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
