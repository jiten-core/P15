from __future__ import annotations

import argparse
from dataclasses import replace
import json
import logging
from pathlib import Path
import signal
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.config import RuntimeConfig, load_runtime_config
from diodeguard.service import (
    ServiceError,
    SingleInstanceLock,
    configure_logging,
    preflight,
)
from diodeguard.worker import WorkerRuntime


def _wait_or_stop(stop: dict[str, bool], seconds: float) -> bool:
    """Sleep in short slices so a shutdown signal is handled promptly."""
    deadline = time.monotonic() + max(0.0, float(seconds))
    while not stop["requested"]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(0.2, remaining))
    return True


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
    parser.add_argument("--lock-path", default=None)
    parser.add_argument("--cycles", type=int, default=1)
    parser.add_argument("--poll-seconds", type=float, default=None)
    parser.add_argument("--forever", action="store_true")
    parser.add_argument(
        "--skip-preflight",
        action="store_true",
        help="start even when local path/permission preflight checks fail",
    )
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
    if args.lock_path is not None:
        overrides["lock_path"] = args.lock_path
    if args.poll_seconds is not None:
        overrides["poll_seconds"] = args.poll_seconds
    if overrides:
        try:
            config = replace(config, **overrides)
            config.validate()
        except ValueError as exc:
            parser.error(str(exc))

    try:
        configure_logging(
            level=config.log_level,
            log_path=config.log_path,
            max_bytes=config.log_max_bytes,
            backup_count=config.log_backup_count,
        )
    except OSError as exc:
        parser.error(f"cannot configure logging: {exc}")
    logger = logging.getLogger("diodeguard.worker")

    if not args.skip_preflight:
        report = preflight(config)
        for warning in report.get("warnings") or []:
            logger.warning("preflight warning: %s", warning)
        if not report["ok"]:
            logger.error("preflight failed: %s", "; ".join(report["errors"]))
            print(json.dumps(report, indent=2, sort_keys=True), file=sys.stderr, flush=True)
            raise SystemExit(2)

    lock: SingleInstanceLock | None = None
    if config.lock_path:
        lock = SingleInstanceLock(config.lock_path)
        try:
            lock.acquire()
        except (ServiceError, OSError) as exc:
            logger.error("single-instance lock unavailable: %s", exc)
            print(
                json.dumps({"service": "diodeguard", "status": "locked", "error": str(exc)}),
                file=sys.stderr,
                flush=True,
            )
            raise SystemExit(3)

    stop = {"requested": False}

    def _request_stop(signum: int, _frame: object) -> None:
        if not stop["requested"]:
            stop["requested"] = True
            logger.info("shutdown signal received: %s", signum)

    previous_handlers: list[tuple[int, object]] = []
    for signal_name in ("SIGTERM", "SIGINT", "SIGBREAK"):
        signal_value = getattr(signal, signal_name, None)
        if signal_value is None:
            continue
        try:
            previous = signal.getsignal(signal_value)
            signal.signal(signal_value, _request_stop)
            previous_handlers.append((signal_value, previous))
        except (ValueError, OSError):
            pass

    failed = False
    try:
        try:
            worker = WorkerRuntime(config)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            parser.error(str(exc))

        logger.info(
            "worker starting: source_id=%s spool_dir=%s queue_path=%s",
            config.source_id, config.spool_dir, config.queue_path,
        )
        index = 0
        while not stop["requested"] and (args.forever or index < max(0, args.cycles)):
            try:
                result = worker.run_once()
            except KeyboardInterrupt:
                stop["requested"] = True
                break
            except Exception as exc:  # noqa: BLE001 - keep the service loop alive
                failed = True
                logger.exception("worker cycle failed unexpectedly")
                print(
                    json.dumps({"service": "diodeguard", "cycle": index + 1, "error": str(exc)}),
                    file=sys.stderr,
                    flush=True,
                )
                if not args.forever:
                    break
                index += 1
                if _wait_or_stop(stop, config.poll_seconds):
                    break
                continue

            index += 1
            payload = {
                "cycle": result["cycle"],
                "alerts_written": result["alerts_written"],
                "processed_events": result["pipeline"]["processed"],
                "degraded": bool(
                    result["health"].get("degraded") or result["pipeline"]["degraded"]
                ),
                "degraded_reasons": list(result["health"].get("degraded_reasons") or []),
                "health_status": result["health"]["status"],
                "checkpoint": result["checkpoint"],
                "skipped": result.get("skipped"),
                "errors": result.get("errors") or [],
            }
            print(json.dumps(payload, sort_keys=True), flush=True)
            if payload["degraded"] or payload["errors"]:
                logger.warning("cycle degraded: %s", json.dumps(payload, sort_keys=True))
            else:
                logger.info(
                    "cycle=%s processed=%s alerts_written=%s status=%s",
                    payload["cycle"], payload["processed_events"],
                    payload["alerts_written"], payload["health_status"],
                )
            if args.forever and result["alerts_written"] == 0:
                # Avoid a busy loop when no new local files/events are present.
                if _wait_or_stop(stop, config.poll_seconds):
                    break
        if stop["requested"]:
            logger.info("worker stopped gracefully")
    except KeyboardInterrupt:
        logger.info("worker interrupted; shutting down")
    finally:
        for signal_value, previous in previous_handlers:
            try:
                signal.signal(signal_value, previous)  # type: ignore[arg-type]
            except (ValueError, OSError, TypeError):
                pass
        if lock is not None:
            lock.release()
            logger.info("single-instance lock released")
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
