from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.retention import RetentionPolicy, apply_retention


def main() -> None:
    parser = argparse.ArgumentParser(description="Apply bounded retention to a DiodeGuard alert JSONL file")
    parser.add_argument("--alerts", required=True)
    parser.add_argument("--max-file-bytes", type=int, default=None)
    parser.add_argument("--max-alerts", type=int, default=None)
    parser.add_argument("--max-age-days", type=float, default=None)
    parser.add_argument("--max-backups", type=int, default=3)
    parser.add_argument("--now-epoch", type=float, default=None)
    args = parser.parse_args()
    policy = RetentionPolicy(
        max_file_bytes=args.max_file_bytes,
        max_alerts=args.max_alerts,
        max_age_days=args.max_age_days,
        max_backups=args.max_backups,
    )
    summary = apply_retention(args.alerts, policy, now=args.now_epoch)
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
