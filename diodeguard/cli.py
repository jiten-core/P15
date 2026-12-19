from __future__ import annotations
import argparse, json
from pathlib import Path
from .pipeline import run_jsonl

def main():
    p = argparse.ArgumentParser(description="Replay passive network metadata into DiodeGuard")
    p.add_argument("--input", required=True)
    p.add_argument("--output", default="alerts.jsonl")
    args = p.parse_args()
    count = 0
    with Path(args.input).open() as src, Path(args.output).open("w") as dst:
        for alert in run_jsonl(src):
            dst.write(json.dumps(alert) + "\n")
            count += 1
    print(f"Wrote {count} alerts to {args.output}")

if __name__ == "__main__":
    main()
