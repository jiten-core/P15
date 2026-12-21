#!/usr/bin/env python3
"""Build a compact benign DNS char n-gram baseline from Tranco Top-1M.

Reads ``var/datasets/tranco_top1m.csv.zip`` (or ``.csv``) and writes
``var/datasets/tranco_ngram.json`` containing add-k bigram/trigram counts and
top benign domain suffixes for passive DGA/DNS rarity scoring.

Lives outside ``diodeguard/``; strictly offline and read-only.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import zipfile


def extract_sld(domain: str) -> str:
    d = str(domain or "").strip().lower().rstrip(".")
    if not d:
        return ""
    parts = d.split(".")
    return parts[-2] if len(parts) >= 2 else parts[0]


def _iter_domains(src: Path, limit: int):
    if src.suffix.lower() == ".zip":
        with zipfile.ZipFile(src) as zf:
            name = zf.namelist()[0]
            with zf.open(name) as fh:
                for idx, raw in enumerate(fh):
                    if limit and idx >= limit:
                        break
                    line = raw.decode("utf-8", errors="replace").strip()
                    if "," in line:
                        yield line.split(",", 1)[1].strip().lower()
    else:
        with src.open("r", encoding="utf-8", errors="replace") as fh:
            for idx, line in enumerate(fh):
                if limit and idx >= limit:
                    break
                line = line.strip()
                if "," in line:
                    yield line.split(",", 1)[1].strip().lower()


def build_tranco_baseline(
    src: Path,
    out: Path,
    *,
    top_n: int = 100_000,
    allowlist_n: int = 5_000,
) -> dict[str, object]:
    bigrams: Counter[str] = Counter()
    unigrams: Counter[str] = Counter()
    allowlist: list[str] = []
    vocab: set[str] = set()
    total = 0

    for domain in _iter_domains(src, top_n):
        if not domain:
            continue
        total += 1
        if len(allowlist) < allowlist_n:
            allowlist.append(domain)
        sld = extract_sld(domain)
        if not sld:
            continue
        padded = f"^{sld}$"
        for ch in padded:
            vocab.add(ch)
        for a, b in zip(padded, padded[1:]):
            unigrams[a] += 1
            bigrams[a + b] += 1

    payload = {
        "source": str(src.name),
        "domains_indexed": total,
        "allowlist_count": len(allowlist),
        "vocab_size": len(vocab),
        "vocab": sorted(vocab),
        "unigrams": dict(unigrams.most_common()),
        "bigrams": dict(bigrams.most_common(1200)),
        "top_allowlist": allowlist,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")
    return {
        "output": str(out),
        "domains_indexed": total,
        "vocab_size": len(vocab),
        "bigrams_kept": len(payload["bigrams"]),
        "allowlist_count": len(allowlist),
        "bytes": out.stat().st_size,
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Build benign DNS n-gram baseline from Tranco Top-1M.")
    parser.add_argument("--input", default="var/datasets/tranco_top1m.csv.zip")
    parser.add_argument("--output", default="var/datasets/tranco_ngram.json")
    parser.add_argument("--top-n", type=int, default=100_000)
    parser.add_argument("--allowlist-n", type=int, default=5_000)
    args = parser.parse_args(argv)
    res = build_tranco_baseline(
        Path(args.input), Path(args.output), top_n=args.top_n, allowlist_n=args.allowlist_n
    )
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
