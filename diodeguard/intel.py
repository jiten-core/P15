"""Offline, metadata-only threat-intelligence & benign baseline lookups.

Reads optional local snapshots compiled by ``scripts/build_ja3_intel.py`` and
``scripts/build_tranco_baseline.py``. Zero network access, zero decryption,
graceful no-op when files are absent.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
BUNDLED_JA3_PATH = ROOT / "intel" / "ja3_blocklist.json"
BUNDLED_TRANCO_PATH = ROOT / "intel" / "tranco_ngram.json"
DEFAULT_JA3_PATH = ROOT / "var" / "intel" / "ja3_blocklist.json"
DEFAULT_TRANCO_PATH = ROOT / "var" / "datasets" / "tranco_ngram.json"


def _resolve_intel_path(path: Path, default_path: Path, bundled_path: Path) -> Path:
    if path.is_file():
        return path
    if path == default_path and bundled_path.is_file():
        return bundled_path
    return path

_JA3_CACHE: tuple[Path, int, dict[str, dict[str, str]]] | None = None
_TRANCO_CACHE: tuple[Path, int, dict[str, Any]] | None = None


def lookup_ja3(fingerprint: str | None, path: Path = DEFAULT_JA3_PATH) -> dict[str, str] | None:
    """Return malware intel entry for a known-bad JA3 MD5, or None."""
    global _JA3_CACHE
    if not fingerprint:
        return None
    fp = str(fingerprint).strip().lower()
    if len(fp) != 32:
        return None
    path = _resolve_intel_path(path, DEFAULT_JA3_PATH, BUNDLED_JA3_PATH)
    if not path.is_file():
        return None
    mtime = path.stat().st_mtime_ns
    if _JA3_CACHE is None or _JA3_CACHE[0] != path or _JA3_CACHE[1] != mtime:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            table = raw.get("ja3") if isinstance(raw, dict) else {}
            _JA3_CACHE = (path, mtime, table if isinstance(table, dict) else {})
        except (OSError, json.JSONDecodeError):
            _JA3_CACHE = (path, mtime, {})
    return _JA3_CACHE[2].get(fp)


def _load_tranco(path: Path = DEFAULT_TRANCO_PATH) -> dict[str, Any]:
    global _TRANCO_CACHE
    path = _resolve_intel_path(path, DEFAULT_TRANCO_PATH, BUNDLED_TRANCO_PATH)
    if not path.is_file():
        return {}
    mtime = path.stat().st_mtime_ns
    if _TRANCO_CACHE is None or _TRANCO_CACHE[0] != path or _TRANCO_CACHE[1] != mtime:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                allow_set = {str(d).lower().rstrip(".") for d in (raw.get("top_allowlist") or [])}
                _TRANCO_CACHE = (
                    path,
                    mtime,
                    {
                        "allowlist": allow_set,
                        "unigrams": raw.get("unigrams") or {},
                        "bigrams": raw.get("bigrams") or {},
                        "vocab_size": max(int(raw.get("vocab_size") or 39), 1),
                    },
                )
            else:
                _TRANCO_CACHE = (path, mtime, {})
        except (OSError, json.JSONDecodeError):
            _TRANCO_CACHE = (path, mtime, {})
    return _TRANCO_CACHE[2]


COMMON_CDN_DOMAINS: frozenset[str] = frozenset({
    "googlevideo.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "google.com",
    "akamaiedge.net",
    "akamaized.net",
    "akamaihd.net",
    "akamai.net",
    "akamaitechnologies.com",
    "edgekey.net",
    "edgesuite.net",
    "cloudfront.net",
    "amazonaws.com",
    "apple.com",
    "cdn-apple.com",
    "apple-dns.net",
    "icloud.com",
    "mzstatic.com",
    "microsoft.com",
    "windowsupdate.com",
    "windows.com",
    "office.com",
    "office.net",
    "live.com",
    "azureedge.net",
    "msedge.net",
    "cloudflare.com",
    "cloudflare-dns.com",
    "fastly.net",
    "fastlylb.net",
    "jsdelivr.net",
    "fbcdn.net",
    "whatsapp.net",
    "netflix.com",
    "nflxvideo.net",
    "github.com",
    "githubusercontent.com",
    "digicert.com",
    "letsencrypt.org",
})


def registrable_domain(name: str) -> str:
    """Return eTLD+1 base domain (handles common two-part public suffixes conservatively)."""
    clean = str(name or "").strip().lower().rstrip(".")
    parts = [p for p in clean.split(".") if p]
    if len(parts) < 2:
        return clean
    two_part_suffixes = {
        "co.uk", "org.uk", "gov.uk", "ac.uk",
        "co.in", "gov.in", "nic.in", "ac.in", "net.in", "org.in",
        "com.au", "net.au", "org.au", "gov.au",
        "co.jp", "ne.jp", "or.jp",
    }
    if len(parts) >= 3 and ".".join(parts[-2:]) in two_part_suffixes:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _registrable_domain(name: str) -> str:
    return registrable_domain(name)


def is_tranco_allowlisted(
    domain: str | None,
    path: Path = DEFAULT_TRANCO_PATH,
    *,
    allow_cdn_subdomains: bool = False,
) -> bool:
    """Return True when exact domain or registrable parent is in top allowlist.

    When ``allow_cdn_subdomains=True`` (used by ``balanced_live`` /
    ``public_high_noise``), also allow known CDN/OS eTLD+1 parents with long
    subdomain labels, while still refusing high-entropy tunnel-like single labels.
    """
    if not domain:
        return False
    clean = str(domain).strip().lower().rstrip(".")
    reg = registrable_domain(clean)
    if allow_cdn_subdomains and reg in COMMON_CDN_DOMAINS:
        sub = clean[: -(len(reg) + 1)] if clean.endswith("." + reg) else ""
        if not sub:
            return True
        labels = [lbl for lbl in sub.split(".") if lbl]
        # Never blindly allowlist obvious base32/hex DNS tunnel payloads.
        suspicious_tunnel = any(len(lbl) >= 28 and "-" not in lbl for lbl in labels)
        if not suspicious_tunnel:
            return True
    data = _load_tranco(path)
    allow: set[str] = data.get("allowlist") or set()
    if not allow:
        return False
    if len(clean) > 40:
        if not allow_cdn_subdomains:
            # Never allowlist long subdomain tunnels (e.g. <encoded>.google.com).
            return False
        sub = clean[: -(len(reg) + 1)] if clean.endswith("." + reg) else ""
        labels = [lbl for lbl in sub.split(".") if lbl]
        if any(len(lbl) >= 24 and "-" not in lbl for lbl in labels):
            return False
    return clean in allow or reg in allow


def tranco_bigram_perplexity(domain: str | None, path: Path = DEFAULT_TRANCO_PATH) -> float | None:
    """Compute add-1 smoothed char-bigram perplexity against Tranco Top-100k."""
    if not domain:
        return None
    data = _load_tranco(path)
    bigrams: dict[str, int] = data.get("bigrams") or {}
    unigrams: dict[str, int] = data.get("unigrams") or {}
    if not bigrams or not unigrams:
        return None
    vocab_size = int(data.get("vocab_size") or 39)
    reg = _registrable_domain(domain)
    sld = reg.split(".", 1)[0] if reg else ""
    if len(sld) < 3:
        return None
    padded = f"^{sld}$"
    total_log = 0.0
    steps = max(len(padded) - 1, 1)
    for a, b in zip(padded, padded[1:]):
        bi_cnt = int(bigrams.get(a + b, 0))
        uni_cnt = int(unigrams.get(a, 0))
        prob = (bi_cnt + 1.0) / (uni_cnt + vocab_size)
        total_log += math.log2(prob)
    return round(2.0 ** (-total_log / steps), 3)
