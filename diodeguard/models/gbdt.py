"""Pure-Python inference for JSON-exported decision-tree ensembles (GBDT).

Enables ``HistGradientBoostingClassifier`` / gradient-boosted trees trained
offline in ``scripts/train_dga_gbdt.py`` to run inside ``diodeguard/`` with
ZERO runtime dependency on ``scikit-learn``, ``xgboost``, or ``lightgbm``.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any


def _sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-min(x, 60.0))
        return 1.0 / (1.0 + z)
    z = math.exp(max(x, -60.0))
    return z / (1.0 + z)


def _walk_tree(nodes: list[dict[str, Any]], values: list[float]) -> float:
    """Walk one flat decision tree array (dict-per-node) to its leaf value."""
    idx = 0
    while True:
        node = nodes[idx]
        if node.get("leaf"):
            return float(node["v"])
        feat_idx = int(node["f"])
        val = values[feat_idx]
        if val is None or (isinstance(val, float) and math.isnan(val)):
            idx = int(node["l"]) if node.get("missing_left", True) else int(node["r"])
        elif float(val) <= float(node["t"]):
            idx = int(node["l"])
        else:
            idx = int(node["r"])


class PurePythonGBDT:
    """Lightweight binary GBDT loaded from JSON (zero heavy ML deps)."""

    def __init__(self, payload: dict[str, Any]) -> None:
        self.model_version = str(payload.get("model_version") or "gbdt-json-v1")
        self.feature_names = list(payload.get("feature_names") or [])
        self.baseline = float(payload.get("baseline") or 0.0)
        self.threshold = float(payload.get("threshold") or 0.5)
        self.trees: list[list[dict[str, Any]]] = list(payload.get("trees") or [])
        self.metadata: dict[str, Any] = dict(payload.get("metadata") or {})

    @classmethod
    def load(cls, path: str | Path) -> PurePythonGBDT:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(data)

    def predict_proba(self, feature_map: dict[str, float]) -> float:
        vals = [float(feature_map.get(name, 0.0) or 0.0) for name in self.feature_names]
        raw = self.baseline
        for tree in self.trees:
            raw += _walk_tree(tree, vals)
        return _sigmoid(raw)

    def predict(self, feature_map: dict[str, float]) -> tuple[bool, float]:
        prob = self.predict_proba(feature_map)
        return prob >= self.threshold, prob


VOWELS = frozenset("aeiou")
HEX_CHARS = frozenset("0123456789abcdef")

DNS_LINGUISTIC_FEATURES = (
    "length",
    "entropy",
    "digit_ratio",
    "vowel_ratio",
    "consonant_ratio",
    "max_consonant_run",
    "hex_ratio",
    "unique_ratio",
    "n_labels",
    "max_label_len",
    "sld_len",
    "tranco_bigram_perplexity",
)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(text))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def extract_dns_linguistic_features(
    domain: str,
    *,
    tranco_perplexity: float | None = None,
) -> dict[str, float]:
    """Extract 12 passive linguistic features from a DNS query name (no TTL claim)."""
    clean = str(domain or "").strip().lower().rstrip(".")
    labels = [p for p in clean.split(".") if p]
    sld = labels[-2] if len(labels) >= 2 else (labels[0] if labels else "")
    core = clean.replace(".", "")
    n = float(max(len(core), 1))
    digits = sum(1 for c in core if c.isdigit())
    vowels = sum(1 for c in core if c in VOWELS)
    consonants = sum(1 for c in core if c.isalpha() and c not in VOWELS)
    hexc = sum(1 for c in core if c in HEX_CHARS)
    run = best_run = 0
    for c in core:
        if c.isalpha() and c not in VOWELS:
            run += 1
            if run > best_run:
                best_run = run
        else:
            run = 0
    return {
        "length": float(len(clean)),
        "entropy": round(_shannon_entropy(core), 4),
        "digit_ratio": round(digits / n, 4),
        "vowel_ratio": round(vowels / n, 4),
        "consonant_ratio": round(consonants / n, 4),
        "max_consonant_run": float(best_run),
        "hex_ratio": round(hexc / n, 4),
        "unique_ratio": round(len(set(core)) / n, 4),
        "n_labels": float(len(labels)),
        "max_label_len": float(max((len(p) for p in labels), default=0)),
        "sld_len": float(len(sld)),
        "tranco_bigram_perplexity": float(tranco_perplexity if tranco_perplexity is not None else 0.0),
    }
