from __future__ import annotations

import json
from pathlib import Path

from diodeguard.detectors import DNSAnomalyDetector, EncryptedSessionDetector
from diodeguard.intel import is_tranco_allowlisted, lookup_ja3, tranco_bigram_perplexity


def test_lookup_ja3_hits_real_snapshot_or_custom_file(tmp_path: Path) -> None:
    p = tmp_path / "ja3.json"
    p.write_text(
        json.dumps(
            {
                "ja3": {
                    "b386946a5a44d1ddcc843bc75336dfce": {
                        "reason": "Dridex",
                        "first_seen": "2017-07-14",
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    hit = lookup_ja3("b386946a5a44d1ddcc843bc75336dfce", path=p)
    assert hit is not None and hit["reason"] == "Dridex"
    assert lookup_ja3("0" * 32, path=p) is None
    assert lookup_ja3("not-md5", path=p) is None


def test_encrypted_detector_triggers_on_known_bad_ja3_when_present(monkeypatch) -> None:
    import diodeguard.detectors as det_mod

    monkeypatch.setattr(
        det_mod,
        "lookup_ja3",
        lambda fp: {"reason": "TrickBot"} if fp == "1aa7bf8b97e540ca5edd75f7b8384bfa" else None,
    )
    det = EncryptedSessionDetector()
    res = det.evaluate(
        {"tls_fingerprint": "1aa7bf8b97e540ca5edd75f7b8384bfa", "tls_version": "TLS1.2"},
        {},
    )
    assert res is not None
    assert res.severity == "critical"
    assert res.confidence >= 0.9
    assert res.evidence["tls_ja3_intel_hit"]["reason"] == "TrickBot"
    assert res.evidence["payload_decrypted"] is False


def test_tranco_allowlist_and_perplexity_scoring(tmp_path: Path) -> None:
    p = tmp_path / "tranco.json"
    p.write_text(
        json.dumps(
            {
                "vocab_size": 39,
                "unigrams": {"^": 100, "g": 50, "o": 80, "l": 40, "e": 70},
                "bigrams": {"^g": 30, "go": 40, "oo": 35, "og": 20, "gl": 25, "le": 30, "e$": 40},
                "top_allowlist": ["google.com"],
            }
        ),
        encoding="utf-8",
    )
    assert is_tranco_allowlisted("google.com", path=p) is True
    assert is_tranco_allowlisted("www.google.com", path=p) is True
    # Long encoded subdomain must never be allowlisted (DNS tunnel protection).
    assert is_tranco_allowlisted("a" * 45 + ".google.com", path=p) is False
    ppl_good = tranco_bigram_perplexity("google.com", path=p)
    ppl_bad = tranco_bigram_perplexity("x9qzj7v3k2w8m4p1.com", path=p)
    assert ppl_good is not None and ppl_bad is not None
    assert ppl_bad > ppl_good


def test_dns_detector_uses_tranco_perplexity(monkeypatch) -> None:
    import diodeguard.detectors as det_mod

    monkeypatch.setattr(det_mod, "is_tranco_allowlisted", lambda _d: False)
    monkeypatch.setattr(det_mod, "tranco_bigram_perplexity", lambda _d: 35.0)
    det = DNSAnomalyDetector()
    res = det.evaluate(
        {"event_type": "dns", "query_name": "xkqjz9928malware.com", "record_type": "A"},
        {"dns_query_length": 20, "dns_query_entropy": 3.45, "dns_ngram_rarity": 0.4},
    )
    assert res is not None
    assert res.evidence["dns_tranco_perplexity"] == 35.0
    assert res.evidence["metadata_only"] is True
