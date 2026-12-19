from __future__ import annotations

from diodeguard.copilot import CopilotConfig, local_summary, sanitize_alert, summarize_alert


def sample_alert():
    return {
        "timestamp": "2026-01-01T00:00:00Z",
        "flow_id": "f-1",
        "threat_class": "data_exfiltration",
        "confidence": 0.76,
        "severity": "high",
        "evidence_features": {
            "bytes_out": 200000,
            "bytes_in": 100,
            "out_in_byte_ratio": 2000.0,
            "payload": "secret payload data",
            "nested": {"secret": "token", "ok": 1},
        },
        "model_version": "heuristics-v0.1",
        "explanation": "Outbound ratio high.",
        "payload": "raw secret",
        "raw_payload": "should be dropped",
        "custom_unknown_field": "ignored",
        "confidence_semantics": "heuristic_score_uncalibrated",
        "missing_fields": ["packets"],
    }


def test_sanitize_alert_allowlist_and_secret_stripping():
    sanitized = sanitize_alert(sample_alert())
    assert "payload" not in sanitized
    assert "raw_payload" not in sanitized
    assert "custom_unknown_field" not in sanitized
    assert "payload" not in sanitized["evidence_features"]
    assert "secret" not in sanitized["evidence_features"]["nested"]
    assert sanitized["evidence_features"]["nested"]["ok"] == 1
    assert sanitized["flow_id"] == "f-1"


def test_local_summary_is_advisory_and_cites_evidence():
    summary = local_summary(sample_alert())
    assert summary["mode"] == "local"
    assert summary["uses_generated_text"] is False
    assert summary["advisory_only"] is True
    assert summary["detection_decision_unchanged"] is True
    assert "evidence_features.bytes_out" in summary["evidence_citations"]
    assert summary["investigation_questions"]
    assert "heuristic" in summary["uncertainty"]
    assert summary["confidence_semantics"] == "heuristic_score_uncalibrated"
    assert "raw secret" not in summary["summary"]


def test_copilot_defaults_off_and_falls_back_without_key():
    config = CopilotConfig()
    assert config.enabled is False
    result = summarize_alert(sample_alert())
    assert result["mode"] == "local"
    assert result["advisory_only"] is True

    enabled_without_key = summarize_alert(sample_alert(), CopilotConfig(enabled=True, api_key=None))
    assert enabled_without_key["mode"] == "local_fallback"
    assert enabled_without_key["advisory_only"] is True
    assert "API key" in enabled_without_key["fallback_reason"]


def test_copilot_missing_evidence_and_unknown_class():
    summary = local_summary({
        "flow_id": "x", "threat_class": "unknown-class", "severity": "low",
        "confidence": 0.1, "explanation": "test",
    })
    assert summary["evidence_citations"] == []
    assert summary["investigation_questions"]
    assert "data_exfiltration" not in summary["summary"]
