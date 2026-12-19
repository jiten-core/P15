from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any

SENSITIVE_KEYS = {
    "payload", "raw_payload", "content", "contents", "secret", "secrets",
    "password", "passwd", "token", "api_key", "authorization", "cookie",
    "private_key", "key_material", "body", "raw_bytes",
}
ALLOWED_ALERT_FIELDS = (
    "timestamp", "flow_id", "threat_class", "confidence", "severity",
    "evidence_features", "model_version", "explanation", "schema_version",
    "detector_id", "source_id", "first_seen", "last_seen",
    "deduplication_key", "deduplication_status", "confidence_semantics",
    "missing_fields", "src_ip", "dst_ip",
)
MAX_EVIDENCE_ITEMS = 12

UNSUPPORTED_INVESTIGATION_QUESTIONS = {
    "ddos": [
        "Do the top destination/protocol concentration values match a known service?",
        "Is the source-diversity spike aligned with legitimate load testing or a maintenance window?",
    ],
    "reconnaissance": [
        "Is the source host expected to contact many destinations or ports?",
        "Do the destination hosts share a common role or subnet?",
    ],
    "c2_beaconing": [
        "Is the destination an approved periodic update or telemetry endpoint?",
        "Does the inter-arrival pattern persist across other sources or services?",
    ],
    "dga_dns_tunnelling": [
        "Is the queried domain expected for this client or resolver path?",
        "Are similar high-entropy queries repeated across the query-rate window?",
    ],
    "encrypted_session_anomaly": [
        "Is the TLS fingerprint expected for this service or sensor baseline?",
        "Is the destination new for this source, and does the timing match other flows?",
    ],
    "data_exfiltration": [
        "Is the destination approved for outbound transfers from this source?",
        "Does the sustained outbound volume match a known backup or replication job?",
    ],
}


@dataclass
class CopilotConfig:
    enabled: bool = False
    api_key: str | None = None
    model: str = "gpt-4o-mini"
    base_url: str = "https://api.openai.com/v1/chat/completions"
    timeout: float = 10.0


def _sanitize_value(value: Any, depth: int = 0) -> Any:
    if depth > 3:
        return "[truncated]"
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_KEYS:
                continue
            result[str(key)] = _sanitize_value(item, depth + 1)
        return result
    if isinstance(value, list):
        return [_sanitize_value(item, depth + 1) for item in value[:MAX_EVIDENCE_ITEMS]]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    text = str(value)
    return text[:500]


def sanitize_alert(alert: dict[str, Any]) -> dict[str, Any]:
    """Keep only allowlisted structured alert fields; drop payloads/secrets."""
    sanitized: dict[str, Any] = {}
    for key in ALLOWED_ALERT_FIELDS:
        if key not in alert:
            continue
        value = alert[key]
        if key == "evidence_features" and isinstance(value, dict):
            evidence = {}
            for evidence_key, evidence_value in list(value.items())[:MAX_EVIDENCE_ITEMS]:
                if str(evidence_key).lower() in SENSITIVE_KEYS:
                    continue
                evidence[str(evidence_key)] = _sanitize_value(evidence_value, 1)
            sanitized[key] = evidence
        elif key == "missing_fields" and isinstance(value, list):
            sanitized[key] = [str(item) for item in value[:20]]
        else:
            sanitized[key] = _sanitize_value(value)
    return sanitized


def _evidence_citations(alert: dict[str, Any]) -> list[str]:
    evidence = alert.get("evidence_features")
    if not isinstance(evidence, dict):
        return []
    return [f"evidence_features.{key}" for key in list(evidence.keys())[:MAX_EVIDENCE_ITEMS]]


def local_summary(alert: dict[str, Any]) -> dict[str, Any]:
    sanitized = sanitize_alert(alert)
    threat_class = str(sanitized.get("threat_class", "unknown"))
    severity = str(sanitized.get("severity", "unknown"))
    confidence = sanitized.get("confidence")
    evidence = sanitized.get("evidence_features") or {}
    top_evidence = []
    for key, value in list(evidence.items())[:6]:
        top_evidence.append(f"{key}={value}")
    evidence_text = ", ".join(top_evidence) if top_evidence else "no additional feature evidence"
    explanation = str(sanitized.get("explanation", "No explanation supplied."))
    summary = (
        f"{threat_class} alert on flow {sanitized.get('flow_id', 'unknown')} "
        f"(severity={severity}, score={confidence}). {explanation} "
        f"Supporting fields: {evidence_text}. "
        "This summary is advisory only and does not change the detector decision."
    )
    questions = list(UNSUPPORTED_INVESTIGATION_QUESTIONS.get(
        threat_class,
        ["Does the evidence match an expected baseline for this environment?"],
    ))
    if sanitized.get("missing_fields"):
        questions.append("Which fields are missing, and could they change the interpretation?")
    return {
        "mode": "local",
        "uses_generated_text": False,
        "summary": summary,
        "evidence_citations": _evidence_citations(sanitized),
        "investigation_questions": questions,
        "uncertainty": (
            "Confidence is a heuristic detector score unless its semantics say calibrated; "
            "metadata indicators do not prove compromise."
        ),
        "confidence_semantics": sanitized.get("confidence_semantics", "unknown"),
        "advisory_only": True,
        "detection_decision_unchanged": True,
        "sanitized_alert": sanitized,
    }


def _call_llm(sanitized_alert: dict[str, Any], config: CopilotConfig) -> str:
    # Optional, explicit opt-in path. Core detection never imports or calls this.
    import urllib.request

    prompt = (
        "You are an advisory analyst copilot for passive network metadata alerts. "
        "Use only the structured alert JSON supplied. Do not claim to have probed, "
        "blocked, decrypted, or modified anything. Summarize the evidence, list two "
        "investigation questions, and state uncertainty. Return concise plain text. "
        "Structured alert: " + json.dumps(sanitized_alert, sort_keys=True)
    )
    payload = json.dumps({
        "model": config.model,
        "messages": [
            {"role": "system", "content": "Advisory only; never perform active network actions or override detectors."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.1,
    }).encode("utf-8")
    request = urllib.request.Request(
        config.base_url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {config.api_key or ''}",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=config.timeout) as response:
        body = json.loads(response.read().decode("utf-8"))
    choices = body.get("choices") or []
    if not choices:
        raise ValueError("copilot response contained no choices")
    return str(choices[0].get("message", {}).get("content", "")).strip()


def summarize_alert(alert: dict[str, Any], config: CopilotConfig | None = None) -> dict[str, Any]:
    """Summarize a structured alert. LLM is used only when explicitly enabled."""
    config = config or CopilotConfig()
    base = local_summary(alert)
    if not config.enabled or not config.api_key:
        if config.enabled and not config.api_key:
            base["mode"] = "local_fallback"
            base["fallback_reason"] = "copilot enabled but no API key configured"
        return base
    try:
        text = _call_llm(base["sanitized_alert"], config)
        if not text:
            raise ValueError("empty copilot response")
        result = dict(base)
        result["mode"] = "llm_advisory"
        result["uses_generated_text"] = True
        result["summary"] = text[:2000]
        result["confidence_semantics"] = base["confidence_semantics"]
        # Fixed guardrail language stays attached regardless of generated text.
        result["uncertainty"] = (
            "Generated text is assistive and based only on the structured alert; it may be "
            "incomplete. Confidence semantics: " + str(base["confidence_semantics"]) + "."
        )
        return result
    except Exception as exc:
        fallback = dict(base)
        fallback["mode"] = "local_fallback"
        fallback["fallback_reason"] = f"copilot API unavailable: {type(exc).__name__}"
        return fallback
