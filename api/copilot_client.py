"""Optional outbound HTTP LLM caller (strictly OUTSIDE ``diodeguard/``).

Keeps ``diodeguard/`` 100% free of ``urllib``/network imports so the monitoring
enclave passes strict zero-network AST audits across every single file.
"""

from __future__ import annotations

import json
from typing import Any
import urllib.request

from diodeguard.copilot import CopilotConfig


def call_llm_http(sanitized_alert: dict[str, Any], config: CopilotConfig) -> str:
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
