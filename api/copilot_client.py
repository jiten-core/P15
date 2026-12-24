"""Optional outbound HTTP LLM caller & local config store (strictly OUTSIDE ``diodeguard/``).

Keeps ``diodeguard/`` 100% free of ``urllib``/network/LLM imports so the monitoring
enclave passes strict zero-network AST audits across every single file.
The LLM is strictly an advisory analyst copilot / second-opinion explainer:
- Never replaces Stage 1 deterministic rules or Stage 2 pure-Python ML.
- Never receives packet payloads — only sanitized structured alert metadata.
- Raw API keys are stored locally in ``var/state/llm_config.json`` (gitignored)
  and are NEVER echoed back by ``GET /api/llm/config``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
import urllib.error
import urllib.request

from diodeguard.copilot import CopilotConfig

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[1] / "var" / "state" / "llm_config.json"

PROVIDER_PRESETS: dict[str, dict[str, str]] = {
    "ollama": {"label": "Ollama (Local)", "base_url": "http://127.0.0.1:11434/v1/chat/completions", "model": "llama3.2"},
    "lmstudio": {"label": "LM Studio (Local)", "base_url": "http://127.0.0.1:1234/v1/chat/completions", "model": "local-model"},
    "openai": {"label": "OpenAI", "base_url": "https://api.openai.com/v1/chat/completions", "model": "gpt-4o-mini"},
    "openrouter": {"label": "OpenRouter", "base_url": "https://openrouter.ai/api/v1/chat/completions", "model": "openai/gpt-4o-mini"},
    "groq": {"label": "Groq", "base_url": "https://api.groq.com/openai/v1/chat/completions", "model": "llama-3.1-8b-instant"},
    "gemini": {"label": "Gemini (OpenAI-compat)", "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions", "model": "gemini-2.0-flash"},
    "custom": {"label": "Custom (OpenAI-compatible)", "base_url": "", "model": ""},
}


def _mask_key(api_key: str) -> str:
    k = api_key.strip()
    if not k:
        return ""
    if len(k) <= 8:
        return "****"
    return f"{k[:3]}...{k[-4:]}"


def load_llm_config(path: Path | None = None) -> dict[str, Any]:
    target = path or DEFAULT_CONFIG_PATH
    if target.is_file():
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {
                    "enabled": bool(data.get("enabled", False)),
                    "provider": str(data.get("provider") or "ollama"),
                    "base_url": str(data.get("base_url") or PROVIDER_PRESETS["ollama"]["base_url"]),
                    "model": str(data.get("model") or PROVIDER_PRESETS["ollama"]["model"]),
                    "api_key": str(data.get("api_key") or ""),
                    "timeout": float(data.get("timeout") or 15.0),
                }
        except (OSError, ValueError, TypeError):
            pass
    return {
        "enabled": False,
        "provider": "ollama",
        "base_url": PROVIDER_PRESETS["ollama"]["base_url"],
        "model": PROVIDER_PRESETS["ollama"]["model"],
        "api_key": "",
        "timeout": 15.0,
    }


def mask_llm_config(cfg: dict[str, Any]) -> dict[str, Any]:
    api_key = str(cfg.get("api_key") or "")
    return {
        "enabled": bool(cfg.get("enabled", False)),
        "provider": str(cfg.get("provider") or "ollama"),
        "base_url": str(cfg.get("base_url") or ""),
        "model": str(cfg.get("model") or ""),
        "timeout": float(cfg.get("timeout") or 15.0),
        "api_key_set": bool(api_key.strip()),
        "api_key_preview": _mask_key(api_key),
        "presets": PROVIDER_PRESETS,
        "outside_core": True,
        "advisory_only": True,
        "payloads_sent": False,
    }


def save_llm_config(
    *,
    enabled: bool,
    provider: str,
    base_url: str,
    model: str,
    api_key: str | None = None,
    clear_key: bool = False,
    timeout: float = 15.0,
    path: Path | None = None,
) -> dict[str, Any]:
    target = path or DEFAULT_CONFIG_PATH
    existing = load_llm_config(target)
    prov = provider.strip().lower() if provider else "custom"
    if prov not in PROVIDER_PRESETS:
        prov = "custom"
    url = base_url.strip()
    if url and not (url.startswith("http://") or url.startswith("https://")):
        raise ValueError("base_url must start with http:// or https://")
    if clear_key:
        final_key = ""
    elif api_key is not None and api_key.strip():
        final_key = api_key.strip()
    else:
        final_key = str(existing.get("api_key") or "")
    data = {
        "enabled": bool(enabled),
        "provider": prov,
        "base_url": url,
        "model": model.strip(),
        "api_key": final_key,
        "timeout": max(2.0, min(float(timeout), 60.0)),
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    return mask_llm_config(data)


def clear_llm_config(path: Path | None = None) -> dict[str, Any]:
    target = path or DEFAULT_CONFIG_PATH
    if target.is_file():
        try:
            target.unlink()
        except OSError:
            pass
    return mask_llm_config(load_llm_config(target))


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
    headers = {"Content-Type": "application/json"}
    if config.api_key:
        headers["Authorization"] = f"Bearer {config.api_key}"
    request = urllib.request.Request(config.base_url, data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(request, timeout=config.timeout) as response:
        body = json.loads(response.read().decode("utf-8"))
    choices = body.get("choices") or []
    if not choices:
        raise ValueError("copilot response contained no choices")
    return str(choices[0].get("message", {}).get("content", "")).strip()


def test_llm_connection(path: Path | None = None) -> dict[str, Any]:
    cfg = load_llm_config(path)
    if not cfg.get("base_url") or not cfg.get("model"):
        raise ValueError("Set both Base URL and Model before testing.")
    cc = CopilotConfig(
        enabled=True,
        base_url=str(cfg["base_url"]),
        model=str(cfg["model"]),
        api_key=str(cfg.get("api_key") or ""),
        timeout=min(float(cfg.get("timeout") or 10.0), 15.0),
    )
    sample = {
        "threat_class": "ddos",
        "severity": "low",
        "metadata_only": True,
        "payload_decrypted": False,
        "note": "Connectivity test — reply in one short sentence confirming readiness.",
    }
    try:
        reply = call_llm_http(sample, cc)
        return {"ok": True, "reply": reply[:300], "model": cc.model, "advisory_only": True}
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        raise ValueError(f"LLM connection failed: {exc}") from exc
