"""Machine-readable safety boundary for DiodeGuard.

The core detection path is passive, read-only, metadata-only, and never performs
probing, handshakes, decryption, blocking, or production control.
"""

PASSIVE_ONLY = True
READ_ONLY_INGEST = True
NO_DECRYPTION = True
NO_ACTIVE_PROBING = True
NO_INLINE_ENFORCEMENT = True
NO_PRODUCTION_CALLBACKS = True
CORE_DETECTION_INDEPENDENT_OF_LLM = True

SAFETY_BOUNDARY = {
    "passive_only": PASSIVE_ONLY,
    "read_only_ingest": READ_ONLY_INGEST,
    "no_decryption": NO_DECRYPTION,
    "no_active_probing": NO_ACTIVE_PROBING,
    "no_inline_enforcement": NO_INLINE_ENFORCEMENT,
    "no_production_callbacks": NO_PRODUCTION_CALLBACKS,
    "core_detection_independent_of_llm": CORE_DETECTION_INDEPENDENT_OF_LLM,
    "optional_copilot": "explicit opt-in on structured alerts only; never performs detection",
}


def safety_summary() -> dict[str, object]:
    return dict(SAFETY_BOUNDARY)
