from __future__ import annotations
from dataclasses import asdict, dataclass
from typing import Any

@dataclass
class Alert:
    timestamp: str
    flow_id: str
    threat_class: str
    confidence: float
    severity: str
    evidence_features: dict[str, Any]
    model_version: str
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
