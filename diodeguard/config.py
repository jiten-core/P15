from __future__ import annotations

from dataclasses import asdict, dataclass, fields
import json
import os
from pathlib import Path
from typing import Any, Mapping

from .features import DEFAULT_SKETCH_BITS, DEFAULT_SKETCH_THRESHOLD, FeatureConfig
from .exporters import SUPPORTED_EXPORT_FORMATS
from .pipeline import PipelineConfig, StreamPipeline
from .retention import RetentionPolicy

CONFIG_VERSION = 1
ENV_PREFIX = "DIODEGUARD_"

_INT_FIELDS = {
    "max_events",
    "max_keys",
    "max_fanout",
    "max_buffer",
    "sketch_threshold",
    "sketch_bits",
    "queue_max_items",
    "queue_max_bytes",
    "queue_batch_size",
    "retention_max_file_bytes",
    "retention_max_alerts",
    "retention_max_backups",
    "log_max_bytes",
    "log_backup_count",
    "min_free_bytes",
}
_FLOAT_FIELDS = {
    "suppression_seconds",
    "max_lateness_seconds",
    "ttl_seconds",
    "poll_seconds",
    "retention_max_age_days",
}
_BOOL_FIELDS = {"baseline_enabled", "siem_export_append"}
_OPTIONAL_FIELDS = {
    "checkpoint_path",
    "queue_path",
    "spool_dir",
    "collector_checkpoint_path",
    "health_state_path",
    "retention_max_file_bytes",
    "retention_max_alerts",
    "retention_max_age_days",
    "lock_path",
    "log_path",
    "siem_export_path",
}
_STRING_FIELDS = {
    "source_id",
    "alerts_path",
    "queue_path",
    "spool_dir",
    "collector_checkpoint_path",
    "checkpoint_path",
    "health_state_path",
    "log_level",
    "lock_path",
    "log_path",
    "siem_export_path",
    "siem_export_format",
    "detection_profile",
}


@dataclass
class RuntimeConfig:
    source_id: str = "jsonl-replay"
    max_events: int = 5000
    max_keys: int = 4096
    max_fanout: int = 512
    suppression_seconds: float = 15.0
    max_lateness_seconds: float = 300.0
    ttl_seconds: float = 1800.0
    max_buffer: int = 10000
    baseline_enabled: bool = False
    sketch_threshold: int = DEFAULT_SKETCH_THRESHOLD
    sketch_bits: int = DEFAULT_SKETCH_BITS
    checkpoint_path: str | None = None
    queue_path: str | None = None
    queue_max_items: int = 10000
    queue_max_bytes: int = 64 * 1024 * 1024
    queue_batch_size: int = 1000
    spool_dir: str | None = None
    collector_checkpoint_path: str | None = None
    poll_seconds: float = 1.0
    alerts_path: str = "alerts.jsonl"
    health_state_path: str | None = None
    retention_max_file_bytes: int | None = None
    retention_max_alerts: int | None = None
    retention_max_age_days: float | None = None
    retention_max_backups: int = 3
    log_level: str = "INFO"
    log_path: str | None = None
    log_max_bytes: int = 10 * 1024 * 1024
    log_backup_count: int = 5
    lock_path: str | None = None
    min_free_bytes: int = 0
    siem_export_path: str | None = None
    siem_export_format: str = "cef"
    siem_export_append: bool = True
    detection_profile: str = "standard"

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        for name in (
            "max_events", "max_keys", "max_fanout", "max_buffer",
            "queue_max_items", "queue_max_bytes", "queue_batch_size",
            "sketch_bits",
        ):
            if int(getattr(self, name)) < 1:
                raise ValueError(f"{name} must be >= 1")
        if int(self.sketch_bits) < 64:
            raise ValueError("sketch_bits must be >= 64")
        if int(self.sketch_threshold) < 0:
            raise ValueError("sketch_threshold must be >= 0")
        for name in (
            "suppression_seconds", "max_lateness_seconds", "ttl_seconds",
            "poll_seconds",
        ):
            if float(getattr(self, name)) < 0:
                raise ValueError(f"{name} must be >= 0")
        if not str(self.source_id).strip():
            raise ValueError("source_id must not be empty")
        if not str(self.alerts_path).strip():
            raise ValueError("alerts_path must not be empty")
        if int(self.retention_max_backups) < 0:
            raise ValueError("retention_max_backups must be >= 0")
        if int(self.log_max_bytes) < 1024:
            raise ValueError("log_max_bytes must be >= 1024")
        if int(self.log_backup_count) < 0:
            raise ValueError("log_backup_count must be >= 0")
        if int(self.min_free_bytes) < 0:
            raise ValueError("min_free_bytes must be >= 0")
        if str(self.detection_profile).lower() not in ("standard", "balanced_live", "public_high_noise"):
            raise ValueError(
                "detection_profile must be one of standard, balanced_live, public_high_noise"
            )
        if str(self.siem_export_format).lower() not in SUPPORTED_EXPORT_FORMATS:
            raise ValueError(
                "siem_export_format must be one of "
                + ", ".join(SUPPORTED_EXPORT_FORMATS)
            )
        if self.retention_max_file_bytes is not None and int(self.retention_max_file_bytes) < 1:
            raise ValueError("retention_max_file_bytes must be >= 1")
        if self.retention_max_alerts is not None and int(self.retention_max_alerts) < 0:
            raise ValueError("retention_max_alerts must be >= 0")
        if self.retention_max_age_days is not None and float(self.retention_max_age_days) < 0:
            raise ValueError("retention_max_age_days must be >= 0")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any] | None) -> "RuntimeConfig":
        if payload is None:
            return cls()
        if not isinstance(payload, Mapping):
            raise ValueError("config must be a JSON object")
        known = {field.name for field in fields(cls)}
        values: dict[str, Any] = {}
        for raw_key, raw_value in payload.items():
            key = str(raw_key)
            if key not in known or key in ("version",):
                continue
            values[key] = _coerce_value(key, raw_value)
        return cls(**values)

    @classmethod
    def from_file(cls, path: str | Path) -> "RuntimeConfig":
        payload = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        return cls.from_dict(payload)

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        base: "RuntimeConfig | None" = None,
        prefix: str = ENV_PREFIX,
    ) -> "RuntimeConfig":
        source_env = os.environ if environ is None else environ
        values = base.to_dict() if base is not None else {}
        known = {field.name for field in fields(cls)}
        for field in fields(cls):
            env_key = f"{prefix}{field.name.upper()}"
            if env_key not in source_env:
                continue
            raw = source_env[env_key]
            if field.name in _OPTIONAL_FIELDS and str(raw).strip().lower() in ("", "none", "null"):
                values[field.name] = None
                continue
            values[field.name] = _coerce_value(field.name, raw)
        return cls.from_dict(values) if base is not None else cls(
            **{k: v for k, v in values.items() if k in known}
        )

    def pipeline_config(self) -> PipelineConfig:
        return PipelineConfig(
            max_events=self.max_events,
            max_keys=self.max_keys,
            max_fanout=self.max_fanout,
            source_id=self.source_id,
            suppression_seconds=self.suppression_seconds,
            max_lateness_seconds=self.max_lateness_seconds,
            ttl_seconds=self.ttl_seconds,
            max_buffer=self.max_buffer,
            baseline_enabled=self.baseline_enabled,
            detection_profile=str(self.detection_profile).lower(),
        )

    def feature_config(self) -> FeatureConfig:
        return FeatureConfig(
            max_events=self.max_events,
            max_keys=self.max_keys,
            max_fanout=self.max_fanout,
            ttl_seconds=self.ttl_seconds,
            max_lateness_seconds=self.max_lateness_seconds,
            sketch_threshold=self.sketch_threshold,
            sketch_bits=self.sketch_bits,
        )

    def retention_policy(self) -> RetentionPolicy:
        return RetentionPolicy(
            max_file_bytes=self.retention_max_file_bytes,
            max_alerts=self.retention_max_alerts,
            max_age_days=self.retention_max_age_days,
            max_backups=self.retention_max_backups,
        )

    def build_pipeline(self) -> StreamPipeline:
        return StreamPipeline(
            config=self.pipeline_config(),
            feature_config=self.feature_config(),
        )


def _coerce_value(key: str, raw_value: Any) -> Any:
    if raw_value is None:
        return None
    if key in _BOOL_FIELDS:
        if isinstance(raw_value, bool):
            return raw_value
        text = str(raw_value).strip().lower()
        if text in ("1", "true", "yes", "on"):
            return True
        if text in ("0", "false", "no", "off"):
            return False
        raise ValueError(f"{key} must be a boolean")
    if key in _INT_FIELDS:
        if isinstance(raw_value, bool):
            raise ValueError(f"{key} must be an integer")
        try:
            return int(raw_value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{key} must be an integer") from exc
    if key in _FLOAT_FIELDS:
        if isinstance(raw_value, bool):
            raise ValueError(f"{key} must be a number")
        try:
            return float(raw_value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{key} must be a number") from exc
    if key in _STRING_FIELDS:
        if raw_value is None:
            return None
        return str(raw_value)
    return raw_value


def load_runtime_config(
    path: str | Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    prefix: str = ENV_PREFIX,
) -> RuntimeConfig:
    """Load JSON config (optional) and apply DIODEGUARD_* environment overrides."""
    base = RuntimeConfig.from_file(path) if path else RuntimeConfig()
    return RuntimeConfig.from_env(environ, base=base, prefix=prefix)
