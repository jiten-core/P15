from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from ..schema import THREAT_CLASSES
from .inference import ModelArtifact, load_artifact, score_feature_snapshot
from .train import (
    METADATA_KEYS,
    _is_numeric,
    available_model_types,
    train_classifier,
)

BUNDLE_VERSION = "bundle-1"

# Strictly behavioral, domain-invariant per-class feature subsets.
# Excludes dataset-shortcut / leakage features such as raw dst_port,
# missing_bytes_*, *_is_estimate, window_seconds, protocol_mix.ARP/ICMP,
# raw TLS hash strings, and unrelated cross-class signals.
CLASS_FEATURE_WHITELIST: dict[str, tuple[str, ...]] = {
    "ddos": (
        "flows_per_sec",
        "packets_per_sec",
        "bytes_per_sec",
        "unique_sources",
        "source_entropy",
        "syn_ratio",
        "top_destination_concentration",
        "rate_change_vs_baseline",
        "protocol_mix.UDP",
        "protocol_mix.TCP",
        "ddos_windows.1s.flows_per_sec",
        "ddos_windows.1s.packets_per_sec",
        "ddos_windows.1s.bytes_per_sec",
        "ddos_windows.1s.source_entropy",
        "ddos_windows.1s.unique_sources",
        "ddos_windows.10s.flows_per_sec",
        "ddos_windows.10s.packets_per_sec",
        "ddos_windows.10s.bytes_per_sec",
        "ddos_windows.10s.source_entropy",
        "ddos_windows.10s.unique_sources",
        "ddos_windows.60s.flows_per_sec",
        "ddos_windows.60s.packets_per_sec",
        "ddos_windows.60s.bytes_per_sec",
        "ddos_windows.60s.source_entropy",
        "ddos_windows.60s.unique_sources",
    ),
    "reconnaissance": (
        "source_host_fanout",
        "source_port_fanout",
        "source_fanout_rate_per_s",
        "source_distinct_services",
        "connection_failure_ratio",
        "syn_ratio",
        "scan_by_window.10s.unique_hosts",
        "scan_by_window.10s.unique_ports",
        "scan_by_window.10s.distinct_services",
        "scan_by_window.10s.connection_failure_ratio",
        "scan_by_window.60s.unique_hosts",
        "scan_by_window.60s.unique_ports",
        "scan_by_window.60s.distinct_services",
        "scan_by_window.60s.connection_failure_ratio",
        "scan_by_window.300s.unique_hosts",
        "scan_by_window.300s.unique_ports",
        "scan_by_window.300s.distinct_services",
        "scan_by_window.300s.connection_failure_ratio",
    ),
    "c2_beaconing": (
        "pair_flow_count",
        "pair_interarrival_mean_s",
        "pair_interarrival_std_s",
        "pair_interarrival_cv",
        "pair_interval_regularity",
        "pair_interval_autocorr",
        "pair_gap_mad_ratio",
        "pair_bytes_cv",
        "pair_packets_cv",
        "pair_time_of_day_consistency",
        "destination_set_size",
    ),
    "dga_dns_tunnelling": (
        "dns_query_length",
        "dns_label_count",
        "dns_max_label_length",
        "dns_query_entropy",
        "dns_ngram_rarity",
        "dns_unique_subdomains",
        "dns_queries_per_minute",
        "dns_response_asymmetry",
        "dns_record_type_mix.A",
    ),
    "encrypted_session_anomaly": (
        "tls_fingerprint_first_seen",
        "tls_fingerprint_prevalence",
        "tls_fingerprint_rare",
        "tls_fingerprint_seen_count",
        "tls_ja3s_first_seen",
        "tls_ja3s_prevalence",
        "tls_client_server_pair_novel",
        "destination_novel",
        "tls_packet_size_summary.bytes_per_packet",
        "tls_packet_size_summary.packet_size_cv",
        "tls_packet_size_summary.packet_size_mean",
        "tls_timing_cv",
    ),
    "data_exfiltration": (
        "out_in_byte_ratio",
        "large_flow_count",
        "sustained_bytes_out",
        "sustained_bytes_in",
        "sustained_out_in_ratio",
        "sustained_outbound_rate_bytes_per_s",
        "baseline_deviation",
        "exfil_by_window.60s.bytes_in",
        "exfil_by_window.60s.bytes_out",
        "exfil_by_window.60s.out_in_ratio",
        "exfil_by_window.60s.outbound_rate_bytes_per_s",
        "exfil_by_window.60s.large_flow_count",
        "exfil_by_window.300s.bytes_in",
        "exfil_by_window.300s.bytes_out",
        "exfil_by_window.300s.out_in_ratio",
        "exfil_by_window.300s.outbound_rate_bytes_per_s",
        "exfil_by_window.300s.large_flow_count",
        "exfil_by_window.1800s.bytes_in",
        "exfil_by_window.1800s.bytes_out",
        "exfil_by_window.1800s.out_in_ratio",
        "exfil_by_window.1800s.outbound_rate_bytes_per_s",
        "exfil_by_window.1800s.large_flow_count",
    ),
}


def _infer_feature_names(records: list[dict[str, Any]]) -> list[str]:
    names: set[str] = set()
    for record in records:
        nested = record.get("features")
        sample = nested if isinstance(nested, dict) else {
            k: v for k, v in record.items() if k not in METADATA_KEYS and k not in ("label", "target")
        }
        for key, value in sample.items():
            if key in METADATA_KEYS:
                continue
            if _is_numeric(value):
                names.add(str(key))
    return sorted(names)


@dataclass
class ModelBundle:
    models: dict[str, ModelArtifact]
    feature_names: list[str]
    metadata: dict[str, Any] = field(default_factory=dict)

    def predict(self, sample: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {
            threat_class: score_feature_snapshot(artifact, sample)
            for threat_class, artifact in self.models.items()
        }

    def top_threat(self, sample: dict[str, Any]) -> dict[str, Any] | None:
        predictions = self.predict(sample)
        triggered = [
            (prediction["score"], threat_class)
            for threat_class, prediction in predictions.items()
            if prediction["label"] == 1
        ]
        if not triggered:
            return None
        triggered.sort(reverse=True)
        score, threat_class = triggered[0]
        return {"threat_class": threat_class, "score": score}

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": BUNDLE_VERSION,
            "feature_names": list(self.feature_names),
            "metadata": self.metadata,
            "models": {cls: artifact.to_dict() for cls, artifact in self.models.items()},
        }

    def save(self, directory: str | Path) -> Path:
        output = Path(directory)
        output.mkdir(parents=True, exist_ok=True)
        for threat_class, artifact in self.models.items():
            artifact.save(output / f"{threat_class}.json")
        manifest = {
            "version": BUNDLE_VERSION,
            "feature_names": list(self.feature_names),
            "metadata": self.metadata,
            "models": {
                threat_class: f"{threat_class}.json"
                for threat_class in self.models
            },
        }
        manifest_path = output / "bundle.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return output

    @classmethod
    def load(cls, directory: str | Path) -> "ModelBundle":
        source = Path(directory)
        manifest_path = source / "bundle.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("version") != BUNDLE_VERSION:
            raise ValueError(f"unsupported bundle version: {manifest.get('version')!r}")
        models = {
            threat_class: load_artifact(source / filename)
            for threat_class, filename in manifest.get("models", {}).items()
        }
        return cls(
            models=models,
            feature_names=list(manifest.get("feature_names") or []),
            metadata=dict(manifest.get("metadata") or {}),
        )


def train_per_class_bundle(
    records: list[dict[str, Any]],
    *,
    model_type: str = "auto",
    feature_names: list[str] | None = None,
    domain_invariant_features: bool = False,
    train_fraction: float = 0.7,
    calibrate: bool = True,
    model_version_prefix: str = "v0.1",
    epochs: int = 600,
    n_estimators: int = 100,
) -> ModelBundle:
    """Train one-vs-rest binary models for all six threat classes.

    ``model_type='auto'`` tries the pure-Python logistic path and any installed
    optional tree adapters, selecting the best validation PR-AUC/F1 candidate
    per class. Missing optional dependencies are skipped with recorded reasons.
    """
    if len(records) < 2:
        raise ValueError("at least two labeled records are required")
    if any("threat_class" not in record for record in records):
        raise ValueError("per-class bundle training requires threat_class on every record")
    resolved_features = feature_names or _infer_feature_names(records)
    if not resolved_features:
        raise ValueError("no numeric feature columns found")
    if model_type != "auto":
        requested = [model_type]
    else:
        requested = available_model_types()
        if "logistic" not in requested:
            requested.insert(0, "logistic")
    models: dict[str, ModelArtifact] = {}
    class_metadata: dict[str, Any] = {}
    for threat_class in THREAT_CLASSES:
        binary_records = []
        for record in records:
            nested = record.get("features")
            features = dict(nested) if isinstance(nested, dict) else {
                k: v for k, v in record.items()
                if k not in METADATA_KEYS and k not in ("label", "target")
            }
            binary_records.append({
                "timestamp": record.get("timestamp"),
                "flow_id": record.get("flow_id"),
                "label": 1 if record.get("threat_class") == threat_class else 0,
                "threat_class": record.get("threat_class"),
                "scenario_id": record.get("scenario_id"),
                "features": features,
            })
        cls_features = resolved_features
        if domain_invariant_features and threat_class in CLASS_FEATURE_WHITELIST:
            allow = set(CLASS_FEATURE_WHITELIST[threat_class])
            scoped = [f for f in resolved_features if f in allow]
            if scoped:
                cls_features = scoped
        candidates: list[dict[str, Any]] = []
        for candidate in requested:
            try:
                artifact = train_classifier(
                    binary_records,
                    feature_names=cls_features,
                    model_type=candidate,
                    train_fraction=train_fraction,
                    epochs=epochs,
                    calibrate=calibrate,
                    model_version=f"{threat_class}-{candidate}-{model_version_prefix}",
                    n_estimators=n_estimators,
                )
            except ImportError as exc:
                candidates.append({
                    "model_type": candidate,
                    "skipped": True,
                    "error": str(exc),
                })
                continue
            metrics = artifact.metadata.get("validation_metrics", {})
            score = (
                float(metrics.get("pr_auc", 0.0)),
                float(metrics.get("f1", 0.0)),
                float(metrics.get("recall", 0.0)),
            )
            candidates.append({
                "model_type": candidate,
                "metrics": metrics,
                "score": list(score),
                "artifact": artifact,
            })
        successful = [entry for entry in candidates if "artifact" in entry]
        if not successful:
            raise RuntimeError(
                f"no model candidate succeeded for {threat_class}: {candidates}"
            )
        selected_entry = max(successful, key=lambda entry: tuple(entry["score"]))
        selected: ModelArtifact = selected_entry["artifact"]
        models[threat_class] = selected
        class_metadata[threat_class] = {
            "selected_model_type": selected.model_type,
            "model_version": selected.model_version,
            "threshold": selected.threshold,
            "calibrated": bool(selected.metadata.get("calibrated")),
            "validation_metrics": selected.metadata.get("validation_metrics", {}),
            "train_metrics": selected.metadata.get("train_metrics", {}),
            "split": selected.metadata.get("split"),
            "candidates": [
                {
                    "model_type": entry["model_type"],
                    "selected": entry is selected_entry,
                    "skipped": bool(entry.get("skipped", False)),
                    "error": entry.get("error"),
                    "score": entry.get("score"),
                    "validation_metrics": entry.get("metrics"),
                }
                for entry in candidates
            ],
        }
    metadata = {
        "version": BUNDLE_VERSION,
        "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "samples": len(records),
        "feature_count": len(resolved_features),
        "model_type_requested": model_type,
        "candidate_models_available": available_model_types(),
        "class_models": class_metadata,
        "confidence_note": (
            "Per-class model scores are calibrated only on the local labeled "
            "validation split; synthetic fixture metrics are not production accuracy."
        ),
    }
    return ModelBundle(models=models, feature_names=resolved_features, metadata=metadata)


def build_evaluation_report(bundle: ModelBundle) -> dict[str, Any]:
    per_class: dict[str, Any] = {}
    for threat_class, artifact in bundle.models.items():
        class_meta = bundle.metadata.get("class_models", {}).get(threat_class, {})
        per_class[threat_class] = {
            "model_type": artifact.model_type,
            "model_version": artifact.model_version,
            "threshold": artifact.threshold,
            "calibrated": bool(artifact.metadata.get("calibrated")),
            "split": artifact.metadata.get("split"),
            "validation_metrics": artifact.metadata.get("validation_metrics", {}),
            "train_metrics": artifact.metadata.get("train_metrics", {}),
            "candidates": class_meta.get("candidates", []),
        }
    metrics_keys = ("precision", "recall", "f1", "pr_auc", "false_positive_rate")
    macro: dict[str, float] = {}
    if per_class:
        for key in metrics_keys:
            values = [
                float(entry["validation_metrics"].get(key, 0.0))
                for entry in per_class.values()
            ]
            macro[key] = round(sum(values) / len(values), 6)
    return {
        "report_type": "per_class_validation_evaluation",
        "bundle_version": bundle.metadata.get("version", BUNDLE_VERSION),
        "trained_at": bundle.metadata.get("trained_at"),
        "samples": bundle.metadata.get("samples"),
        "feature_count": len(bundle.feature_names),
        "classes": per_class,
        "macro_average": macro,
        "disclosure": (
            "Metrics come from the local time-ordered validation split supplied "
            "to training; synthetic fixture metrics are not production accuracy."
        ),
    }
