"""Cross-sensor alert correlation and consensus scoring.

Merges alerts from DiodeGuard heuristics and passive external sensors (e.g.,
Zeek, Suricata ``eve.json``) that share ``(threat_class, src_ip, dst_ip)`` within
a configurable time window. Attaches ``sensor_sources``, ``tool_agreement_count``,
and ``consensus_tier`` (``single_sensor`` vs. ``multi_sensor_confirmed``) without
dropping any underlying evidence citations.
"""

from __future__ import annotations

from typing import Any, Iterable

from .schema import parse_timestamp


def _sensor_name(alert: dict[str, Any]) -> str:
    detector = str(alert.get("detector_id") or "")
    source = str(alert.get("source_id") or "")
    evidence = alert.get("evidence_features") if isinstance(alert.get("evidence_features"), dict) else {}
    if evidence.get("sensor"):
        return str(evidence["sensor"]).lower()
    if detector.startswith("suricata"):
        return "suricata"
    if "zeek" in source.lower() or detector.startswith("zeek"):
        return "zeek"
    return "diodeguard"


def _epoch(alert: dict[str, Any]) -> float | None:
    ts = alert.get("timestamp")
    if not isinstance(ts, str):
        return None
    try:
        return parse_timestamp(ts)
    except Exception:  # noqa: BLE001
        return None


def correlate_alerts(
    *alert_streams: Iterable[dict[str, Any]],
    window_seconds: float = 60.0,
) -> list[dict[str, Any]]:
    """Correlate alerts across passive sensors into consensus-tagged incidents."""
    all_alerts: list[dict[str, Any]] = []
    for stream in alert_streams:
        for alert in stream:
            if isinstance(alert, dict):
                all_alerts.append(dict(alert))

    # Group by (threat_class, src_ip, dst_ip) then cluster within window_seconds.
    buckets: dict[tuple[str, str, str], list[tuple[float | None, dict[str, Any]]]] = {}
    for alert in all_alerts:
        key = (
            str(alert.get("threat_class") or ""),
            str(alert.get("src_ip") or ""),
            str(alert.get("dst_ip") or ""),
        )
        buckets.setdefault(key, []).append((_epoch(alert), alert))

    correlated: list[dict[str, Any]] = []
    for entries in buckets.values():
        entries.sort(key=lambda item: (item[0] is None, item[0] or 0.0))
        clusters: list[list[tuple[float | None, dict[str, Any]]]] = []
        for ts, alert in entries:
            if not clusters:
                clusters.append([(ts, alert)])
                continue
            prev_ts = clusters[-1][-1][0]
            if ts is not None and prev_ts is not None and (ts - prev_ts) <= window_seconds:
                clusters[-1].append((ts, alert))
            elif ts is None and prev_ts is None:
                clusters[-1].append((ts, alert))
            else:
                clusters.append([(ts, alert)])

        for cluster in clusters:
            primary = dict(cluster[0][1])
            sensors: list[str] = []
            citations: list[dict[str, Any]] = []
            max_conf = float(primary.get("confidence") or 0.0)
            for _ts, member in cluster:
                sensor = _sensor_name(member)
                if sensor not in sensors:
                    sensors.append(sensor)
                citations.append({
                    "sensor": sensor,
                    "detector_id": member.get("detector_id"),
                    "flow_id": member.get("flow_id"),
                    "confidence": member.get("confidence"),
                })
                conf = float(member.get("confidence") or 0.0)
                if conf > max_conf:
                    max_conf = conf
            count = len(sensors)
            primary["sensor_sources"] = sensors
            primary["tool_agreement_count"] = count
            primary["consensus_tier"] = "multi_sensor_confirmed" if count >= 2 else "single_sensor"
            primary["sensor_citations"] = citations
            primary["confidence"] = round(min(0.99, max_conf + (0.04 if count >= 2 else 0.0)), 4)
            correlated.append(primary)

    correlated.sort(key=lambda a: str(a.get("timestamp") or ""))
    return correlated
