from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .intel import is_tranco_allowlisted, lookup_ja3, tranco_bigram_perplexity
from .schema import Alert, CONFIDENCE_SEMANTICS, format_epoch, make_deduplication_key

MODEL_VERSION = "heuristics-v0.1"


def _clamp(value: float) -> float:
    return round(min(max(float(value), 0.0), 1.0), 3)


def _get(event: Any, key: str, default: Any = None) -> Any:
    if hasattr(event, "get"):
        try:
            return event.get(key, default)
        except TypeError:
            pass
    return getattr(event, key, default)


@dataclass
class Detection:
    threat_class: str
    confidence: float
    severity: str
    evidence: dict[str, Any]
    explanation: str
    detector_id: str
    model_version: str = MODEL_VERSION


class Detector:
    detector_id = "base"
    threat_class = "unknown"
    version = MODEL_VERSION

    def evaluate(self, event: Any, features: dict[str, Any]) -> Detection | None:
        raise NotImplementedError

    def _detect(
        self,
        *,
        confidence: float,
        severity: str,
        evidence: dict[str, Any],
        explanation: str,
    ) -> Detection:
        return Detection(
            threat_class=self.threat_class,
            confidence=_clamp(confidence),
            severity=severity,
            evidence=evidence,
            explanation=explanation,
            detector_id=self.detector_id,
            model_version=self.version,
        )


REFLECTOR_PORTS = frozenset({53, 123, 161, 389, 1900, 11211})


class DDoSRollingDetector(Detector):
    detector_id = "ddos.rolling_window"
    threat_class = "ddos"

    def evaluate(self, event: Any, f: dict[str, Any]) -> Detection | None:
        event_count = f.get("window_event_count") or 0
        unique_sources = f.get("unique_sources") or 0
        flows_per_sec = f.get("flows_per_sec") or 0.0
        rate_change = f.get("rate_change_vs_baseline")
        syn_ratio = f.get("syn_ratio") or 0.0
        dst_1s = (f.get("ddos_windows") or {}).get("1s") or {}
        dst_1s_sources = dst_1s.get("unique_sources")
        burst_sources = dst_1s_sources if dst_1s_sources is not None else unique_sources
        protocol_mix = f.get("protocol_mix") or {}
        udp_dominant = float(protocol_mix.get("UDP", 0.0)) >= 0.8 or str(_get(event, "protocol") or "").upper() == "UDP"
        src_port = _get(event, "src_port")
        bytes_out = _get(event, "bytes_out")
        bytes_in = _get(event, "bytes_in")
        bytes_per_sec = f.get("bytes_per_sec") or 0.0
        amp_like = (
            bytes_out is not None
            and float(bytes_out) >= 256.0
            and (bytes_in is None or float(bytes_out) >= 4.0 * max(float(bytes_in), 1.0))
        )
        udp_reflection = (
            udp_dominant
            and src_port in REFLECTOR_PORTS
            and amp_like
            and (flows_per_sec >= 15.0 or bytes_per_sec >= 100_000.0)
        )
        long_window_flows = ((f.get("ddos_windows") or {}).get("60s") or {}).get("flows") or event_count
        baseline_warmed = long_window_flows >= 6 or unique_sources >= 10
        broad_source_burst = event_count >= 30 and unique_sources >= 20
        single_source_tcp = (
            not udp_dominant
            and burst_sources <= 1
            and syn_ratio < 0.5
        )
        dst_1s_entropy = float(dst_1s.get("source_entropy") or 0.0)
        rate_spike = (
            not single_source_tcp
            and flows_per_sec >= 20.0
            and (rate_change is None or (baseline_warmed and rate_change >= 3.0))
            and (
                syn_ratio >= 0.5
                or (burst_sources >= 10 and dst_1s_entropy >= 2.5 and flows_per_sec >= 30.0)
                or (udp_dominant and flows_per_sec >= 100.0)
            )
        )
        if not (broad_source_burst or rate_spike or udp_reflection):
            return None
        score = min(0.99, 0.55 + unique_sources / 200.0)
        if rate_spike:
            score = max(score, min(0.97, 0.62 + flows_per_sec / 200.0))
        if udp_reflection:
            score = max(score, 0.9)
        evidence = {
            "window_event_count": event_count,
            "unique_sources": unique_sources,
            "source_entropy": f.get("source_entropy"),
            "flows_per_sec": flows_per_sec,
            "packets_per_sec": f.get("packets_per_sec"),
            "bytes_per_sec": f.get("bytes_per_sec"),
            "rate_change_vs_baseline": rate_change,
            "protocol_mix": f.get("protocol_mix"),
            "top_destination_concentration": f.get("top_destination_concentration"),
            "syn_ratio": f.get("syn_ratio"),
            "udp_reflection": udp_reflection,
            "reflector_src_port": src_port if udp_reflection else None,
            "window_seconds": f.get("window_seconds"),
            "ddos_windows": f.get("ddos_windows"),
        }
        explanation = (
            f"UDP reflection/amplification pattern from reflector port {src_port} was observed "
            "toward a single destination in the rolling metadata window."
            if udp_reflection
            else "High event volume with broad source diversity or a sharp flow-rate change "
            "was observed in the rolling metadata window."
        )
        return self._detect(
            confidence=score,
            severity="high",
            evidence=evidence,
            explanation=explanation,
        )


class ReconnaissanceDetector(Detector):
    detector_id = "recon.scan_fanout"
    threat_class = "reconnaissance"

    def evaluate(self, event: Any, f: dict[str, Any]) -> Detection | None:
        hosts = f.get("source_host_fanout") or 0
        ports = f.get("source_port_fanout") or 0
        if not (hosts >= 20 or ports >= 25):
            return None
        score = min(0.95, 0.72 + max(hosts, ports) / 1000.0)
        evidence = {
            "source_host_fanout": hosts,
            "source_port_fanout": ports,
            "source_fanout_rate_per_s": f.get("source_fanout_rate_per_s"),
            "source_distinct_services": f.get("source_distinct_services"),
            "connection_failure_ratio": f.get("connection_failure_ratio"),
            "scan_by_window": f.get("scan_by_window"),
            "window_seconds": 300,
        }
        return self._detect(
            confidence=score,
            severity="medium",
            evidence=evidence,
            explanation=(
                "One observed source has contacted an unusually broad set of hosts or "
                "destination ports within the scan window."
            ),
        )


class C2BeaconDetector(Detector):
    detector_id = "c2.beacon_periodicity"
    threat_class = "c2_beaconing"

    def evaluate(self, event: Any, f: dict[str, Any]) -> Detection | None:
        count = f.get("pair_flow_count") or 0
        mean_gap = f.get("pair_interarrival_mean_s") or 0.0
        cv = f.get("pair_interarrival_cv") or 0.0
        if count < 3 or mean_gap < 0.25 or cv >= 0.12:
            return None
        if mean_gap < 1.0 and count < 4:
            return None
        regularity = f.get("pair_interval_regularity")
        score = 0.66 + max(0.0, 1.0 - cv) * 0.16
        if count >= 5:
            score += 0.05
        evidence = {
            "pair_interarrival_mean_s": mean_gap,
            "pair_interarrival_cv": cv,
            "pair_interarrival_std_s": f.get("pair_interarrival_std_s"),
            "pair_flow_count": count,
            "pair_interval_regularity": regularity,
            "pair_bytes_cv": f.get("pair_bytes_cv"),
            "pair_packets_cv": f.get("pair_packets_cv"),
            "destination_set_size": f.get("destination_set_size"),
            "pair_time_of_day_consistency": f.get("pair_time_of_day_consistency"),
            "window_seconds": min((f.get("pair_flow_count") or 0) * mean_gap, 1800.0),
        }
        return self._detect(
            confidence=score,
            severity="medium",
            evidence=evidence,
            explanation=(
                "Repeated source-destination flows have unusually regular inter-arrival "
                "timing, consistent with periodic beaconing behavior."
            ),
        )


class DNSAnomalyDetector(Detector):
    detector_id = "dns.entropy_ngram"
    threat_class = "dga_dns_tunnelling"

    def evaluate(self, event: Any, f: dict[str, Any]) -> Detection | None:
        if _get(event, "event_type") != "dns" and _get(event, "query_name") is None:
            return None
        length = f.get("dns_query_length")
        entropy = f.get("dns_query_entropy")
        ngram_rarity = f.get("dns_ngram_rarity")
        if length is None or entropy is None:
            return None
        query_name = _get(event, "query_name")
        tranco_ppl = tranco_bigram_perplexity(query_name)
        allowlisted = is_tranco_allowlisted(query_name)
        # Math + baseline fusion: never flag short benign Tranco Top-5k domains on entropy alone,
        # and boost detection when Tranco bigram perplexity confirms non-English/DGA structure.
        suspicious_legacy = (length >= 45) or (entropy >= 3.7 and not allowlisted)
        suspicious_ngram = (
            not allowlisted
            and length >= 30
            and entropy >= 3.3
            and (ngram_rarity or 0.0) >= 0.85
        )
        suspicious_tranco = (
            not allowlisted
            and tranco_ppl is not None
            and tranco_ppl >= 22.0
            and entropy >= 3.2
            and length >= 16
        )
        if not (suspicious_legacy or suspicious_ngram or suspicious_tranco):
            return None
        score = 0.78
        if length >= 45 and entropy >= 3.7:
            score += 0.05
        if (ngram_rarity or 0.0) >= 0.9:
            score += 0.03
        if suspicious_tranco:
            score += 0.04
        evidence = {
            "dns_query_length": length,
            "dns_query_entropy": entropy,
            "dns_max_label_length": f.get("dns_max_label_length"),
            "dns_label_count": f.get("dns_label_count"),
            "dns_ngram_rarity": ngram_rarity,
            "dns_tranco_perplexity": tranco_ppl,
            "dns_tranco_allowlisted": allowlisted,
            "dns_unique_subdomains": f.get("dns_unique_subdomains"),
            "dns_record_type_mix": f.get("dns_record_type_mix"),
            "dns_queries_per_minute": f.get("dns_queries_per_minute"),
            "dns_response_asymmetry": f.get("dns_response_asymmetry"),
            "record_type": _get(event, "record_type"),
            "window_seconds": f.get("dns_window_seconds"),
            "metadata_only": True,
        }
        return self._detect(
            confidence=score,
            severity="high",
            evidence=evidence,
            explanation=(
                "DNS query metadata has unusually high length, character entropy, or "
                "n-gram rarity; analysis used query metadata only."
            ),
        )


class EncryptedSessionDetector(Detector):
    detector_id = "tls.metadata_rarity"
    threat_class = "encrypted_session_anomaly"

    def evaluate(self, event: Any, f: dict[str, Any]) -> Detection | None:
        fingerprint = _get(event, "tls_fingerprint") or _get(event, "tls_ja4")
        ja4 = _get(event, "tls_ja4") or f.get("tls_ja4")
        ja3s = _get(event, "tls_ja3s") or f.get("tls_ja3s")
        if not fingerprint and not ja3s:
            return None
        ja3_hit = lookup_ja3(_get(event, "tls_fingerprint"))
        explicit_rare = _get(event, "tls_fingerprint_rare") is True
        first_seen = bool(f.get("tls_fingerprint_first_seen")) or bool(f.get("tls_ja3s_first_seen"))
        pair_novel = bool(f.get("tls_client_server_pair_novel"))
        dest_novel = bool(f.get("destination_novel"))
        timing_cv = f.get("tls_timing_cv")
        timing_anomaly = (
            (f.get("pair_flow_count") or 0) >= 3 and timing_cv is not None and timing_cv < 0.25
        )
        size_summary = f.get("tls_packet_size_summary") or {}
        packet_size_cv = size_summary.get("packet_size_cv")
        size_anomaly = packet_size_cv is not None and packet_size_cv >= 1.0
        signals = []
        if ja3_hit is not None:
            signals.append(f"known_bad_ja3:{ja3_hit.get('reason', 'malware')}")
        if explicit_rare or first_seen:
            signals.append("fingerprint_novelty")
        if pair_novel:
            signals.append("client_server_pair_novelty")
        if dest_novel:
            signals.append("destination_novelty")
        if timing_anomaly:
            signals.append("timing_regularity")
        if size_anomaly:
            signals.append("packet_size_variability")
        if ja3_hit is None and not explicit_rare and len(signals) < 3:
            return None
        prevalence = f.get("tls_fingerprint_prevalence")
        if prevalence is None:
            prevalence = f.get("tls_ja3s_prevalence")
        score = 0.93 if ja3_hit is not None else (0.78 if not explicit_rare else 0.68)
        if explicit_rare and len(signals) >= 2:
            score += 0.05
        evidence = {
            "tls_fingerprint": fingerprint or ja3s,
            "tls_ja4": ja4,
            "tls_ja3s": ja3s,
            "tls_ja3_intel_hit": ja3_hit,
            "tls_correlated_client_fp": f.get("tls_correlated_client_fp"),
            "tls_client_server_pair_novel": f.get("tls_client_server_pair_novel"),
            "tls_version": _get(event, "tls_version") or f.get("tls_version"),
            "tls_fingerprint_rare_flag": explicit_rare,
            "tls_fingerprint_seen_count": f.get("tls_fingerprint_seen_count"),
            "tls_fingerprint_prevalence": prevalence,
            "destination_novel": dest_novel,
            "timing_cv": timing_cv,
            "packet_size_summary": size_summary,
            "correlated_signals": signals,
            "metadata_only": True,
            "payload_decrypted": False,
        }
        explanation = (
            f"TLS ClientHello JA3 matches offline abuse.ch SSLBL intel ({ja3_hit.get('reason', 'malware')}). "
            "Metadata-only match; no payload was decrypted."
            if ja3_hit is not None
            else "TLS/QUIC metadata fingerprint is rare or novel and correlates with destination "
            "novelty or traffic-shape anomalies. This is a metadata risk indicator, not a "
            "malware verdict; no payload was decrypted."
        )
        return self._detect(
            confidence=score,
            severity="critical" if ja3_hit is not None else ("medium" if explicit_rare else "high"),
            evidence=evidence,
            explanation=explanation,
        )


class ExfiltrationDetector(Detector):
    detector_id = "exfil.directional_ratio"
    threat_class = "data_exfiltration"

    def evaluate(self, event: Any, f: dict[str, Any]) -> Detection | None:
        bytes_out = _get(event, "bytes_out")
        bytes_in = _get(event, "bytes_in")
        ratio = f.get("out_in_byte_ratio")
        sustained_out = f.get("sustained_bytes_out")
        sustained_ratio = f.get("sustained_out_in_ratio")
        large_flows = f.get("large_flow_count") or 0
        baseline_deviation = f.get("baseline_deviation")
        legacy = (
            bytes_out is not None and bytes_in is not None
            and float(bytes_out) >= 100000 and ratio is not None and ratio >= 8.0
        )
        sustained = (
            sustained_out is not None and float(sustained_out) >= 100000
            and sustained_ratio is not None and sustained_ratio >= 8.0
        )
        baseline_spike = (
            bytes_out is not None and bytes_in is not None
            and float(bytes_out) >= 50000 and ratio is not None and ratio >= 4.0
            and baseline_deviation is not None and baseline_deviation >= 3.0
        )
        service_z = f.get("service_bytes_out_zscore")
        link_z = f.get("link_bytes_out_zscore")
        service_samples = f.get("service_baseline_samples") or 0
        link_samples = f.get("link_baseline_samples") or 0
        baseline_service_spike = (
            bytes_out is not None and ratio is not None
            and float(bytes_out) >= 50000 and ratio >= 4.0
            and service_z is not None and float(service_z) >= 5.0
            and service_samples >= 5
        )
        baseline_link_spike = (
            bytes_out is not None and ratio is not None
            and float(bytes_out) >= 50000 and ratio >= 4.0
            and link_z is not None and float(link_z) >= 5.0
            and link_samples >= 5
        )
        if not (legacy or sustained or baseline_spike
                or baseline_service_spike or baseline_link_spike):
            return None
        score = 0.76
        if sustained or baseline_spike or baseline_service_spike or baseline_link_spike:
            score += 0.06
        evidence = {
            "bytes_out": bytes_out,
            "bytes_in": bytes_in,
            "out_in_byte_ratio": ratio,
            "sustained_bytes_out": sustained_out,
            "sustained_bytes_in": f.get("sustained_bytes_in"),
            "sustained_out_in_ratio": sustained_ratio,
            "sustained_outbound_rate_bytes_per_s": f.get("sustained_outbound_rate_bytes_per_s"),
            "large_flow_count": large_flows,
            "destination_novel": f.get("destination_novel"),
            "baseline_deviation": baseline_deviation,
            "service_bytes_out_zscore": service_z,
            "link_bytes_out_zscore": link_z,
            "service_baseline_samples": service_samples,
            "link_baseline_samples": link_samples,
            "window_seconds": f.get("sustained_window_seconds") or f.get("window_seconds"),
            "direction_observed": bool(bytes_out is not None and bytes_in is not None),
        }
        return self._detect(
            confidence=score,
            severity="high",
            evidence=evidence,
            explanation=(
                "Outbound byte volume and direction ratio are unusually high for this observed "
                "flow or sustained source window."
            ),
        )


DETECTORS: tuple[Detector, ...] = (
    DDoSRollingDetector(),
    ReconnaissanceDetector(),
    C2BeaconDetector(),
    DNSAnomalyDetector(),
    EncryptedSessionDetector(),
    ExfiltrationDetector(),
)


def evaluate_detectors(event: Any, features: dict[str, Any]) -> list[Detection]:
    detections: list[Detection] = []
    for detector in DETECTORS:
        detection = detector.evaluate(event, features)
        if detection is not None:
            detections.append(detection)
    return detections


def score_event(event: Any, features: dict[str, Any]) -> list[Alert]:
    """Legacy-compatible wrapper returning Alert objects from all detectors."""
    timestamp = str(_get(event, "timestamp", ""))
    flow_id = str(_get(event, "flow_id", "unknown"))
    src_ip = _get(event, "src_ip")
    dst_ip = _get(event, "dst_ip")
    epoch = _get(event, "epoch")
    missing = features.get("missing_fields") or []
    alerts: list[Alert] = []
    for detection in evaluate_detectors(event, features):
        key = make_deduplication_key(detection.detector_id, detection.threat_class, src_ip, dst_ip)
        first_seen_epoch = features.get("pair_first_seen_epoch")
        alerts.append(Alert(
            timestamp=timestamp,
            flow_id=flow_id,
            threat_class=detection.threat_class,
            confidence=detection.confidence,
            severity=detection.severity,
            evidence_features=detection.evidence,
            model_version=detection.model_version,
            explanation=detection.explanation,
            detector_id=detection.detector_id,
            first_seen=format_epoch(first_seen_epoch if isinstance(first_seen_epoch, (int, float)) else epoch),
            last_seen=timestamp,
            deduplication_key=key,
            deduplication_status="new",
            confidence_semantics=CONFIDENCE_SEMANTICS,
            missing_fields=list(missing),
            src_ip=src_ip,
            dst_ip=dst_ip,
        ))
    return alerts
