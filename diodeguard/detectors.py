from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from typing import Any

from .flow_agg import is_pure_ack
from .intel import is_tranco_allowlisted, lookup_ja3, tranco_bigram_perplexity
from .schema import Alert, CONFIDENCE_SEMANTICS, format_epoch, make_deduplication_key

MODEL_VERSION = "heuristics-v0.1"
DETECTION_PROFILES: tuple[str, ...] = ("standard", "balanced_live", "public_high_noise")

REFLECTOR_PORTS = frozenset({53, 123, 161, 389, 1900, 11211})
DISCOVERY_PORTS = frozenset({5353, 1900, 5355, 67, 68, 123})
_MULTICAST_NETS = (
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("239.255.255.250/32"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("ff02::/16"),
    ipaddress.ip_network("ff00::/8"),
)


def _clamp(value: float) -> float:
    return round(min(max(float(value), 0.0), 1.0), 3)


def _get(event: Any, key: str, default: Any = None) -> Any:
    if hasattr(event, "get"):
        try:
            return event.get(key, default)
        except TypeError:
            pass
    return getattr(event, key, default)


def _active_profile(features: dict[str, Any]) -> str:
    raw = str(
        features.get("detection_profile")
        or features.get("sensitivity_profile")
        or "standard"
    ).strip().lower()
    if raw in DETECTION_PROFILES:
        return raw
    return "standard"


def _is_multicast_or_discovery(event: Any) -> bool:
    src_port = _get(event, "src_port")
    dst_port = _get(event, "dst_port")
    if dst_port in DISCOVERY_PORTS or src_port in DISCOVERY_PORTS:
        return True
    for key in ("dst_ip", "src_ip"):
        raw = _get(event, key)
        if not raw or not isinstance(raw, str):
            continue
        try:
            addr = ipaddress.ip_address(raw.strip())
        except ValueError:
            continue
        for net in _MULTICAST_NETS:
            if addr.version == net.version and addr in net:
                return True
    return False


def _is_quic_443(event: Any) -> bool:
    proto = str(_get(event, "protocol") or "").upper()
    if proto not in ("UDP", "QUIC"):
        return False
    return _get(event, "dst_port") == 443 or _get(event, "src_port") == 443


def _has_tcp_flag(flags_raw: Any, long_name: str, short_char: str, bitmask: int) -> bool:
    if not flags_raw:
        return False
    text = str(flags_raw).strip().upper()
    if text.startswith("0X"):
        try:
            return bool(int(text, 16) & bitmask)
        except ValueError:
            return False
    if long_name in text:
        return True
    compact = "".join(ch for ch in text if ch.isalpha())
    return bool(compact) and set(compact) <= set("FSRPAUECW") and short_char in compact


def _is_server_response_packet(event: Any) -> bool:
    if is_pure_ack(event):
        return True
    flags = _get(event, "tcp_flags")
    has_syn = _get(event, "syn") is True or _has_tcp_flag(flags, "SYN", "S", 0x02)
    has_ack = _has_tcp_flag(flags, "ACK", "A", 0x10)
    # SYN|ACK is always a server handshake reply, never a client scan probe.
    if has_syn and has_ack:
        return True
    if has_syn:
        return False
    proto = str(_get(event, "protocol") or "").upper()
    src_p = _get(event, "src_port")
    dst_p = _get(event, "dst_port")
    if isinstance(src_p, int) and isinstance(dst_p, int):
        if src_p <= 1024 and dst_p >= 1024:
            # UDP replies from DNS/NTP/QUIC servers (53, 123, 443) or TCP non-SYN server responses.
            if proto in ("UDP", "QUIC", "DNS") and src_p in (53, 123, 443):
                return True
            if has_ack:
                return True
        # Non-SYN ACK replies (PSH|ACK, FIN|ACK, RST|ACK) from high-port services back to ephemeral ports.
        if has_ack and dst_p >= 32768 and src_p < dst_p:
            return True
    return False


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


class DDoSRollingDetector(Detector):
    detector_id = "ddos.rolling_window"
    threat_class = "ddos"

    def evaluate(self, event: Any, f: dict[str, Any]) -> Detection | None:
        profile = _active_profile(f)
        if profile in ("balanced_live", "public_high_noise") and _is_multicast_or_discovery(event):
            return None

        event_count = f.get("window_event_count") or 0
        unique_sources = f.get("unique_sources") or 0
        flows_per_sec = float(f.get("flows_per_sec") or 0.0)
        rate_change = f.get("rate_change_vs_baseline")
        syn_ratio = float(f.get("syn_ratio") or 0.0)
        dst_1s = (f.get("ddos_windows") or {}).get("1s") or {}
        dst_1s_sources = dst_1s.get("unique_sources")
        burst_sources = int(dst_1s_sources if dst_1s_sources is not None else unique_sources)
        dst_1s_entropy = float(dst_1s.get("source_entropy") or 0.0)
        protocol_mix = f.get("protocol_mix") or {}
        udp_dominant = float(protocol_mix.get("UDP", 0.0)) >= 0.8 or str(_get(event, "protocol") or "").upper() in ("UDP", "QUIC")
        src_port = _get(event, "src_port")
        bytes_out = _get(event, "bytes_out")
        bytes_in = _get(event, "bytes_in")
        bytes_per_sec = float(f.get("bytes_per_sec") or 0.0)
        long_window_flows = int(((f.get("ddos_windows") or {}).get("60s") or {}).get("flows") or event_count)
        win_first = f.get("window_first_epoch")
        win_last = f.get("window_last_epoch")
        elapsed_s = (
            max(0.0, float(win_last) - float(win_first))
            if isinstance(win_first, (int, float)) and isinstance(win_last, (int, float))
            else 0.0
        )

        is_quic = _is_quic_443(event)

        if profile == "standard":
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
            baseline_warmed = long_window_flows >= 6 or unique_sources >= 10
            broad_source_burst = event_count >= 30 and unique_sources >= 20
            single_source_tcp = not udp_dominant and burst_sources <= 1 and syn_ratio < 0.5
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
            baseline_learning = False
        else:
            is_public = profile == "public_high_noise"
            min_sources_quic = 30 if is_public else 10
            min_broad_events = 60 if is_public else 30
            min_broad_sources = 40 if is_public else 20
            min_refl_bps = 1_500_000.0 if is_public else 500_000.0
            min_refl_fps = 100.0 if is_public else 50.0
            min_warm_flows = 200 if is_public else 50
            min_warm_s = 60.0 if is_public else 15.0
            min_udp_fps = 200.0 if is_public else 100.0

            if bytes_in is None:
                amp_like = (
                    bytes_out is not None
                    and float(bytes_out) >= 1000.0
                    and (bytes_per_sec >= min_refl_bps or flows_per_sec >= min_refl_fps)
                )
            else:
                amp_like = (
                    bytes_out is not None
                    and float(bytes_out) >= 1000.0
                    and float(bytes_out) >= 4.0 * max(float(bytes_in), 1.0)
                    and (bytes_per_sec >= min_refl_bps or flows_per_sec >= min_refl_fps)
                )
            udp_reflection = udp_dominant and src_port in REFLECTOR_PORTS and amp_like
            baseline_warmed = long_window_flows >= min_warm_flows or elapsed_s >= min_warm_s
            dst_60s = (f.get("ddos_windows") or {}).get("60s") or {}
            dst_60s_sources = int(dst_60s.get("unique_sources") if dst_60s.get("unique_sources") is not None else unique_sources)
            dst_60s_flows = int(dst_60s.get("flows") if dst_60s.get("flows") is not None else event_count)
            # Use per-destination window counts so unrelated HTTPS flows never inherit a
            # multicast/discovery burst happening elsewhere on the link.
            broad_source_burst = (
                dst_60s_flows >= min_broad_events
                and dst_60s_sources >= min_broad_sources
                and (syn_ratio >= 0.5 or udp_dominant or burst_sources >= min_sources_quic)
            )
            single_source_tcp = not udp_dominant and burst_sources <= 1 and syn_ratio < 0.5
            # Exempt single-source UDP/443 QUIC streaming, EXCEPT stark one-way floods (bytes_in == 0).
            one_way_udp_flood = bytes_in is not None and float(bytes_in) == 0.0 and flows_per_sec >= min_udp_fps
            quic_ok = (not is_quic) or (burst_sources >= min_sources_quic) or one_way_udp_flood
            udp_burst = udp_dominant and flows_per_sec >= min_udp_fps and quic_ok
            multi_src_burst = (
                burst_sources >= min_sources_quic
                and dst_1s_entropy >= 2.5
                and flows_per_sec >= (50.0 if is_public else 30.0)
            )
            syn_flood = syn_ratio >= 0.5 and flows_per_sec >= (30.0 if is_public else 20.0)
            raw_rate_cond = not single_source_tcp and (syn_flood or multi_src_burst or udp_burst)
            # Only require baseline warm-up when gating rate_change_vs_baseline spikes.
            cold_start_spike = (
                raw_rate_cond
                and not broad_source_burst
                and not udp_reflection
                and not syn_flood
                and rate_change is not None
                and rate_change >= 3.0
                and not baseline_warmed
            )
            rate_spike = (
                raw_rate_cond
                and (
                    syn_flood
                    or rate_change is None
                    or (baseline_warmed and rate_change >= 3.0)
                )
            )
            baseline_learning = cold_start_spike and not rate_spike

        if not (broad_source_burst or rate_spike or udp_reflection or baseline_learning):
            return None

        if udp_reflection:
            triggered_rule = "udp_reflection"
            why = (
                f"Sustained high-rate UDP responses from reflector port {src_port} "
                f"({flows_per_sec:.1f} ev/s, {bytes_per_sec:,.0f} B/s) targeted a single host."
            )
            next_step = "Verify upstream BCP38/source filtering or apply offline UDP reflector rate-limit rule."
            score = max(0.9, min(0.99, 0.55 + unique_sources / 200.0))
            severity = "high"
        elif baseline_learning:
            triggered_rule = "baseline_learning_rate_spike"
            why = (
                f"Early rate burst ({flows_per_sec:.1f} ev/s) occurred before baseline warm-up completed "
                f"({long_window_flows} flows, {elapsed_s:.0f}s elapsed)."
            )
            next_step = "Allow baseline learning to finish before escalating, or switch detection profile."
            score = 0.42
            severity = "low"
        elif broad_source_burst:
            triggered_rule = "broad_source_burst"
            src_disp = int(round(float(unique_sources)))
            why = (
                f"High volume burst ({event_count} events from {src_disp} distinct sources) "
                "hit the rolling window."
            )
            next_step = "Confirm whether this is a spoofed flood; export offline rate-limit/drop rule if malicious."
            score = min(0.99, 0.55 + unique_sources / 200.0)
            severity = "high"
        else:
            triggered_rule = "syn_flood" if syn_ratio >= 0.5 else "rate_spike"
            why = (
                f"Traffic spiked to {flows_per_sec:.1f} ev/s ({burst_sources} burst sources, "
                f"SYN ratio {syn_ratio:.2f}) in the 1s–60s window."
            )
            next_step = "Inspect top destination in Follow Flow and review edge SYN/UDP rate limits."
            score = max(min(0.99, 0.55 + unique_sources / 200.0), min(0.97, 0.62 + flows_per_sec / 200.0))
            severity = "high"

        evidence = {
            "triggered_rule": triggered_rule,
            "why_it_fired": why,
            "suggested_next_step": next_step,
            "baseline_learning": baseline_learning,
            "detection_profile": profile,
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
        return self._detect(
            confidence=score,
            severity=severity,
            evidence=evidence,
            explanation=why,
        )


class ReconnaissanceDetector(Detector):
    detector_id = "recon.scan_fanout"
    threat_class = "reconnaissance"

    def evaluate(self, event: Any, f: dict[str, Any]) -> Detection | None:
        profile = _active_profile(f)
        if profile != "standard":
            if _is_server_response_packet(event):
                return None
            if _is_multicast_or_discovery(event):
                return None
        hosts = f.get("source_host_fanout") or 0
        ports = f.get("source_port_fanout") or 0
        host_floor = 40 if profile == "public_high_noise" else 20
        port_floor = 50 if profile == "public_high_noise" else 25
        if not (hosts >= host_floor or ports >= port_floor):
            return None
        # Under live profiles, normal browsing hitting 20+ CDN IPs on 80/443 or DNS (53) should not
        # fire host_sweep_fanout unless connections are failing or scanning many ports.
        if profile != "standard" and ports < port_floor:
            dst_port = _get(event, "dst_port")
            fail_ratio = float(f.get("connection_failure_ratio") or 0.0)
            if dst_port in (53, 80, 443) and fail_ratio < 0.4:
                return None
        triggered_rule = "port_scan_fanout" if ports >= port_floor else "host_sweep_fanout"
        why = (
            f"Single source contacted {hosts} distinct hosts and {ports} distinct destination ports "
            f"(profile floor: {host_floor}h/{port_floor}p)."
        )
        next_step = "Verify whether source is an authorized scanner; otherwise export offline block rule."
        score = min(0.95, 0.72 + max(hosts, ports) / 1000.0)
        evidence = {
            "triggered_rule": triggered_rule,
            "why_it_fired": why,
            "suggested_next_step": next_step,
            "detection_profile": profile,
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
            explanation=why,
        )


class C2BeaconDetector(Detector):
    detector_id = "c2.beacon_periodicity"
    threat_class = "c2_beaconing"

    def evaluate(self, event: Any, f: dict[str, Any]) -> Detection | None:
        count = f.get("pair_flow_count") or 0
        mean_gap = float(f.get("pair_interarrival_mean_s") or 0.0)
        cv = float(f.get("pair_interarrival_cv") or 0.0)
        bytes_cv = f.get("pair_bytes_cv")
        profile = _active_profile(f)
        if profile in ("balanced_live", "public_high_noise"):
            if _is_server_response_packet(event) or _is_multicast_or_discovery(event):
                return None
            proto_u = str(_get(event, "protocol") or "").upper()
            if proto_u in ("ICMP", "ICMPV6", "ARP"):
                return None
            src_ip_s = str(_get(event, "src_ip") or "").lower()
            dst_ip_s = str(_get(event, "dst_ip") or "").lower()
            if src_ip_s.startswith("fe80:") or dst_ip_s.startswith("fe80:"):
                return None
            src_port = _get(event, "src_port")
            dst_port = _get(event, "dst_port")
            if isinstance(src_port, int) and isinstance(dst_port, int) and src_port <= 1024 and dst_port >= 1024:
                return None
            bytes_out = _get(event, "bytes_out")
            bytes_in = _get(event, "bytes_in")
            if dst_port in (53, 123):
                return None
            if bytes_in is None and bytes_out is not None and float(bytes_out) < 64.0:
                return None
            min_count = 12 if profile == "public_high_noise" else 8
            min_gap = 10.0 if profile == "public_high_noise" else 5.0
            max_bytes_cv = 0.5 if profile == "public_high_noise" else 0.6
            if count < min_count or mean_gap < min_gap:
                return None
            # Support moderate-jitter C2 beacons (e.g. 20-35% jitter) when count is high & packet sizes are tight.
            strict_periodic = cv < 0.12
            jittered_periodic = (
                count >= (12 if profile == "public_high_noise" else 10)
                and cv < 0.30
                and (bytes_cv is None or float(bytes_cv) <= 0.35)
            )
            if not (strict_periodic or jittered_periodic):
                return None
            if bytes_cv is not None and float(bytes_cv) > max_bytes_cv:
                return None
        else:
            if count < 3 or mean_gap < 0.25 or cv >= 0.12:
                return None
            if mean_gap < 1.0 and count < 4:
                return None
        regularity = f.get("pair_interval_regularity")
        score = 0.66 + max(0.0, 1.0 - cv) * 0.16
        if count >= 5:
            score += 0.05
        why = (
            f"{count} repeated flows to the same destination every {mean_gap:.1f}s "
            f"(CV {cv:.3f}) match periodic beaconing."
        )
        next_step = "Inspect Flow Timing in Follow Flow and confirm if this is a benign updater/push agent."
        evidence = {
            "triggered_rule": "periodic_beacon_cv",
            "why_it_fired": why,
            "suggested_next_step": next_step,
            "detection_profile": profile,
            "pair_interarrival_mean_s": mean_gap,
            "pair_interarrival_cv": cv,
            "pair_interarrival_std_s": f.get("pair_interarrival_std_s"),
            "pair_flow_count": count,
            "pair_interval_regularity": regularity,
            "pair_bytes_cv": bytes_cv,
            "pair_packets_cv": f.get("pair_packets_cv"),
            "destination_set_size": f.get("destination_set_size"),
            "pair_time_of_day_consistency": f.get("pair_time_of_day_consistency"),
            "window_seconds": min(count * mean_gap, 1800.0),
        }
        return self._detect(
            confidence=score,
            severity="medium",
            evidence=evidence,
            explanation=why,
        )


class DNSAnomalyDetector(Detector):
    detector_id = "dns.entropy_ngram"
    threat_class = "dga_dns_tunnelling"

    def evaluate(self, event: Any, f: dict[str, Any]) -> Detection | None:
        if _get(event, "event_type") != "dns" and _get(event, "query_name") is None:
            return None
        profile = _active_profile(f)
        query_name = str(_get(event, "query_name") or "")
        low_q = query_name.strip().lower().rstrip(".")
        if profile in ("balanced_live", "public_high_noise"):
            # Never flag mDNS/LLMNR/reverse-DNS discovery names (*.local, *.arpa, 224.0.0.251:5353)
            # as DGA domains or DNS tunneling on home or shared public Wi-Fi.
            if _is_multicast_or_discovery(event) or low_q.endswith((".local", ".arpa", ".localdomain")):
                return None
        length = f.get("dns_query_length")
        entropy = f.get("dns_query_entropy")
        ngram_rarity = f.get("dns_ngram_rarity")
        if length is None or entropy is None:
            return None
        ent = float(entropy)
        qlen = int(length)
        rarity = float(ngram_rarity or 0.0)
        rtype = str(_get(event, "record_type") or "").upper()
        tranco_ppl = tranco_bigram_perplexity(query_name)
        allowlisted = (
            is_tranco_allowlisted(query_name)
            if profile == "standard"
            else is_tranco_allowlisted(query_name, allow_cdn_subdomains=True)
        )
        if profile == "standard":
            suspicious_legacy = (qlen >= 45) or (ent >= 3.7 and not allowlisted)
            suspicious_ngram = (
                not allowlisted and qlen >= 30 and ent >= 3.3 and rarity >= 0.85
            )
            suspicious_tranco = (
                not allowlisted
                and tranco_ppl is not None
                and tranco_ppl >= 22.0
                and ent >= 3.2
                and qlen >= 16
            )
            triggered = suspicious_legacy or suspicious_ngram or suspicious_tranco
            if suspicious_tranco:
                triggered_rule = "tranco_dga_perplexity"
            elif suspicious_ngram:
                triggered_rule = "dns_ngram_rarity"
            else:
                triggered_rule = "dns_entropy_or_length"
        else:
            if allowlisted:
                return None
            is_public = profile == "public_high_noise"
            ent_floor = 4.05 if is_public else 3.9
            ppl_floor = 26.0 if is_public else 22.0
            rarity_floor = 0.90 if is_public else 0.88
            txt_len_floor = 50 if is_public else 45
            dga_fused = ent >= ent_floor and (
                (tranco_ppl is not None and tranco_ppl >= ppl_floor)
                or rarity >= rarity_floor
            )
            txt_tunnel = rtype == "TXT" and qlen >= txt_len_floor and ent >= (4.0 if is_public else 3.9)
            if not (dga_fused or txt_tunnel):
                return None
            triggered = True
            triggered_rule = "dns_txt_tunnel" if txt_tunnel else "dga_entropy_ngram_fused"
            suspicious_tranco = tranco_ppl is not None and tranco_ppl >= ppl_floor

        if not triggered:
            return None
        score = 0.78
        if qlen >= 45 and ent >= 3.7:
            score += 0.05
        if rarity >= 0.9:
            score += 0.03
        if suspicious_tranco:
            score += 0.04
        why = (
            f"DNS query '{query_name[:48]}' ({rtype or 'DNS'}, len {qlen}, entropy {ent:.2f}"
            + (f", Tranco ppl {tranco_ppl:.1f}" if tranco_ppl is not None else "")
            + ") looks algorithmically generated or tunnel-encoded."
        )
        next_step = "Check DNS query volume per client and add benign internal domains to the allowlist."
        evidence = {
            "triggered_rule": triggered_rule,
            "why_it_fired": why,
            "suggested_next_step": next_step,
            "detection_profile": profile,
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
            "record_type": rtype or None,
            "window_seconds": f.get("dns_window_seconds"),
            "metadata_only": True,
        }
        return self._detect(
            confidence=score,
            severity="high",
            evidence=evidence,
            explanation=why,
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
        profile = _active_profile(f)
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
        has_behavior = timing_anomaly or size_anomaly
        has_novelty = first_seen or pair_novel or dest_novel

        signals: list[str] = []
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

        if profile == "standard":
            if ja3_hit is None and not explicit_rare and len(signals) < 3:
                return None
        elif profile == "balanced_live":
            # Never fire on novelty flags alone (every new HTTPS site triggers them),
            # but DO catch reused-JA3 C2 showing both timing regularity and size variance.
            both_behavior = timing_anomaly and size_anomaly
            if ja3_hit is None and not explicit_rare and not (has_novelty and has_behavior) and not both_behavior:
                return None
        else:  # public_high_noise
            both_behavior = timing_anomaly and size_anomaly
            if ja3_hit is None and not (explicit_rare and has_behavior) and not (has_novelty and has_behavior) and not both_behavior:
                return None

        prevalence = f.get("tls_fingerprint_prevalence")
        if prevalence is None:
            prevalence = f.get("tls_ja3s_prevalence")
        score = 0.93 if ja3_hit is not None else (0.78 if not explicit_rare else 0.68)
        if explicit_rare and len(signals) >= 2:
            score += 0.05
        if ja3_hit is not None:
            triggered_rule = "known_bad_ja3"
            why = (
                f"ClientHello JA3 matched offline abuse.ch SSLBL ({ja3_hit.get('reason', 'malware')}). "
                "Metadata only — no payload decrypted."
            )
            next_step = "Isolate host / inspect flow metadata / export offline block rule."
            severity = "critical"
        elif explicit_rare:
            triggered_rule = "explicit_rare_tls_fp"
            why = (
                "Rare TLS/QUIC fingerprint flagged in session metadata "
                f"(signals: {', '.join(signals)}). Payload NOT decrypted."
            )
            next_step = "Check JA3/JA4/JA3S reputation and SNI before taking action."
            severity = "medium"
        else:
            if has_novelty:
                triggered_rule = "novel_tls_plus_behavior"
                why = (
                    "Novel TLS/QUIC metadata coincided with behavioral anomalies "
                    f"({', '.join(s for s in signals if 'timing' in s or 'size' in s)}). Payload NOT decrypted."
                )
            else:
                triggered_rule = "correlated_tls_behavior"
                why = (
                    "Reused TLS/QUIC fingerprint exhibited correlated timing regularity and packet-size variance "
                    f"({', '.join(s for s in signals if 'timing' in s or 'size' in s)}). Payload NOT decrypted."
                )
            next_step = "Review flow timing/sizes in Follow Flow and mute benign apps if expected."
            severity = "high"

        evidence = {
            "triggered_rule": triggered_rule,
            "why_it_fired": why,
            "suggested_next_step": next_step,
            "detection_profile": profile,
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
        return self._detect(
            confidence=score,
            severity=severity,
            evidence=evidence,
            explanation=why,
        )


class ExfiltrationDetector(Detector):
    detector_id = "exfil.directional_ratio"
    threat_class = "data_exfiltration"

    def evaluate(self, event: Any, f: dict[str, Any]) -> Detection | None:
        profile = _active_profile(f)
        bytes_out = _get(event, "bytes_out")
        bytes_in = _get(event, "bytes_in")
        ratio = f.get("out_in_byte_ratio")
        sustained_out = f.get("sustained_bytes_out")
        sustained_ratio = f.get("sustained_out_in_ratio")
        large_flows = f.get("large_flow_count") or 0
        baseline_deviation = f.get("baseline_deviation")
        service_z = f.get("service_bytes_out_zscore")
        link_z = f.get("link_bytes_out_zscore")
        service_samples = int(f.get("service_baseline_samples") or 0)
        link_samples = int(f.get("link_baseline_samples") or 0)

        if profile == "standard":
            floor_main = 100_000.0
            floor_z = 50_000.0
            min_samples = 5
        elif profile == "balanced_live":
            floor_main = 5_000_000.0
            floor_z = 1_000_000.0
            min_samples = 10
        else:  # public_high_noise
            floor_main = 25_000_000.0
            floor_z = 5_000_000.0
            min_samples = 20

        legacy = (
            bytes_out is not None and bytes_in is not None
            and float(bytes_out) >= floor_main and ratio is not None and ratio >= 8.0
        )
        sustained = (
            sustained_out is not None and float(sustained_out) >= floor_main
            and sustained_ratio is not None and sustained_ratio >= 8.0
        )
        baseline_spike = (
            profile == "standard"
            and bytes_out is not None and bytes_in is not None
            and float(bytes_out) >= floor_z and ratio is not None and ratio >= 4.0
            and baseline_deviation is not None and baseline_deviation >= 3.0
        )
        baseline_service_spike = (
            bytes_out is not None and ratio is not None
            and float(bytes_out) >= floor_z and ratio >= 4.0
            and service_z is not None and float(service_z) >= 5.0
            and service_samples >= min_samples
        )
        baseline_link_spike = (
            bytes_out is not None and ratio is not None
            and float(bytes_out) >= floor_z and ratio >= 4.0
            and link_z is not None and float(link_z) >= 5.0
            and link_samples >= min_samples
        )
        if not (legacy or sustained or baseline_spike
                or baseline_service_spike or baseline_link_spike):
            return None

        if sustained:
            triggered_rule = "sustained_exfil"
        elif baseline_service_spike or baseline_link_spike:
            triggered_rule = "baseline_outbound_zscore"
        else:
            triggered_rule = "asymmetric_outbound_flow"

        vol_bytes = float(sustained_out if (sustained and sustained_out is not None) else (bytes_out or 0.0))
        eff_ratio = sustained_ratio if (sustained and sustained_ratio is not None) else ratio
        ratio_text = f"{float(eff_ratio):.1f}×" if isinstance(eff_ratio, (int, float)) else f"{eff_ratio}×"
        why = (
            f"Outbound transfer of {vol_bytes / 1_000_000.0:.2f} MB with {ratio_text} out/in ratio "
            "exceeds profile exfiltration floor."
        )
        next_step = "Confirm whether destination is an approved cloud backup/upload before exporting a block rule."
        score = 0.76
        if sustained or baseline_spike or baseline_service_spike or baseline_link_spike:
            score += 0.06
        evidence = {
            "triggered_rule": triggered_rule,
            "why_it_fired": why,
            "suggested_next_step": next_step,
            "detection_profile": profile,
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
            explanation=why,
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
