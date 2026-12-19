from __future__ import annotations
from typing import Any
from .schema import Alert

MODEL_VERSION = "heuristics-v0.1"

def score_event(event: dict[str, Any], f: dict[str, Any]) -> list[Alert]:
    alerts: list[Alert] = []
    ts, fid = event.get("timestamp", ""), event.get("flow_id", "unknown")

    def emit(kind: str, score: float, severity: str, evidence: dict[str, Any], explanation: str):
        alerts.append(Alert(ts, fid, kind, round(min(max(score, 0), 1), 3), severity, evidence, MODEL_VERSION, explanation))

    if f["window_event_count"] >= 30 and f["unique_sources"] >= 20:
        emit("ddos", min(.99, .55 + f["unique_sources"]/200), "high",
             {k: f[k] for k in ("window_event_count", "unique_sources", "source_entropy")},
             "High observed event volume with broad source diversity in the rolling replay window.")
    if f["source_host_fanout"] >= 20 or f["source_port_fanout"] >= 25:
        emit("reconnaissance", .82, "medium",
             {k: f[k] for k in ("source_host_fanout", "source_port_fanout")},
             "One observed source has contacted an unusually broad set of hosts or destination ports.")
    if f["pair_interarrival_mean_s"] > 0 and f["pair_interarrival_cv"] < .12:
        emit("c2_beaconing", .72, "medium",
             {k: f[k] for k in ("pair_interarrival_mean_s", "pair_interarrival_cv")},
             "Repeated source-destination flows have unusually regular inter-arrival timing.")
    if event.get("event_type") == "dns" and (f["dns_query_length"] >= 45 or f["dns_query_entropy"] >= 3.7):
        evidence = {k: f[k] for k in ("dns_query_length", "dns_query_entropy")}
        evidence["record_type"] = event.get("record_type")
        emit("dga_dns_tunnelling", .78, "high", evidence,
             "DNS query metadata has unusually high length or character entropy.")
    if event.get("tls_fingerprint") and event.get("tls_fingerprint_rare") is True:
        emit("encrypted_session_anomaly", .68, "medium",
             {"tls_fingerprint": event["tls_fingerprint"], "metadata_only": True},
             "TLS fingerprint was marked rare by the passive metadata baseline; no payload was decrypted.")
    if float(event.get("bytes_out", 0)) > 100000 and f["out_in_byte_ratio"] > 8:
        emit("data_exfiltration", .76, "high", {"out_in_byte_ratio": f["out_in_byte_ratio"]},
             "Outbound byte volume and direction ratio are unusually high for this observed flow.")
    return alerts
