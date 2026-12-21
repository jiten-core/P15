"""Thread-safe local replay & telemetry state for DiodeGuard's FastAPI server.

Strictly read-only toward network sources, zero sockets, zero payload storage.
All mutations stay local (source switching restricted to allowlisted repo/var
paths, replay cursor stepping, and local triage feedback in var/state/feedback.jsonl).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import threading
import time
from typing import Any

from api.live_capture import LiveCaptureStream, find_tshark

from dashboard.logic import (
    ReplayController,
    build_dissection_tree,
    entity_summary,
    filter_alerts,
    format_display_name,
    matches_display_filter,
    rate_series,
    read_real_sensor_status,
    sensor_badge,
    stage_uploaded_capture,
    threat_analysis_cards,
    timeline_points,
    top_destinations,
)
from diodeguard.adapters import create_adapter
from diodeguard.adapters.suricata import load_suricata_alerts
from diodeguard.correlator import correlate_alerts
from diodeguard.exporters import build_mitigation_rule_pack, format_advisory_mitigation
from diodeguard.models.bundle import ModelBundle
from diodeguard.models.export import export_feature_records
from diodeguard.models.simulation import score_bundle_records
from diodeguard.policy import (
    AllowlistPolicy,
    alert_feedback_key,
    append_feedback,
    latest_feedback_map,
)
from diodeguard.safety import safety_summary
from diodeguard.schema import MITRE_ATTACK, THREAT_CLASSES

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_PAYLOAD_KEYS = frozenset({"payload", "raw_payload", "raw_bytes", "packet_bytes", "hex_dump", "hexdump"})


def _strip_payload_fields(obj: Any) -> Any:
    """Defense-in-depth: guarantee zero payload fields ever cross the API."""
    if isinstance(obj, dict):
        return {
            k: _strip_payload_fields(v)
            for k, v in obj.items()
            if str(k).lower() not in FORBIDDEN_PAYLOAD_KEYS
        }
    if isinstance(obj, list):
        return [_strip_payload_fields(item) for item in obj]
    return obj


def discover_sources() -> list[dict[str, Any]]:
    """Return real local passive sources available in the repo/var allowlist."""
    sources: list[dict[str, Any]] = []
    if find_tshark():
        sources.append({
            "id": "live_network",
            "label": "Live Network",
            "mode": "LIVE NETWORK",
            "path": "tshark://auto-up",
            "size_bytes": 0,
            "filename": "live-stream",
        })
    spool_dir = ROOT / "var" / "spool"
    spool_files = sorted(
        (p for p in spool_dir.glob("*.pcap*") if p.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    ) if spool_dir.is_dir() else []
    if spool_files:
        latest = spool_files[0]
        sources.append({
            "id": "live_spool",
            "label": "Live Spool",
            "mode": "LIVE SPOOL",
            "path": str(latest),
            "size_bytes": latest.stat().st_size,
            "filename": latest.name,
        })
    candidates = [
        ("heavy_corpus", "Heavy Lab Corpus", "LAB CORPUS", ROOT / "var" / "corpus" / "heavy_labeled.pcap"),
        ("mawi_backbone", "MAWI Backbone", "LAB CORPUS", ROOT / "var" / "datasets" / "mawi_2025_slice.pcap"),
        ("wire_demo", "Wire Demo", "REPLAY", ROOT / "data" / "wire_demo.pcap"),
        ("demo_fixture", "Demo Fixture", "REPLAY", ROOT / "data" / "demo_flows.jsonl"),
    ]
    for sid, label, mode, path in candidates:
        if path.is_file():
            sources.append({
                "id": sid,
                "label": label,
                "mode": mode,
                "path": str(path),
                "size_bytes": path.stat().st_size,
                "filename": path.name,
            })
    return sources


def _pick_initial_source() -> dict[str, Any]:
    sources = discover_sources()
    for preferred in ("wire_demo", "demo_fixture", "live_spool", "heavy_corpus"):
        for s in sources:
            if s["id"] == preferred:
                return s
    return {
        "id": "demo_fixture",
        "label": "Demo Fixture",
        "mode": "REPLAY",
        "path": str(ROOT / "data" / "demo_flows.jsonl"),
        "size_bytes": 0,
        "filename": "demo_flows.jsonl",
    }


def _short_class(cls: str) -> str:
    return {
        "encrypted_session_anomaly": "tls_anom",
        "dga_dns_tunnelling": "dga_dns",
        "data_exfiltration": "exfil",
        "reconnaissance": "recon",
        "c2_beaconing": "c2_beacon",
        "ddos": "ddos",
    }.get(cls, cls)


class DiodeGuardAPIState:
    """Single in-process read-only state manager behind api/server.py."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.feedback_path = ROOT / "var" / "state" / "feedback.jsonl"
        self.allowlist_path = ROOT / "var" / "allowlist.json"
        self.suricata_eve_path = ROOT / "var" / "corpus" / "heavy_suricata_eve.json"
        self.bundle_dir = ROOT / "models_bundle"
        self.running = False
        self.tick_events = 8
        self.tick_interval_s = 0.45
        self.live = LiveCaptureStream()
        src = _pick_initial_source()
        self.active_source = src
        self.controller = ReplayController(
            src["path"],
            source_id=src["id"],
            input_format="auto",
            max_events=5000,
        )
        # Start with a small warm slice processed so Monitor immediately shows real data.
        if not self.controller.fixture_error and self.controller.total_events > 0:
            self.controller.step(self.controller.total_events)
        self._ml_cache: dict[str, Any] | None = None
        self._last_ml_sig: tuple[Any, ...] | None = None
        # Auto-start real-time live network streaming outside unit tests.
        import sys as _sys
        in_pytest = bool(os.environ.get("PYTEST_CURRENT_TEST")) or ("pytest" in _sys.modules)
        if not in_pytest and os.environ.get("DIODEGUARD_AUTO_LIVE", "1") == "1":
            if self.live.start():
                self.active_source = {
                    "id": "live_network",
                    "label": "Live Network",
                    "mode": "LIVE NETWORK",
                    "path": f"tshark://iface-{self.live.interface_id}",
                    "size_bytes": 0,
                    "filename": self.live.interface_name or "live-stream",
                }

    def _is_live(self) -> bool:
        return self.active_source.get("id") == "live_network"

    def _load_policy(self) -> AllowlistPolicy:
        if self.allowlist_path.is_file():
            try:
                return AllowlistPolicy.load(self.allowlist_path)
            except Exception:
                pass
        return AllowlistPolicy()

    def _is_path_allowed(self, target: Path) -> bool:
        resolved = target.resolve()
        allowed_roots = [
            (ROOT / "data").resolve(),
            (ROOT / "var" / "spool").resolve(),
            (ROOT / "var" / "corpus").resolve(),
            (ROOT / "var" / "datasets").resolve(),
            (ROOT / "var" / "uploads").resolve(),
        ]
        # Allow temp directory staged uploads created by stage_uploaded_capture().
        import tempfile
        allowed_roots.append(Path(tempfile.gettempdir()).resolve())
        for base in allowed_roots:
            try:
                resolved.relative_to(base)
                return True
            except ValueError:
                continue
        return False

    def select_source(self, source_id: str, custom_path: str | None = None) -> dict[str, Any]:
        with self.lock:
            if source_id == "live_network":
                started = self.live.start()
                self.running = False
                self.active_source = {
                    "id": "live_network",
                    "label": "Live Network",
                    "mode": "LIVE NETWORK",
                    "path": f"tshark://iface-{self.live.interface_id or 'none'}",
                    "size_bytes": 0,
                    "filename": self.live.interface_name or "live-stream",
                }
                if not started and self.live.error:
                    raise ValueError(self.live.error)
                self._ml_cache = None
                return self.active_source
            if self.live.running:
                self.live.stop()
            chosen: dict[str, Any] | None = None
            if source_id == "upload" and custom_path:
                p = Path(custom_path).expanduser()
                if not p.is_file() or not self._is_path_allowed(p):
                    raise ValueError("Uploaded/custom capture path is missing or outside allowed local directories.")
                chosen = {
                    "id": "upload",
                    "label": "Uploaded PCAP",
                    "mode": "REPLAY",
                    "path": str(p),
                    "size_bytes": p.stat().st_size,
                    "filename": p.name,
                }
            else:
                for src in discover_sources():
                    if src["id"] == source_id:
                        chosen = src
                        break
            if chosen is None:
                raise ValueError(f"Unknown local source: {source_id!r}")
            self.running = False
            self.active_source = chosen
            self.controller = ReplayController(
                chosen["path"],
                source_id=chosen["id"],
                input_format="auto",
                max_events=5000,
            )
            if not self.controller.fixture_error and self.controller.total_events > 0:
                self.controller.step(self.controller.total_events)
            self._ml_cache = None
            self._last_ml_sig = None
            return chosen

    def stage_upload(self, content: bytes, filename: str) -> dict[str, Any]:
        info = stage_uploaded_capture(content, filename)
        return self.select_source("upload", custom_path=info["path"])

    def replay_control(self, action: str, *, step_size: int = 8) -> dict[str, Any]:
        with self.lock:
            act = action.strip().lower()
            if self._is_live():
                if act == "play":
                    self.live.start()
                elif act == "pause":
                    self.live.stop()
                elif act == "reset":
                    self.live.reset()
                elif act == "load_latest_spool":
                    self.select_source("live_spool")
                return {
                    "action": act,
                    "running": self.live.running,
                    "index": self.live.total_packets,
                    "total_events": self.live.total_packets,
                    "finished": False,
                    "alerts": len(self.live.alerts),
                }
            if act == "load_latest_spool":
                self.select_source("live_spool")
            elif act == "play":
                if self.controller.finished:
                    self.controller.reset()
                self.running = True
            elif act == "pause":
                self.running = False
            elif act == "reset":
                self.running = False
                self.controller.reset()
                self._ml_cache = None
            elif act == "step":
                self.running = False
                self.controller.step(max(1, min(int(step_size), 500)))
            elif act == "finish":
                self.running = False
                remaining = max(0, self.controller.total_events - self.controller.index)
                if remaining:
                    self.controller.step(remaining)
            else:
                raise ValueError(f"Unsupported replay action: {action!r}")
            return {
                "action": act,
                "running": self.running,
                "index": self.controller.index,
                "total_events": self.controller.total_events,
                "finished": self.controller.finished,
                "alerts": len(self.controller.alerts),
            }

    def tick_if_running(self) -> bool:
        with self.lock:
            if not self.running or self.controller.finished or self.controller.fixture_error:
                self.running = False
                return False
            self.controller.step(self.tick_events)
            if self.controller.finished:
                self.running = False
            return True

    def _enriched_alerts(self, *, correlate_suricata: bool = True) -> list[dict[str, Any]]:
        if self._is_live():
            raw = [dict(a) for a in self.live.alerts]
            history_src = list(self.live.history)
        else:
            raw = [dict(a) for a in self.controller.alerts]
            history_src = list(self.controller.history)
        # Real multi-sensor correlation only when a real Suricata eve.json sits on disk.
        if correlate_suricata and raw and self.suricata_eve_path.is_file() and self.active_source["id"] == "heavy_corpus":
            try:
                raw = correlate_alerts(raw, load_suricata_alerts(self.suricata_eve_path), window_seconds=60.0)
            except Exception:
                pass
        policy = self._load_policy()
        tagged = policy.apply_to_alerts(raw)
        fb_map = latest_feedback_map(self.feedback_path)
        history_by_flow = {str(r.get("flow_id") or ""): r for r in history_src}

        out: list[dict[str, Any]] = []
        for idx, a in enumerate(tagged):
            key = alert_feedback_key(a)
            fb = fb_map.get(key)
            fid = str(a.get("flow_id") or "")
            h = history_by_flow.get(fid, {})
            ev = a.get("evidence_features") if isinstance(a.get("evidence_features"), dict) else {}
            tclass = str(a.get("threat_class") or "")
            a_out = dict(a)
            a_out["id"] = f"{fid}:{tclass}:{idx}"
            a_out["feedback_key"] = key
            a_out["triage_status"] = fb["label"] if fb else "open"
            a_out["triage_note"] = fb.get("note", "") if fb else ""
            a_out["sensor_badge"] = sensor_badge(a)
            a_out["multi_sensor_confirmed"] = int(a.get("tool_agreement_count") or 1) >= 2
            a_out["mitre_attack"] = a.get("mitre_attack") or MITRE_ATTACK.get(tclass, "n/a")
            a_out["short_class"] = _short_class(tclass)
            a_out["src_port"] = h.get("src_port")
            a_out["dst_port"] = h.get("dst_port")
            a_out["tls_fingerprint"] = h.get("tls_fingerprint") or ev.get("tls_fingerprint")
            a_out["tls_ja4"] = h.get("tls_ja4") or ev.get("tls_ja4")
            a_out["tls_ja3s"] = h.get("tls_ja3s") or ev.get("tls_ja3s")
            a_out["metadata_only"] = True
            a_out["payload_decrypted"] = False
            a_out["advisory_mitigation"] = format_advisory_mitigation(a)
            out.append(_strip_payload_fields(a_out))
        return out

    def get_alerts(
        self,
        *,
        severity: str | None = None,
        threat_class: str | None = None,
        multi_sensor_only: bool = False,
        time_window: str = "all",
        search: str = "",
    ) -> dict[str, Any]:
        with self.lock:
            all_alerts = self._enriched_alerts()
            sev_list = [s.strip().lower() for s in (severity or "").split(",") if s.strip()] or None
            cls_list = [c.strip() for c in (threat_class or "").split(",") if c.strip()] or None
            filtered = filter_alerts(
                all_alerts,
                severities=sev_list,
                threat_classes=cls_list,
                query=search.strip() or None,
            )
            if multi_sensor_only:
                filtered = [a for a in filtered if a.get("multi_sensor_confirmed")]
            win_map = {"1m": 60.0, "5m": 300.0, "15m": 900.0}
            win_s = win_map.get(str(time_window or "all").lower())
            if win_s is not None and filtered:
                from dashboard.logic import parse_alert_epoch
                epochs = [ep for a in filtered if (ep := parse_alert_epoch(a.get("timestamp"))) is not None]
                if epochs:
                    cutoff = max(epochs) - win_s
                    filtered = [
                        a for a in filtered
                        if (ep := parse_alert_epoch(a.get("timestamp"))) is None or ep >= cutoff
                    ]
            return {
                "total": len(all_alerts),
                "count": len(filtered),
                "alerts": list(reversed(filtered)),
                "metadata_only": True,
                "payload_decrypted": False,
            }

    def get_overview(self, *, time_window: str = "all", multi_sensor_only: bool = False) -> dict[str, Any]:
        with self.lock:
            is_live = self._is_live()
            if is_live:
                pipe = self.live.pipeline
                snap = pipe.metrics.snapshot(
                    features_stats=pipe.features.stats(),
                    dedup_stats=pipe.deduplicator.stats(),
                )
                history = list(self.live.history)
                throughput_eps, mbps = self.live.current_pps_and_mbps()
                rate = self.live.rolling_rate_series()
                replay_info = {
                    "running": self.live.running,
                    "index": self.live.total_packets,
                    "total_events": self.live.total_packets,
                    "finished": False,
                    "truncated": False,
                    "adapter_format": f"Live ({self.live.interface_name or 'auto'})",
                    "fixture_error": self.live.error,
                }
            else:
                ctrl = self.controller
                snap = ctrl.pipeline.metrics.snapshot(
                    features_stats=ctrl.pipeline.features.stats(),
                    dedup_stats=ctrl.pipeline.deduplicator.stats(),
                )
                history = list(ctrl.history)
                elapsed = max(ctrl.processing_elapsed_s, 1e-6)
                throughput_eps = round(ctrl.index / elapsed, 1) if ctrl.index else 0.0
                total_bytes = sum(float(r.get("bytes_out") or 0) + float(r.get("bytes_in") or 0) for r in history)
                mbps = round((total_bytes * 8.0) / (elapsed * 1_000_000.0), 2) if ctrl.index and elapsed > 0 else 0.0
                if mbps > 10_000.0:
                    eps_vals = [float(r.get("epoch") or 0) for r in history if r.get("epoch")]
                    cap_dur = max((max(eps_vals) - min(eps_vals)) if len(eps_vals) >= 2 else 1.0, 1.0)
                    mbps = round((total_bytes * 8.0) / (cap_dur * 1_000_000.0), 2)
                rate = rate_series(history, bucket_seconds=5.0) if history else []
                replay_info = {
                    "running": self.running,
                    "index": ctrl.index,
                    "total_events": ctrl.total_events,
                    "finished": ctrl.finished,
                    "truncated": ctrl.truncated,
                    "adapter_format": format_display_name(ctrl.adapter_format),
                    "fixture_error": ctrl.fixture_error,
                }

            alerts_payload = self.get_alerts(time_window=time_window, multi_sensor_only=multi_sensor_only)
            alerts = alerts_payload["alerts"]
            all_alerts = self._enriched_alerts()
            policy = self._load_policy()
            suppressed_policy = sum(1 for a in all_alerts if a.get("policy_status") == "suppressed_by_policy")
            confirmed = sum(1 for a in all_alerts if a.get("multi_sensor_confirmed"))

            pts = timeline_points(alerts)
            win_map = {"1m": 60.0, "5m": 300.0, "15m": 900.0}
            win_s = win_map.get(str(time_window or "all").lower())
            if win_s is not None and not is_live and (rate or pts):
                eps = [p["epoch"] for p in rate if p.get("epoch") is not None] + [
                    p["epoch"] for p in pts if p.get("epoch") is not None
                ]
                if eps:
                    cutoff = max(eps) - win_s
                    rate = [p for p in rate if p.get("epoch") is None or p["epoch"] >= cutoff]
                    pts = [p for p in pts if p.get("epoch") is None or p["epoch"] >= cutoff]

            cascade = snap.get("cascade") or {}
            cards = threat_analysis_cards(history, alerts)
            sensors = read_real_sensor_status(ROOT)
            if is_live:
                sensors = [
                    {
                        "name": "tshark",
                        "status": "ok" if self.live.running else "idle",
                        "detail": (
                            f"{throughput_eps:.1f} pkt/s · {self.live.interface_name}"
                            if self.live.running
                            else (self.live.error or "paused")
                        ),
                    },
                    *[s for s in sensors if s.get("name") != "dumpcap"],
                ]
            baseline_state = (
                "warmed"
                if (snap.get("features") or {}).get("events", 0) >= 20
                else "warming"
            )
            return _strip_payload_fields({
                "source": self.active_source,
                "sources": discover_sources(),
                "replay": replay_info,
                "sensors": sensors,
                "kpis": {
                    "throughput_eps": throughput_eps,
                    "mbps": mbps,
                    "packets_seen": int(self.live.total_packets if is_live else snap.get("processed", 0)),
                    "parse_errors": int(snap.get("parse_errors", 0)) + (0 if is_live else int(self.controller.fixture_errors)),
                    "dropped_events": int(snap.get("dropped_events", 0)),
                    "active_alerts": len(alerts),
                    "total_alerts": len(all_alerts),
                    "multi_sensor_confirmed": confirmed,
                    "dedup_suppressed": int(snap.get("alerts_suppressed", 0)),
                    "allowlist_rules": (
                        len(policy.cidrs) + len(policy.domains) + len(policy.ports) + len(policy.ja4s)
                    ),
                    "policy_muted": suppressed_policy,
                    "baseline_state": baseline_state,
                    "p95_latency_ms": cascade.get("stage1_latency_ms_p95"),
                    "p50_latency_ms": cascade.get("stage1_latency_ms_p50"),
                    "tracked_keys": int((snap.get("features") or {}).get("pairs", 0)),
                    "max_keys": int((snap.get("features") or {}).get("max_keys", 4096)),
                },
                "cascade": cascade,
                "timeline": {
                    "rate": rate,
                    "alerts": pts,
                },
                "threat_cards": cards,
                "selected_incident": alerts[0] if alerts else None,
                "consensus_feed": alerts[:12],
                "metadata_only": True,
                "payload_decrypted": False,
                "no_inline_enforcement": True,
            })

    def get_traffic(self, *, display_filter: str = "", limit: int = 200) -> dict[str, Any]:
        with self.lock:
            if self._is_live():
                history = list(self.live.history)
                live_alerts = list(self.live.alerts)
                fmt_clean = f"Live ({self.live.interface_name or 'auto'})"
            else:
                history = list(self.controller.history)
                live_alerts = self.controller.alerts
                fmt_raw = self.controller.adapter_format or "unknown"
                fmt_clean = "PCAP / pcapng" if "pcap" in fmt_raw.lower() else format_display_name(fmt_raw)
            if display_filter.strip():
                filtered = []
                for r in history:
                    display_row = {
                        "Time": r.get("timestamp"),
                        "Source": r.get("src_ip"),
                        "Destination": r.get("dst_ip"),
                        "Sport": r.get("src_port"),
                        "Dport": r.get("dst_port"),
                        "Proto": r.get("protocol") or "",
                        "Protocol": r.get("protocol") or "",
                        "Event": r.get("event_type") or "",
                        "DNS Query": r.get("query_name") or "",
                        "TLS": r.get("tls_version") or "",
                        "JA3": r.get("tls_fingerprint") or "",
                        "JA4": r.get("tls_ja4") or "",
                        "Info": f"{r.get('event_type') or ''} {r.get('tls_version') or ''} {r.get('query_name') or ''} {r.get('tls_ja4') or ''}".strip(),
                    }
                    q_low = display_filter.strip().lower()
                    raw_hit = matches_display_filter(display_row, display_filter)
                    if not raw_hit and q_low == "quic":
                        raw_hit = (
                            str(r.get("event_type") or "").lower() == "quic"
                            or "quic" in str(r.get("tls_version") or "").lower()
                            or "q" == str(r.get("tls_ja4") or "").lower()[:1]
                        )
                    elif not raw_hit and q_low == "tls":
                        raw_hit = bool(r.get("tls_version") or r.get("tls_fingerprint") or r.get("tls_ja4") or r.get("tls_ja3s"))
                    elif not raw_hit and q_low == "syn":
                        raw_hit = "syn" in str(r.get("tcp_flags") or "").lower() or r.get("syn") is True
                    if raw_hit:
                        filtered.append(r)
            else:
                filtered = history
            # Never return payload bytes or hex dumps.
            rows: list[dict[str, Any]] = []
            for idx, r in enumerate(filtered[-limit:]):
                rows.append({
                    "index": idx + 1,
                    "timestamp": r.get("timestamp"),
                    "flow_id": r.get("flow_id"),
                    "protocol": r.get("protocol") or "?",
                    "src_ip": r.get("src_ip"),
                    "src_port": r.get("src_port"),
                    "dst_ip": r.get("dst_ip"),
                    "dst_port": r.get("dst_port"),
                    "bytes_out": r.get("bytes_out"),
                    "bytes_in": r.get("bytes_in"),
                    "packets": r.get("packets"),
                    "query_name": r.get("query_name"),
                    "tls_version": r.get("tls_version"),
                    "tls_ja4": r.get("tls_ja4"),
                    "tls_fingerprint": r.get("tls_fingerprint"),
                    "tls_ja3s": r.get("tls_ja3s"),
                    "alerts": r.get("alerts") or 0,
                    "dissection": build_dissection_tree(r, live_alerts),
                })
            summary = entity_summary(history)
            top_dsts = top_destinations(history, limit=8)
            return _strip_payload_fields({
                "format_label": fmt_clean,
                "total_events": len(history),
                "matched_events": len(filtered),
                "display_filter": display_filter,
                "summary": summary,
                "top_destinations": top_dsts,
                "packets": list(reversed(rows)),
                "metadata_only": True,
                "payload_decrypted": False,
                "payload_bytes_stored": 0,
            })

    def get_ml(self) -> dict[str, Any]:
        with self.lock:
            eval_path = self.bundle_dir / "evaluation_report.json"
            report: dict[str, Any] = {}
            if eval_path.is_file():
                try:
                    report = json.loads(eval_path.read_text(encoding="utf-8"))
                except Exception:
                    report = {}
            dga_path = ROOT / "var" / "reports" / "dga_gbdt_report.json"
            exfil_path = ROOT / "var" / "reports" / "exfil_iforest.json"
            dga_report = json.loads(dga_path.read_text(encoding="utf-8")) if dga_path.is_file() else None
            exfil_report = json.loads(exfil_path.read_text(encoding="utf-8")) if exfil_path.is_file() else None
            pipe = self.live.pipeline if self._is_live() else self.controller.pipeline
            snap = pipe.metrics.snapshot()
            return _strip_payload_fields({
                "bundle_dir": "models_bundle/",
                "bundle_present": (self.bundle_dir / "bundle.json").is_file(),
                "report": report,
                "dga_gbdt": dga_report,
                "exfil_iforest": exfil_report,
                "cascade": snap.get("cascade") or {},
                "last_scoring": self._ml_cache,
                "production_accuracy_claim": False,
                "threat_order": list(THREAT_CLASSES),
            })

    def score_current_capture(self) -> dict[str, Any]:
        with self.lock:
            if not (self.bundle_dir / "bundle.json").is_file():
                raise ValueError("models_bundle/bundle.json is missing.")
            bundle = ModelBundle.load(self.bundle_dir)
            adapter = create_adapter(self.controller.fixture_path, format="auto", source_id="api-ml-scoring")
            records = list(export_feature_records(adapter, source_id="api-ml-scoring"))[:500]
            result = score_bundle_records(bundle, records)
            heuristic_flows = {str(a.get("flow_id")) for a in self.controller.alerts if a.get("flow_id")}
            flagged = [p for p in result.get("predictions", []) if p.get("flagged")]
            flagged_flows = {str(p.get("flow_id")) for p in flagged}
            summary = {
                "records_scored": int(result.get("records_scored", 0)),
                "records_flagged": int(result.get("records_flagged", 0)),
                "heuristic_overlap": len(flagged_flows & heuristic_flows),
                "heuristic_flows": len(heuristic_flows),
                "confidence_semantics": result.get("confidence_semantics", "calibrated_model_probability"),
                "flagged_sample": flagged[:25],
                "advisory_only": True,
                "production_accuracy_claim": False,
            }
            self._ml_cache = summary
            return _strip_payload_fields(summary)

    def get_benchmark(self) -> dict[str, Any]:
        reports: dict[str, Any] = {}
        mapping = {
            "mawi_2025": ROOT / "var" / "reports" / "mawi_bench.json",
            "heavy_validation": ROOT / "var" / "reports" / "heavy_validation.json",
            "live_wifi_validation": ROOT / "var" / "reports" / "live_wifi_validation.json",
            "ablation": ROOT / "var" / "reports" / "ablation.json",
            "full_test_matrix": ROOT / "var" / "reports" / "full_test_matrix.json",
        }
        for key, path in mapping.items():
            if path.is_file():
                try:
                    reports[key] = json.loads(path.read_text(encoding="utf-8"))
                except Exception:
                    reports[key] = None
            else:
                reports[key] = None
        return _strip_payload_fields({
            "reports": reports,
            "safety": safety_summary(),
            "production_accuracy_claim": False,
        })

    def get_mitigation_pack(self, fmt: str) -> tuple[str, str, str]:
        with self.lock:
            alerts = self._enriched_alerts()
            pack = build_mitigation_rule_pack(alerts)
            key = fmt.strip().lower()
            if key == "nftables":
                return pack["nftables_script"], "diodeguard_advisory.nft", "text/plain"
            if key == "iptables":
                return pack["iptables_script"], "diodeguard_advisory_iptables.sh", "text/plain"
            if key == "suricata":
                return pack["suricata_rules"], "diodeguard_advisory.rules", "text/plain"
            if key in ("winfw", "windows", "powershell"):
                return pack["windows_firewall_ps1"], "diodeguard_advisory_fw.ps1", "text/plain"
            raise ValueError(f"Unsupported mitigation pack format: {fmt!r}")

    def record_triage(self, *, alert_id: str, label: str, note: str = "") -> dict[str, Any]:
        with self.lock:
            alerts = self._enriched_alerts()
            target = next(
                (a for a in alerts if a["id"] == alert_id or a["feedback_key"] == alert_id),
                None,
            )
            if target is None:
                raise ValueError(f"Alert not found: {alert_id!r}")
            entry = append_feedback(self.feedback_path, alert=target, label=label, note=note)
            return {
                "ok": True,
                "stored_locally": str(self.feedback_path),
                "entry": entry,
                "network_action_taken": False,
            }
