from __future__ import annotations

import os
from pathlib import Path
import sys
import time

import streamlit as st
import plotly.graph_objects as go

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.alerts import load_alerts
from diodeguard.benchmark import run_benchmark
from diodeguard.copilot import CopilotConfig, summarize_alert
from diodeguard.safety import safety_summary
from dashboard.logic import (
    ReplayController,
    beacon_points,
    count_by_field,
    directional_bytes_points,
    dns_points,
    fanout_points,
    filter_alerts,
    parse_alert_epoch,
    rate_series,
    severity_counts,
    timeline_points,
)

st.set_page_config(page_title="DiodeGuard | Passive Threat Monitor", layout="wide")

SAFETY = safety_summary()

if "controller" not in st.session_state:
    st.session_state.controller = None
if "controller_path" not in st.session_state:
    st.session_state.controller_path = None
if "running" not in st.session_state:
    st.session_state.running = False
if "benchmark_report" not in st.session_state:
    st.session_state.benchmark_report = None

st.title("◉ DiodeGuard")
st.caption("Passive one-way telemetry · metadata-only analysis · read-only detection")

# ------------------------------------------------------------------ sidebar
with st.sidebar:
    st.header("Session")
    mode_choice = st.radio(
        "Mode",
        ["Replay (synthetic fixture)", "Live (disabled unless passive adapter configured)"],
        index=0,
    )
    live_mode = mode_choice.startswith("Live")
    data_source = st.radio(
        "Dashboard data source",
        ["In-session synthetic replay", "Load alert JSONL file"],
        index=0,
        disabled=live_mode,
    )

    replay_mode = (not live_mode) and data_source.startswith("In-session")
    live_adapter_ready = False
    live_adapter_path: str | None = None
    fixture_path_input = "data/demo_flows.jsonl"
    speed = 1
    tick_delay = 0.2
    source_label = "synthetic-replay"

    if live_mode:
        configured = os.environ.get("DIODEGUARD_PASSIVE_ADAPTER")
        if configured and Path(configured).exists():
            live_adapter_ready = True
            live_adapter_path = configured
            st.info(f"Passive adapter configured (read-only local metadata): `{configured}`")
        elif configured:
            st.error(f"Configured passive adapter path does not exist: `{configured}`")
        else:
            st.error("Live mode is disabled: no passive adapter is configured.")
            st.caption("Set DIODEGUARD_PASSIVE_ADAPTER to a local passive metadata file to enable read-only snapshot mode.")
    elif replay_mode:
        source_label = st.text_input("Source label", "synthetic-replay")
        fixture_path_input = st.text_input("Synthetic fixture JSONL path", "data/demo_flows.jsonl")
        normalized_fixture = str(Path(fixture_path_input).resolve())
        if (
            st.session_state.controller is None
            or st.session_state.controller_path != normalized_fixture
            or st.session_state.controller.source_id != source_label
        ):
            st.session_state.controller = ReplayController(
                fixture_path_input, source_id=source_label
            )
            st.session_state.controller_path = normalized_fixture
            st.session_state.running = False
        controller: ReplayController = st.session_state.controller

        speed = st.selectbox("Replay speed (events per tick)", [1, 2, 5, 20], index=0)
        tick_delay = st.slider("Replay tick interval (seconds)", 0.05, 1.0, 0.25, 0.05)
        col_start, col_pause, col_reset = st.columns(3)
        if col_start.button("Start/Resume", width="stretch"):
            st.session_state.running = True
        if col_pause.button("Pause", width="stretch"):
            st.session_state.running = False
        if col_reset.button("Reset", width="stretch"):
            controller.reset()
            st.session_state.running = False
            st.session_state.benchmark_report = None
            st.rerun()
        st.progress(controller.index / controller.total_events if controller.total_events else 0.0)
        st.caption(
            f"{controller.index}/{controller.total_events} fixture events processed"
            + (" · paused" if not st.session_state.running else " · running")
        )
    else:
        st.info("Live mode disabled. Review exported alert JSONL files in read-only mode.")

    st.divider()
    st.subheader("Alert filters")
    # Populated after data is loaded below via placeholders.
    filter_placeholder = st.container()

# ------------------------------------------------------------------ data load
alerts: list[dict] = []
metrics: dict = {"mode": "file", "source_id": "alert-file"}
history: list[dict] = []
active_controller: ReplayController | None = None

if live_mode and live_adapter_ready and live_adapter_path:
    if (
        st.session_state.get("live_controller") is None
        or st.session_state.get("live_controller_path") != str(Path(live_adapter_path).resolve())
    ):
        live_controller = ReplayController(live_adapter_path, source_id="passive-adapter")
        live_controller.step(live_controller.total_events)
        st.session_state.live_controller = live_controller
        st.session_state.live_controller_path = str(Path(live_adapter_path).resolve())
    live_controller = st.session_state.live_controller
    alerts = live_controller.alerts
    metrics = live_controller.metrics()
    metrics["mode"] = "passive-adapter-snapshot"
    metrics["source_id"] = "passive-adapter"
    history = list(live_controller.history)
elif live_mode:
    st.error("Live mode is disabled: no passive adapter is configured. No active probes, callbacks, or production connections are made.")
elif replay_mode:
    active_controller = st.session_state.controller
    if st.session_state.running and not active_controller.finished:
        active_controller.step(speed)
        if active_controller.finished:
            st.session_state.running = False
    alerts = active_controller.alerts
    metrics = active_controller.metrics()
    history = list(active_controller.history)
else:
    alert_path = filter_placeholder.text_input("Alert JSONL path", "alerts.jsonl")
    alerts = load_alerts(alert_path)
    metrics = {
        "mode": "file",
        "source_id": alert_path,
        "processed": len(alerts),
        "alerts_emitted": len(alerts),
        "alerts_visible": len(alerts),
        "degraded": False,
    }

with filter_placeholder:
    all_classes = sorted({str(a.get("threat_class", "unknown")) for a in alerts})
    all_severities = ["critical", "high", "medium", "low"]
    selected_classes = st.multiselect("Threat class", all_classes, default=[])
    selected_severities = st.multiselect("Severity", all_severities, default=[])
    confidence_range = st.slider("Confidence range", 0.0, 1.0, (0.0, 1.0), 0.01)
    time_range_mode = st.selectbox(
        "Time range", ["All", "Last 1 minute", "Last 5 minutes", "Custom ISO"], index=0
    )
    custom_start = custom_end = None
    if time_range_mode == "Custom ISO":
        custom_start = st.text_input("Start (ISO timestamp)", "")
        custom_end = st.text_input("End (ISO timestamp)", "")
    search_query = st.text_input("Search flow / class / IP / explanation", "")

start_epoch = end_epoch = None
if time_range_mode in ("Last 1 minute", "Last 5 minutes") and alerts:
    epochs = [e for e in (parse_alert_epoch(a.get("timestamp")) for a in alerts) if e is not None]
    if epochs:
        latest = max(epochs)
        window_seconds = 60 if time_range_mode == "Last 1 minute" else 300
        start_epoch = latest - window_seconds
        end_epoch = latest
elif time_range_mode == "Custom ISO":
    start_epoch = parse_alert_epoch(custom_start) if custom_start else None
    end_epoch = parse_alert_epoch(custom_end) if custom_end else None

filtered_alerts = filter_alerts(
    alerts,
    threat_classes=selected_classes or None,
    severities=selected_severities or None,
    min_confidence=confidence_range[0],
    max_confidence=confidence_range[1],
    start_epoch=start_epoch,
    end_epoch=end_epoch,
    query=search_query or None,
)

# ------------------------------------------------------------------ banners
if live_mode and live_adapter_ready:
    st.info(
        f"Mode: PASSIVE ADAPTER SNAPSHOT (read-only) · Source: `passive-adapter` · Path: `{live_adapter_path}`. "
        "Local passive metadata snapshot only — no active probes, callbacks, or production connections."
    )
elif live_mode:
    pass
elif replay_mode and active_controller is not None:
    st.info(
        f"Mode: REPLAY · Source: `{active_controller.source_id}` · Fixture: `{active_controller.fixture_path}`. "
        "Synthetic simulated traffic — not a live production network."
    )
else:
    st.info(
        f"Mode: ALERT FILE REVIEW · Source: `{metrics.get('source_id', 'file')}`. "
        "Read-only offline review; no live network connection."
    )

st.warning(
    "Read-only boundary: no probes, handshakes, decryption, blocking, quarantine, or mitigation commands. "
    "Confidence values are heuristic detector scores unless explicitly labeled calibrated."
)

# ------------------------------------------------------------------ overview
overview_cols = st.columns(5)
if (replay_mode and active_controller is not None) or (live_mode and live_adapter_ready):
    processed_events = metrics.get("processed_fixture_events", metrics.get("processed", 0))
    overview_cols[0].metric("Processed events", f"{processed_events}/{metrics.get('total_fixture_events', 0)}")
    overview_cols[1].metric("Events/sec", f"{metrics.get('events_per_second', 0.0)}")
    overview_cols[2].metric("Alerts", f"{len(alerts)}")
    overview_cols[3].metric("Visible / filtered", f"{len(filtered_alerts)}/{len(alerts)}")
    overview_cols[4].metric(
        "Lag / pending",
        f"{metrics.get('pending_events', 0)} events · {metrics.get('last_processing_ms', 0.0)} ms",
    )
else:
    overview_cols[0].metric("Records loaded", len(alerts))
    overview_cols[1].metric("Visible after filters", len(filtered_alerts))
    overview_cols[2].metric("High/Critical", sum(1 for a in alerts if a.get("severity") in ("high", "critical")))
    overview_cols[3].metric("Threat classes", len({a.get("threat_class") for a in alerts}))
    overview_cols[4].metric("Mode", "File review")

if metrics.get("degraded"):
    st.error(
        "Degraded input/state indicator active: "
        f"malformed={metrics.get('malformed', 0)}, late_dropped={metrics.get('late_dropped', 0)}, "
        f"dropped_events={metrics.get('dropped_events', 0)}"
    )

if alerts:
    count_cols = st.columns([1, 1])
    class_counts_data = count_by_field(alerts, "threat_class")
    severity_counts_data = severity_counts(alerts)
    with count_cols[0]:
        st.caption("Alerts by threat class")
        st.bar_chart(class_counts_data)
    with count_cols[1]:
        st.caption("Alerts by severity")
        st.bar_chart(severity_counts_data)

# ------------------------------------------------------------------ tabs
tab_timeline, tab_feed, tab_evidence, tab_behavior, tab_benchmark = st.tabs(
    ["Timeline", "Alert feed", "Evidence detail", "Traffic behavior", "Benchmark panel"]
)

with tab_timeline:
    if not filtered_alerts:
        st.info("No alerts match the current filters.")
    else:
        points = timeline_points(filtered_alerts)
        figure = go.Figure()
        for severity in sorted({str(p.get("severity")) for p in points}):
            subset = [p for p in points if str(p.get("severity")) == severity]
            figure.add_trace(go.Scatter(
                x=[p.get("timestamp") for p in subset],
                y=[p.get("threat_class") for p in subset],
                mode="markers",
                name=severity,
                marker={
                    "size": [8 + 10 * float(p.get("confidence") or 0.0) for p in subset],
                    "line": {"width": 1, "color": "#222"},
                },
                text=[
                    f"{p.get('flow_id')} · confidence={p.get('confidence')} · {p.get('detector_id')}"
                    for p in subset
                ],
                hoverinfo="text+x+y",
            ))
        figure.update_layout(
            title="Alert timeline (marker size reflects detector score)",
            xaxis_title="Event timestamp",
            yaxis_title="Threat class",
            height=420,
            legend_title="Severity",
        )
        st.plotly_chart(figure, width="stretch")

with tab_feed:
    if not filtered_alerts:
        st.info("No alerts to display.")
    else:
        feed_records = [
            {
                "timestamp": a.get("timestamp"),
                "threat_class": a.get("threat_class"),
                "severity": a.get("severity"),
                "confidence": a.get("confidence"),
                "flow_id": a.get("flow_id"),
                "src_ip": a.get("src_ip"),
                "dst_ip": a.get("dst_ip"),
                "detector_id": a.get("detector_id"),
                "model_version": a.get("model_version"),
                "deduplication_status": a.get("deduplication_status"),
                "deduplication_key": a.get("deduplication_key"),
            }
            for a in filtered_alerts
        ]
        st.dataframe(feed_records, width="stretch")

with tab_evidence:
    if not filtered_alerts:
        st.info("No alert selected; adjust filters or run replay.")
    else:
        selected_index = st.selectbox(
            "Select alert to inspect",
            range(len(filtered_alerts)),
            format_func=lambda i: (
                f"{filtered_alerts[i].get('timestamp')} · {filtered_alerts[i].get('threat_class')} · "
                f"{filtered_alerts[i].get('flow_id')} · {filtered_alerts[i].get('severity')}"
            ),
        )
        selected_alert = filtered_alerts[selected_index]
        detail_cols = st.columns(4)
        detail_cols[0].metric("Threat class", str(selected_alert.get("threat_class")))
        detail_cols[1].metric("Severity", str(selected_alert.get("severity")))
        detail_cols[2].metric("Confidence", str(selected_alert.get("confidence")))
        detail_cols[3].metric("Schema", str(selected_alert.get("schema_version", "legacy")))
        st.write("**Explanation:**", selected_alert.get("explanation", ""))
        st.write(
            "**Detector / version / source:**",
            f"{selected_alert.get('detector_id', 'n/a')} · "
            f"{selected_alert.get('model_version', 'n/a')} · "
            f"{selected_alert.get('source_id', 'n/a')}",
        )
        st.write(
            "**Window / records:**",
            f"first_seen={selected_alert.get('first_seen')} · last_seen={selected_alert.get('last_seen')}",
        )
        st.write(
            "**Deduplication:**",
            f"{selected_alert.get('deduplication_status', 'n/a')} · "
            f"key={selected_alert.get('deduplication_key', 'n/a')}",
        )
        st.write(
            "**Confidence semantics:**",
            selected_alert.get("confidence_semantics", "unspecified (treat as heuristic)"),
        )
        missing_fields = selected_alert.get("missing_fields") or []
        st.write("**Missing fields:**", ", ".join(missing_fields) if missing_fields else "none reported")
        st.subheader("Evidence features")
        st.json(selected_alert.get("evidence_features", {}))

        with st.expander("Optional analyst copilot (advisory only, never detection)"):
            st.caption(
                "Input is restricted to structured alert fields; payload/secret keys are stripped. "
                "The core detector decision is never changed."
            )
            opt_in_external = st.checkbox(
                "Explicitly opt in to external LLM API (requires OPENAI_API_KEY)",
                value=False,
                help="Disabled by default. If unchecked, a deterministic local summary is shown.",
            )
            if st.button("Summarize selected alert"):
                api_key = os.environ.get("OPENAI_API_KEY") if opt_in_external else None
                config = CopilotConfig(enabled=bool(opt_in_external and api_key), api_key=api_key)
                summary = summarize_alert(selected_alert, config)
                st.write("**Mode:**", summary.get("mode"))
                st.write("**Summary:**", summary.get("summary"))
                st.write("**Evidence citations:**", summary.get("evidence_citations"))
                st.write("**Investigation questions:**", summary.get("investigation_questions"))
                st.write("**Uncertainty:**", summary.get("uncertainty"))
                if summary.get("fallback_reason"):
                    st.caption(summary["fallback_reason"])

with tab_behavior:
    if not history:
        st.info(
            "Traffic behavior views populate during in-session replay of the synthetic fixture. "
            "Alert-file review mode does not have raw event history."
        )
    else:
        top_left, top_right = st.columns(2)
        with top_left:
            series = rate_series(history, bucket_seconds=5.0)
            rate_figure = go.Figure(go.Scatter(
                x=[p["timestamp"] for p in series],
                y=[p["events_per_second"] for p in series],
                mode="lines+markers",
                name="events/sec",
            ))
            rate_figure.update_layout(title="Event rate trend (5s buckets)", height=300,
                                      xaxis_title="Bucket", yaxis_title="events/sec")
            st.plotly_chart(rate_figure, width="stretch")
        with top_right:
            byte_points = directional_bytes_points(history)
            byte_figure = go.Figure()
            byte_figure.add_trace(go.Scatter(
                x=[p["flow_id"] for p in byte_points],
                y=[p["bytes_out"] for p in byte_points],
                mode="lines+markers", name="bytes_out",
            ))
            byte_figure.add_trace(go.Scatter(
                x=[p["flow_id"] for p in byte_points],
                y=[p["bytes_in"] for p in byte_points],
                mode="lines+markers", name="bytes_in",
            ))
            byte_figure.update_layout(title="Directional bytes per event", height=300,
                                      xaxis_title="flow", yaxis_title="bytes")
            st.plotly_chart(byte_figure, width="stretch")

        dns_data = dns_points(history)
        fanout_data = fanout_points(history)
        beacon_data = beacon_points(history)
        bottom_left, bottom_right = st.columns(2)
        with bottom_left:
            if dns_data:
                dns_figure = go.Figure()
                dns_figure.add_trace(go.Scatter(
                    x=[p["flow_id"] for p in dns_data],
                    y=[p["query_length"] for p in dns_data],
                    mode="markers+lines", name="query length",
                ))
                dns_figure.add_trace(go.Scatter(
                    x=[p["flow_id"] for p in dns_data],
                    y=[p["query_entropy"] for p in dns_data],
                    mode="markers+lines", name="character entropy",
                    yaxis="y2",
                ))
                dns_figure.update_layout(
                    title="DNS query length / entropy", height=300,
                    xaxis_title="flow", yaxis=dict(title="length"),
                    yaxis2=dict(title="entropy", overlaying="y", side="right"),
                )
                st.plotly_chart(dns_figure, width="stretch")
            else:
                st.info("No DNS metadata events in replay history yet.")
        with bottom_right:
            scan_figure = go.Figure()
            scan_figure.add_trace(go.Scatter(
                x=list(range(len(fanout_data))),
                y=[p["unique_hosts"] for p in fanout_data],
                mode="lines", name="unique hosts",
            ))
            scan_figure.add_trace(go.Scatter(
                x=list(range(len(fanout_data))),
                y=[p["unique_ports"] for p in fanout_data],
                mode="lines", name="unique ports",
            ))
            scan_figure.update_layout(title="Scan fan-out window features", height=300,
                                      xaxis_title="event index", yaxis_title="count")
            st.plotly_chart(scan_figure, width="stretch")

        if beacon_data:
            beacon_figure = go.Figure()
            beacon_figure.add_trace(go.Scatter(
                x=[p["timestamp"] for p in beacon_data],
                y=[p["interarrival_mean_s"] for p in beacon_data],
                mode="markers", name="mean inter-arrival (s)",
            ))
            beacon_figure.add_trace(go.Scatter(
                x=[p["timestamp"] for p in beacon_data],
                y=[p["interarrival_cv"] for p in beacon_data],
                mode="markers", name="CV",
                yaxis="y2",
            ))
            beacon_figure.update_layout(
                title="Beacon interval summaries", height=300,
                xaxis_title="timestamp", yaxis=dict(title="mean gap (s)"),
                yaxis2=dict(title="CV", overlaying="y", side="right"),
            )
            st.plotly_chart(beacon_figure, width="stretch")
        else:
            st.info("No repeated source-destination intervals captured yet.")

with tab_benchmark:
    st.caption(
        "Benchmark runs are local replay measurements on this machine and fixture only; "
        "never production throughput claims."
    )
    st.code("python scripts/benchmark.py --input data/demo_flows.jsonl", language="bash")
    if st.button("Run local benchmark on current fixture"):
        if replay_mode and active_controller is not None:
            benchmark_path = active_controller.fixture_path
        else:
            benchmark_path = Path(fixture_path_input)
        try:
            st.session_state.benchmark_report = run_benchmark(benchmark_path)
        except Exception as exc:  # noqa: BLE001 - surface benchmark errors in dashboard
            st.error(f"Benchmark could not run: {exc}")
    report = st.session_state.benchmark_report
    if report:
        bench_cols = st.columns(4)
        bench_cols[0].metric("Events/sec", f"{report.get('events_per_second')}")
        bench_cols[1].metric("p95 latency (ms)", f"{report.get('event_processing_latency_ms_p95')}")
        bench_cols[2].metric("Represented Mbps", str(report.get("represented_mbps")))
        bench_cols[3].metric("Peak memory (KB)", f"{report.get('peak_memory_kb')}")
        st.json(report)
    else:
        st.info("No benchmark run yet in this session.")

st.divider()
st.caption(
    "DiodeGuard hackathon prototype · passive metadata only · "
    f"passive_only={SAFETY['passive_only']} no_decryption={SAFETY['no_decryption']} "
    f"no_active_probing={SAFETY['no_active_probing']} · "
    "Synthetic replay is not a validated measure of field accuracy."
)

if replay_mode and active_controller is not None and st.session_state.running and not active_controller.finished:
    time.sleep(tick_delay)
    st.rerun()
