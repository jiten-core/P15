from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import time

import plotly.graph_objects as go
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.adapters import create_adapter, detect_adapter_format
from diodeguard.alerts import load_alerts
from diodeguard.benchmark import run_benchmark
from diodeguard.copilot import CopilotConfig, summarize_alert
from diodeguard.models.bundle import ModelBundle
from diodeguard.models.export import export_feature_records
from diodeguard.models.simulation import run_ml_simulation, score_bundle_records
from diodeguard.safety import safety_summary
from diodeguard.schema import THREAT_CLASSES
from dashboard.theme import (
    CSS as THEME_CSS,
    FONT_STACK,
    LIGHT_CSS,
    LIGHT_SEVERITY_COLORS,
    PLOT_TOKENS,
    SEVERITY_COLORS as DARK_SEVERITY_COLORS,
    esc,
    icon,
)
from dashboard.logic import (
    ReplayController,
    beacon_points,
    class_counts,
    count_by_field,
    directional_bytes_points,
    dns_points,
    entity_summary,
    fanout_points,
    filter_alerts,
    format_display_name,
    matches_display_filter,
    parse_alert_epoch,
    passive_file_signature,
    rate_series,
    severity_counts,
    stage_uploaded_capture,
    timeline_points,
    top_destinations,
)

st.set_page_config(
    page_title="DiodeGuard | Passive Threat Monitor",
    page_icon=":material/shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)

SAFETY = safety_summary()
DEMO_PATH = ROOT / "data" / "demo_flows.jsonl"
SOURCE_OPTIONS = [
    "Demo replay (synthetic fixture)",
    "Local capture / export",
    "Upload Wireshark capture",
    "Passive adapter snapshot",
    "Review alerts JSONL",
]
SRC_DEMO, SRC_LOCAL, SRC_UPLOAD, SRC_PASSIVE, SRC_ALERTS = SOURCE_OPTIONS
THREAT_ORDER = list(THREAT_CLASSES)
SEVERITY_ORDER = ["critical", "high", "medium", "low"]
# Severity is the only hue-coded dimension; marker shape repeats the encoding
# so the timeline stays readable without relying on colour alone.
SEVERITY_SYMBOLS = {
    "critical": "diamond",
    "high": "triangle-up",
    "medium": "circle",
    "low": "square",
    "unknown": "x",
}
# Colour language (see dashboard/theme.py): neutrals for structure, monochrome
# for interactive emphasis. Hue is reserved for severity and status dots only;
# threat classes are monochrome so labels, not rainbow hues, carry meaning.
# The sidebar light-mode toggle flips every token below on the same rerun:
# session_state already holds the new value before this script re-executes.
LIGHT_MODE = bool(st.session_state.get("dg_light_mode", False))
_PLOT = PLOT_TOKENS["light" if LIGHT_MODE else "dark"]
SEVERITY_COLORS = LIGHT_SEVERITY_COLORS if LIGHT_MODE else DARK_SEVERITY_COLORS
PLOT_ACCENT = _PLOT["accent"]
PLOT_NEUTRAL = _PLOT["neutral"]
PLOT_ACCENT_FILL = _PLOT["accent_fill"]
PLOT_TEXT = _PLOT["text"]
PLOT_FAINT = _PLOT["faint"]
PLOT_TITLE = _PLOT["title"]
PLOT_SURFACE = _PLOT["surface"]
PLOT_BORDER = _PLOT["border"]
PLOT_HOVER_BG = _PLOT["hover_bg"]
PLOT_HOVER_TEXT = _PLOT["hover_text"]
PLOT_GRID = _PLOT["grid"]
PLOT_AXIS_LINE = _PLOT["axis_line"]
CLASS_COLORS = {threat_class: _PLOT["class_color"] for threat_class in THREAT_ORDER}
CLASS_COLORS["benign"] = _PLOT["class_benign"]
MODE_META = {
    "replay": ("Replay · read-only", "neutral", "play"),
    "passive": ("Passive snapshot", "neutral", "radio"),
    "passive_disabled": ("Config required", "warn", "alert-triangle"),
    "passive_error": ("Input error", "danger", "alert-circle"),
    "file": ("Alert file review", "neutral", "file-text"),
    "empty": ("Waiting for input", "", "clock"),
}

st.markdown(THEME_CSS, unsafe_allow_html=True)
if LIGHT_MODE:
    st.markdown(LIGHT_CSS, unsafe_allow_html=True)


# ------------------------------------------------------------------ helpers
def badge_html(value: object) -> str:
    text = str(value or "unknown").lower()
    key = text if text in SEVERITY_COLORS else "unknown"
    return f'<span class="dg-badge sev-{key}">{esc(text)}</span>'


def style_figure(figure: go.Figure, *, height: int = 300) -> go.Figure:
    figure.update_layout(
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={
            "family": FONT_STACK,
            "color": PLOT_TEXT,
            "size": 11,
        },
        margin={"l": 8, "r": 8, "t": 14, "b": 8},
        legend={"bgcolor": "rgba(0,0,0,0)", "font": {"color": PLOT_TEXT}},
        title={"font": {"size": 13, "color": PLOT_TITLE}, "x": 0, "xanchor": "left"},
        hoverlabel={
            "bgcolor": PLOT_HOVER_BG,
            "bordercolor": PLOT_BORDER,
            "font": {"color": PLOT_HOVER_TEXT, "family": FONT_STACK},
        },
        colorway=[PLOT_ACCENT, PLOT_NEUTRAL],
        uirevision="diodeguard",
    )
    figure.update_xaxes(
        gridcolor=PLOT_GRID,
        linecolor=PLOT_AXIS_LINE,
        zeroline=False,
        tickfont={"color": PLOT_FAINT},
        title_font={"color": PLOT_TEXT, "size": 11},
    )
    figure.update_yaxes(
        gridcolor=PLOT_GRID,
        linecolor=PLOT_AXIS_LINE,
        zeroline=False,
        tickfont={"color": PLOT_FAINT},
        title_font={"color": PLOT_TEXT, "size": 11},
    )
    return figure


def show_figure(figure: go.Figure) -> None:
    st.plotly_chart(
        figure,
        width="stretch",
        config={"displayModeBar": False, "responsive": True},
    )


def panel(key: str):
    return st.container(border=True, key=f"dgpanel_{key}")


def panel_header(icon_name: str, title: str, sub: str = "") -> None:
    sub_html = f'<div class="dg-panel-sub">{esc(sub)}</div>' if sub else ""
    st.markdown(
        f'<div class="dg-panel-head">{icon(icon_name, 16)}'
        f'<span class="dg-panel-title">{esc(title)}</span></div>{sub_html}',
        unsafe_allow_html=True,
    )


def render_json_block(data: object) -> None:
    """Render JSON in a single neutral colour (no syntax-highlight hues)."""
    st.code(json.dumps(data, indent=2, sort_keys=True, default=str), language=None)


def confidence_cell(value: object) -> str:
    """Monochrome confidence meter for table cells."""
    try:
        pct = max(0.0, min(1.0, float(value)))
    except (TypeError, ValueError):
        return esc(value if value not in (None, "") else "—")
    return (
        '<span class="dg-meter"><span class="dg-meter-track">'
        f'<span class="dg-meter-fill" style="width:{pct * 100:.0f}%"></span></span>'
        f'<span class="dg-meter-val">{pct:.2f}</span></span>'
    )


def render_table(
    columns: list[dict[str, object]],
    rows: list[dict[str, object]],
    *,
    max_height: int = 320,
    empty_text: str = "No records to display.",
) -> None:
    """Render a read-only token-based table (flips with light/dark themes).

    Each column is ``{"key", "label"}`` with optional ``align`` ("num"),
    ``cls`` (extra td class such as "mono", "wrap", "strong") and ``render``
    (callable returning trusted HTML built from escaped values).
    """
    header_cells = []
    for column in columns:
        align = ' class="num"' if column.get("align") == "num" else ""
        header_cells.append(f'<th{align}>{esc(column.get("label", ""))}</th>')
    body_rows = []
    for row in rows:
        cells = []
        for column in columns:
            value = row.get(str(column["key"]))
            renderer = column.get("render")
            if callable(renderer):
                html_value = renderer(value, row)
            else:
                html_value = esc(value if value not in (None, "") else "—")
            classes = []
            if column.get("align") == "num":
                classes.append("num")
            if column.get("cls"):
                classes.append(str(column["cls"]))
            cls_attr = f' class="{" ".join(classes)}"' if classes else ""
            cells.append(f"<td{cls_attr}>{html_value}</td>")
        body_rows.append(f"<tr>{''.join(cells)}</tr>")
    if not body_rows:
        body_rows.append(
            f'<tr><td class="dg-table-empty" colspan="{max(len(columns), 1)}">'
            f"{esc(empty_text)}</td></tr>"
        )
    st.markdown(
        f'<div class="dg-table-wrap" style="max-height:{int(max_height)}px">'
        f'<table class="dg-table"><thead><tr>{"".join(header_cells)}</tr></thead>'
        f'<tbody>{"".join(body_rows)}</tbody></table></div>',
        unsafe_allow_html=True,
    )


def render_kpi_grid(items: list[dict[str, object]]) -> None:
    cards = []
    for item in items:
        suffix = f'<small>{esc(item["suffix"])}</small>' if item.get("suffix") else ""
        tone = str(item.get("tone") or "")
        # Hue lives only in the dot; the sub-label text stays neutral.
        tone_cls = f'<span class="dg-dot {tone}"></span>' if tone in ("warn", "danger") else ""
        cards.append(
            '<div class="dg-kpi">'
            f'<div class="dg-kpi-head">{icon(str(item.get("icon", "dot")), 14)}'
            f'<span class="dg-kpi-label">{esc(item.get("label", ""))}</span></div>'
            f'<div class="dg-kpi-value">{esc(item.get("value", "—"))}{suffix}</div>'
            f'<div class="dg-kpi-sub">{tone_cls}{esc(item.get("sub", ""))}</div>'
            "</div>"
        )
    cols_cls = " cols-6" if len(items) == 6 else ""
    st.markdown(
        f'<div class="dg-kpi-grid{cols_cls}">{"".join(cards)}</div>',
        unsafe_allow_html=True,
    )


def render_banner(kind: str, icon_name: str, body_html: str) -> None:
    st.markdown(
        f'<div class="dg-banner {kind}">{icon(icon_name, 16)}<div>{body_html}</div></div>',
        unsafe_allow_html=True,
    )


def render_empty(icon_name: str, title: str, body_html: str) -> None:
    st.markdown(
        f'<div class="dg-empty">{icon(icon_name, 24)}'
        f"<strong>{esc(title)}</strong><span>{body_html}</span></div>",
        unsafe_allow_html=True,
    )


def render_source_banner(
    kind: str,
    icon_name: str,
    title: str,
    detail_html: str,
    meta: list[tuple[str, object]],
) -> None:
    tags = "".join(
        f'<span class="dg-meta-tag">{esc(k)} <b>{esc(v)}</b></span>'
        for k, v in meta
        if v not in (None, "")
    )
    meta_html = f'<div class="dg-source-meta">{tags}</div>' if tags else ""
    st.markdown(
        f'<div class="dg-sourcebar {kind}"><div class="dg-source-icon">{icon(icon_name, 17)}</div>'
        f'<div class="dg-source-copy"><div class="dg-source-title">{esc(title)}</div>'
        f'<div class="dg-source-detail">{detail_html}</div>{meta_html}</div></div>',
        unsafe_allow_html=True,
    )


def side_section(icon_name: str, label: str) -> None:
    st.markdown(
        f'<div class="dg-side-section">{icon(icon_name, 13)}{esc(label)}</div>',
        unsafe_allow_html=True,
    )


def legend_top(figure: go.Figure) -> None:
    figure.update_layout(
        legend={"orientation": "h", "yanchor": "bottom", "y": 1.02, "x": 0},
        margin={"t": 30},
    )


for key, default in {
    "controller": None,
    "controller_signature": None,
    "running": False,
    "benchmark_report": None,
    "ml_report": None,
    "disk_bundle": None,
    "disk_bundle_scoring": None,
    "copilot_result": None,
    "live_controller": None,
    "live_signature": None,
    "upload_stage_cache": None,
}.items():
    if key not in st.session_state:
        st.session_state[key] = default

speed = 5
tick_delay = 0.25
upload_info: dict | None = None


# ------------------------------------------------------------------ sidebar: source
with st.sidebar:
    brand_cols = st.columns([3.4, 1])
    with brand_cols[0]:
        st.markdown(
            f'<div class="dg-side-brand"><span class="dg-side-brand-mark">{icon("shield-check", 17)}</span>'
            '<div><div class="dg-side-brand-name">DiodeGuard</div>'
            '<div class="dg-side-brand-sub">Passive Console</div></div></div>',
            unsafe_allow_html=True,
        )
    with brand_cols[1]:
        if st.button(
            "",
            icon=":material/dark_mode:" if LIGHT_MODE else ":material/light_mode:",
            key="btn_theme_toggle",
            help=(
                "Dark mode (click for light)" if LIGHT_MODE
                else "Light mode (click for dark)"
            ),
            width="stretch",
        ):
            st.session_state["dg_light_mode"] = not LIGHT_MODE
            st.rerun()
    if st.button(
        "Load wire-network demo",
        icon=":material/play_arrow:",
        key="btn_wire_demo",
        width="stretch",
        help=(
            "Plug-and-play demo: sets the source to data/wire_demo.pcap "
            "(wire-format PCAP: DNS/TLS/QUIC/SYN-flood/beacon packets) and "
            "runs the replay to completion. Open the same file in Wireshark "
            "to cross-check the packets."
        ),
    ):
        st.session_state["source_choice"] = SRC_LOCAL
        st.session_state["local_path_input"] = "data/wire_demo.pcap"
        st.session_state["local_format"] = "auto"
        st.session_state["source_label_local"] = "wire-demo"
        st.session_state["dg_demo_finish"] = True
        st.rerun()
    source_choice = st.radio(
        "Input source",
        SOURCE_OPTIONS,
        index=0,
        key="source_choice",
        help=(
            "All inputs are passive local files. No probes, handshakes, "
            "decryption, blocking, or outbound connections are made."
        ),
    )

    fixture_path_str: str | None = None
    replay_source_label = "synthetic-replay"
    replay_input_format = "auto"
    replay_requested = False
    local_detected: str | None = None
    alert_path_input = "alerts.jsonl"
    passive_configured: str | None = None
    passive_missing = False

    if source_choice == SRC_DEMO:
        replay_requested = True
        fixture_path_str = str(DEMO_PATH)
        replay_source_label = "synthetic-replay"
        st.caption(
            "Bundled 64-event simulated stream covering all six threat classes. "
            "Format: normalized JSONL. For real traffic, use Local capture / export "
            "or Upload Wireshark capture."
        )
    elif source_choice == SRC_LOCAL:
        replay_requested = True
        st.session_state.setdefault("local_path_input", "data/demo_flows.jsonl")
        path_text = st.text_input(
            "Local passive file path",
            key="local_path_input",
            help=(
                "Path to a local JSONL, PCAP, pcapng, Zeek, NetFlow, IPFIX, "
                "or sFlow file. Read-only; never modified."
            ),
        )
        fcols = st.columns([1.2, 1])
        format_options = ["auto", "jsonl", "pcap", "zeek", "netflow", "ipfix", "sflow"]
        with fcols[0]:
            replay_input_format = st.selectbox(
                "Input format",
                format_options,
                index=0,
                format_func=lambda value: (
                    "Auto-detect" if value == "auto" else format_display_name(value)
                ),
                key="local_format",
            )
        with fcols[1]:
            replay_source_label = st.text_input(
                "Source label", value="local-capture", key="source_label_local"
            )
        if path_text.strip():
            candidate = Path(path_text.strip()).expanduser()
            fixture_path_str = str(candidate)
            if candidate.exists():
                try:
                    local_detected = (
                        detect_adapter_format(candidate)
                        if replay_input_format == "auto"
                        else replay_input_format
                    )
                    st.caption(
                        f"Detected: {format_display_name(local_detected)} · "
                        f"{candidate.stat().st_size:,} bytes"
                    )
                except OSError as exc:
                    render_banner("warn", "alert-triangle", f"Could not inspect local file: {esc(exc)}")
            else:
                render_banner("warn", "alert-triangle", f"File not found: <code>{esc(path_text.strip())}</code>")
        else:
            render_banner("", "info", "Enter a local file path to load it.")
        st.caption(
            "Supported: `.pcapng` / `.pcap` / `.cap` (Wireshark), `.jsonl`, "
            "`.zeek` / Zeek logs, `.nf` / NetFlow, `.ipfix`, `.sflow`."
        )
    elif source_choice == SRC_UPLOAD:
        replay_requested = True
        uploaded = st.file_uploader(
            "Upload a Wireshark capture (.pcap / .pcapng / .cap)",
            type=["pcap", "pcapng", "cap"],
            key="wireshark_upload",
            help=(
                "The file is staged as a local temp copy for read-only metadata replay. "
                "Payload bytes are discarded; nothing leaves this machine."
            ),
        )
        replay_source_label = "wireshark-upload"
        if uploaded is not None:
            file_id = getattr(uploaded, "file_id", None)
            if file_id is None:
                value = uploaded.getvalue()
                signature_value = hashlib.sha256(value).hexdigest()
            else:
                value = None
                signature_value = str(file_id)
            upload_sig = (
                str(getattr(uploaded, "name", "")),
                int(getattr(uploaded, "size", 0) or 0),
                signature_value,
            )
            cached = st.session_state.get("upload_stage_cache")
            if not cached or cached.get("sig") != upload_sig:
                try:
                    raw = value if value is not None else uploaded.getvalue()
                    info = stage_uploaded_capture(raw, uploaded.name)
                    info["sig"] = upload_sig
                    st.session_state.upload_stage_cache = info
                    cached = info
                except ValueError as exc:
                    render_banner("danger", "alert-circle", esc(str(exc)))
                    cached = None
            if cached:
                upload_info = cached
                fixture_path_str = cached["path"]
                try:
                    local_detected = detect_adapter_format(Path(fixture_path_str))
                except OSError:
                    local_detected = "pcap"
                st.caption(
                    f"Staged {cached['filename']} · {cached['size_bytes']:,} bytes · "
                    f"format {format_display_name(local_detected)}"
                )
                st.caption(
                    f"Temp copy: `{cached['path']}` · SHA-256 `{cached['sha256'][:16]}...`"
                )
        else:
            st.caption(
                "Drop a Wireshark capture here to replay passive flow, DNS and "
                "TLS ClientHello metadata without decrypting payload."
            )
    elif source_choice == SRC_PASSIVE:
        passive_configured = os.environ.get("DIODEGUARD_PASSIVE_ADAPTER")
        if passive_configured and Path(passive_configured).exists():
            replay_source_label = st.text_input(
                "Passive source label", value="passive-adapter", key="passive_source_label"
            )
            st.caption(
                f"Configured read-only local input: `{passive_configured}`. "
                "Auto-detects JSONL, PCAP/pcapng, Zeek, NetFlow, IPFIX, or sFlow."
            )
        elif passive_configured:
            passive_missing = True
            render_banner(
                "danger", "alert-circle",
                f"Configured passive adapter path does not exist: <code>{esc(passive_configured)}</code>",
            )
        else:
            render_banner(
                "", "info",
                "Passive adapter mode is disabled until the local passive input is configured.",
            )
            st.caption(
                "Set `DIODEGUARD_PASSIVE_ADAPTER` to any supported passive local file "
                "(for example a pcapng capture or Zeek log), then refresh the page."
            )
            st.code(
                '$env:DIODEGUARD_PASSIVE_ADAPTER = "C:\\captures\\mirror.pcapng"',
                language=None,
            )
            st.caption(
                "No sockets are opened by the dashboard; capture is produced by your "
                "existing passive mirror or export tooling."
            )
    else:  # alert review
        alert_path_input = st.text_input(
            "Alert JSONL path", value="alerts.jsonl", key="alert_path_input"
        )
        st.caption("Read-only offline alert review. No live network connection.")

    # Replay controls for local/demo/upload sources.
    controller: ReplayController | None = None
    if replay_requested and fixture_path_str:
        try:
            resolved_path = str(Path(fixture_path_str).resolve())
        except OSError:
            resolved_path = fixture_path_str
        signature = (resolved_path, replay_input_format, replay_source_label, 5000)
        if (
            st.session_state.get("controller") is None
            or st.session_state.get("controller_signature") != signature
        ):
            st.session_state.controller = ReplayController(
                fixture_path_str,
                source_id=replay_source_label,
                input_format=replay_input_format,
                max_events=5000,
            )
            st.session_state.controller_signature = signature
            st.session_state.running = False
            st.session_state.benchmark_report = None
            st.session_state.ml_report = None
            st.session_state.copilot_result = None
        controller = st.session_state.controller
        if st.session_state.pop("dg_demo_finish", False) and not controller.finished:
            controller.step(controller.total_events - controller.index)

        st.divider()
        side_section("play", "Replay controls")
        total_events = controller.total_events
        progress_value = controller.index / total_events if total_events else 0.0
        st.progress(
            progress_value,
            text=f"{controller.index}/{total_events} events processed",
        )
        if controller.fixture_error:
            render_banner("danger", "alert-circle", esc(controller.fixture_error))
        elif total_events == 0:
            render_banner("warn", "alert-triangle", "No replayable events were parsed from this input.")

        if st.button(
            "Start / Resume",
            type="primary" if not st.session_state.running else "secondary",
            icon=":material/play_arrow:",
            disabled=(
                st.session_state.running
                or controller.finished
                or bool(controller.fixture_error)
                or total_events == 0
            ),
            key="btn_start",
            width="stretch",
        ):
            st.session_state.running = True
        btn_cols = st.columns(2)
        if btn_cols[0].button(
            "Pause",
            icon=":material/pause:",
            disabled=not st.session_state.running,
            key="btn_pause",
            width="stretch",
        ):
            st.session_state.running = False
        if btn_cols[1].button(
            "Reset",
            icon=":material/restart_alt:",
            key="btn_reset",
            width="stretch",
        ):
            controller.reset()
            st.session_state.running = False
            st.session_state.benchmark_report = None
            st.session_state.ml_report = None
            st.session_state.copilot_result = None
            st.rerun()

        step_cols = st.columns(2)
        if step_cols[0].button(
            "Step 1 event",
            icon=":material/skip_next:",
            disabled=controller.finished or bool(controller.fixture_error) or total_events == 0,
            key="btn_step",
            width="stretch",
        ):
            st.session_state.running = False
            controller.step(1)
            st.rerun()
        if step_cols[1].button(
            "Finish replay",
            icon=":material/fast_forward:",
            disabled=controller.finished or bool(controller.fixture_error) or total_events == 0,
            key="btn_finish",
            width="stretch",
        ):
            st.session_state.running = False
            controller.step(controller.total_events - controller.index)
            st.rerun()

        ctrl_cols = st.columns(2)
        with ctrl_cols[0]:
            speed = st.selectbox(
                "Events / tick", [1, 2, 5, 20], index=2, key="replay_speed"
            )
        with ctrl_cols[1]:
            tick_delay = st.slider(
                "Tick (s)", 0.05, 1.0, 0.25, 0.05, key="replay_tick"
            )
        status_text = (
            "running" if st.session_state.running
            else "replay complete" if controller.finished and total_events
            else "paused"
        )
        st.caption(f"Replay status: {status_text} · cap 5,000 events in dashboard")

    elif source_choice == SRC_PASSIVE and passive_configured and not passive_missing:
        st.divider()
        side_section("radio", "Passive snapshot")
        live_path = Path(passive_configured)
        live_signature = passive_file_signature(live_path, replay_source_label)
        refresh_live = st.button(
            "Refresh passive snapshot",
            icon=":material/refresh:",
            key="btn_refresh_live",
            width="stretch",
        )
        st.toggle(
            "Auto-refresh when the file changes",
            key="passive_auto_refresh",
            help=(
                "For diode-fed enclaves: poll the local passive file every few "
                "seconds and rebuild the snapshot automatically when its size "
                "or mtime changes. Read-only polling of a local file; no "
                "sockets are opened."
            ),
        )
        if st.session_state.get("passive_auto_refresh"):
            st.selectbox(
                "Poll interval (s)", [2, 5, 10], index=1, key="passive_refresh_seconds"
            )
        if (
            refresh_live
            or st.session_state.get("live_controller") is None
            or st.session_state.get("live_signature") != live_signature
        ):
            live_controller = ReplayController(
                live_path,
                source_id=replay_source_label,
                input_format="auto",
                max_events=5000,
            )
            if not live_controller.fixture_error:
                live_controller.step(live_controller.total_events)
            st.session_state.live_controller = live_controller
            st.session_state.live_signature = live_signature
            st.session_state.benchmark_report = None
            st.session_state.ml_report = None
            st.session_state.copilot_result = None
        live_controller = st.session_state.get("live_controller")
        if live_controller is not None:
            if live_controller.fixture_error:
                render_banner("danger", "alert-circle", esc(live_controller.fixture_error))
            else:
                st.caption(
                    f"Snapshot: {live_controller.total_events:,} events · "
                    f"{len(live_controller.alerts):,} alerts · read-only"
                )


# ------------------------------------------------------------------ data load
alerts: list[dict] = []
metrics: dict = {"mode": "file", "source_id": "alert-file"}
history: list[dict] = []
active_controller: ReplayController | None = None
ui_mode = "empty"

if source_choice in (SRC_DEMO, SRC_LOCAL, SRC_UPLOAD):
    if controller is not None:
        active_controller = controller
        ui_mode = "replay"
        if (
            st.session_state.running
            and not controller.finished
            and not controller.fixture_error
        ):
            controller.step(speed)
            if controller.finished:
                st.session_state.running = False
        alerts = controller.alerts
        metrics = controller.metrics()
        history = list(controller.history)
elif source_choice == SRC_PASSIVE:
    live_controller = st.session_state.get("live_controller")
    if live_controller is not None:
        active_controller = live_controller
        ui_mode = "passive"
        alerts = live_controller.alerts
        metrics = live_controller.metrics()
        metrics["mode"] = "passive-adapter-snapshot"
        metrics["source_id"] = live_controller.source_id
        history = list(live_controller.history)
    elif passive_missing or passive_configured:
        ui_mode = "passive_error"
    else:
        ui_mode = "passive_disabled"
elif source_choice == SRC_ALERTS:
    ui_mode = "file"
    alerts = load_alerts(alert_path_input)
    metrics = {
        "mode": "file",
        "source_id": alert_path_input,
        "processed": len(alerts),
        "alerts_emitted": len(alerts),
        "alerts_visible": len(alerts),
        "degraded": False,
    }

# ------------------------------------------------------------------ sidebar: filters
with st.sidebar:
    st.divider()
    side_section("filter", "Alert filters")
    all_classes = sorted({str(a.get("threat_class", "unknown")) for a in alerts})
    selected_classes = st.multiselect(
        "Threat class", all_classes, default=[], key="filter_classes"
    )
    selected_severities = st.multiselect(
        "Severity", SEVERITY_ORDER, default=[], key="filter_severities"
    )
    confidence_range = st.slider(
        "Confidence range", 0.0, 1.0, (0.0, 1.0), 0.01, key="filter_confidence"
    )
    time_range_mode = st.selectbox(
        "Time range",
        ["All", "Last 1 minute", "Last 5 minutes", "Custom ISO"],
        index=0,
        key="filter_time",
    )
    custom_start = custom_end = None
    if time_range_mode == "Custom ISO":
        custom_start = st.text_input("Start (ISO timestamp)", "", key="filter_start")
        custom_end = st.text_input("End (ISO timestamp)", "", key="filter_end")
    search_query = st.text_input(
        "Search flow / class / IP / explanation", "", key="filter_search"
    )
    if st.button(
        "Clear filters",
        icon=":material/filter_alt:",
        key="btn_clear_filters",
        width="stretch",
    ):
        for filter_key in (
            "filter_classes",
            "filter_severities",
            "filter_confidence",
            "filter_time",
            "filter_start",
            "filter_end",
            "filter_search",
        ):
            st.session_state.pop(filter_key, None)
        st.rerun()

    st.divider()
    st.markdown(
        f'<div class="dg-side-note">{icon("lock", 15)}<div><strong>Read-only boundary</strong>'
        "No probes, handshakes, decryption, blocking, or return channel.</div></div>",
        unsafe_allow_html=True,
    )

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

class_count_map = class_counts(alerts)
severity_count_map = severity_counts(alerts)
high_critical = sum(
    1 for a in alerts if str(a.get("severity", "")).lower() in ("high", "critical")
)


# ------------------------------------------------------------------ app bar + source banner
mode_label, mode_tone, mode_icon = MODE_META.get(ui_mode, MODE_META["empty"])
mode_dot_cls = f"dg-mode-dot {mode_tone}".strip()
if ui_mode == "replay" and st.session_state.running:
    mode_dot_cls += " live"
st.markdown(
    '<div class="dg-appbar">'
    '<div class="dg-brand-text">'
    f'<span class="dg-brand-icon">{icon("shield", 18)}</span>'
    '<span class="dg-brand-name">DiodeGuard</span>'
    '<span class="dg-brand-sep">/</span>'
    '<span class="dg-brand-sub">Passive Threat Monitor</span>'
    "</div>"
    '<div class="dg-appbar-right">'
    f'<span class="dg-mode"><span class="{mode_dot_cls}"></span>'
    f'{icon(mode_icon, 14)}{esc(mode_label)}</span>'
    f'<span class="dg-status-item">{icon("lock", 13)}Passive only</span>'
    f'<span class="dg-status-item">{icon("eye-off", 13)}No decryption</span>'
    f'<span class="dg-status-item">{icon("info", 13)}Heuristic scores</span>'
    "</div></div>",
    unsafe_allow_html=True,
)

fmt_name = (
    format_display_name(active_controller.adapter_format)
    if active_controller is not None
    else None
)

if ui_mode in ("replay", "passive") and active_controller is not None:
    if ui_mode == "passive":
        render_source_banner(
            "",
            "radio",
            "Passive adapter snapshot",
            "Read-only snapshot from the configured local passive file. The dashboard opens no "
            "capture socket; refresh after the exporter writes new data.",
            [
                ("Format", fmt_name),
                ("Source", active_controller.source_id),
                ("Events", f"{active_controller.total_events:,}"),
                ("Alerts", f"{len(alerts):,}"),
            ],
        )
    elif source_choice == SRC_DEMO:
        render_source_banner(
            "",
            "activity",
            "Simulated fixture replay",
            "Synthetic traffic covering all six threat classes, not a live production network.",
            [
                ("Format", fmt_name),
                ("Source", active_controller.source_id),
                ("Events", f"{active_controller.total_events:,}"),
                ("Alerts", f"{len(alerts):,}"),
            ],
        )
    elif source_choice == SRC_UPLOAD and upload_info:
        render_source_banner(
            "",
            "upload",
            "Wireshark capture replay",
            "Uploaded capture staged as a read-only local temp copy. Packet and flow headers, "
            "DNS question metadata, and TLS ClientHello metadata only; payload bytes are never "
            "stored or decrypted.",
            [
                ("Format", fmt_name),
                ("File", upload_info["filename"]),
                ("Size", f"{upload_info['size_bytes']:,} B"),
                ("SHA-256", f"{upload_info['sha256'][:12]}..."),
            ],
        )
    else:
        render_source_banner(
            "",
            "file-text",
            "Local passive input replay",
            f"Read-only local file replay from <code>{esc(active_controller.fixture_path)}</code>; "
            "no packets are sent or modified.",
            [
                ("Format", fmt_name),
                ("Source", active_controller.source_id),
                ("Events", f"{active_controller.total_events:,}"),
                ("Alerts", f"{len(alerts):,}"),
            ],
        )
elif ui_mode == "passive_disabled":
    render_source_banner(
        "warn",
        "alert-triangle",
        "Passive adapter mode is disabled",
        "Set <code>DIODEGUARD_PASSIVE_ADAPTER</code> to a local passive file (for example a "
        "pcapng capture or Zeek log) and refresh. The dashboard opens no sockets.",
        [],
    )
elif ui_mode == "passive_error":
    render_source_banner(
        "danger",
        "alert-circle",
        "Passive input unavailable",
        "The configured <code>DIODEGUARD_PASSIVE_ADAPTER</code> path is missing or unreadable. "
        "Fix the path and refresh.",
        [],
    )
elif ui_mode == "file":
    render_source_banner(
        "",
        "file-text",
        "Alert file review",
        f"Read-only offline review of exported JSONL alerts from <code>{esc(alert_path_input)}</code>. "
        "No raw event history or live traffic is loaded.",
        [
            ("Records", f"{len(alerts):,}"),
            ("High / critical", f"{high_critical:,}"),
            ("Classes", f"{len(class_count_map)}"),
        ],
    )
else:
    render_source_banner(
        "",
        "clock",
        "Waiting for input",
        "Select or upload a supported local passive file in the sidebar to begin replay.",
        [],
    )

# Source-specific status, errors, and guardrails.
if ui_mode in ("replay", "passive") and active_controller is not None:
    if active_controller.fixture_error:
        render_banner(
            "danger",
            "alert-circle",
            "<strong>Input could not be loaded</strong> · "
            f"{esc(active_controller.fixture_error)}. Check the format selector or file path.",
        )
    elif active_controller.truncated:
        render_banner(
            "warn",
            "alert-triangle",
            "<strong>Dashboard replay cap reached</strong> · the first 5,000 parsed events were "
            "loaded. Use the CLI or worker for full-size captures.",
        )
    parse_errors = int(metrics.get("fixture_parse_errors", 0) or 0)
    if parse_errors:
        render_banner(
            "warn",
            "alert-triangle",
            f"<strong>Parse warnings</strong> · {parse_errors:,} malformed or unparseable input "
            "record(s) were skipped safely.",
        )

if metrics.get("degraded"):
    render_banner(
        "danger",
        "alert-circle",
        "<strong>Degraded input state</strong> · "
        f"malformed={metrics.get('malformed', 0)} · "
        f"late_dropped={metrics.get('late_dropped', 0)} · "
        f"dropped_events={metrics.get('dropped_events', 0)}",
    )

st.markdown(
    f'<div class="dg-boundary">{icon("lock", 14)}<div><strong>Read-only boundary</strong> · '
    "no probes, handshakes, decryption, blocking, quarantine, or mitigation commands. "
    "Detection is deterministic and LLM-independent; confidence values are heuristic detector "
    "scores unless explicitly labeled calibrated.</div></div>",
    unsafe_allow_html=True,
)

# ------------------------------------------------------------------ KPI strip
if ui_mode in ("replay", "passive") and active_controller is not None:
    processed = int(metrics.get("processed_fixture_events", metrics.get("processed", 0)) or 0)
    total_events = int(metrics.get("total_fixture_events", 0) or 0)
    pending = int(metrics.get("pending_events", 0) or 0)
    events_per_sec = float(metrics.get("events_per_second", 0.0) or 0.0)
    last_ms = float(metrics.get("last_processing_ms", 0.0) or 0.0)
    top_class = (
        max(class_count_map.items(), key=lambda item: item[1])
        if class_count_map
        else None
    )
    render_kpi_grid(
        [
            {
                "icon": "activity",
                "label": "Events processed",
                "value": f"{processed:,} / {total_events:,}",
                "sub": f"{events_per_sec:,.1f} events/sec",
            },
            {
                "icon": "alert-triangle",
                "label": "Alerts emitted",
                "value": f"{len(alerts):,}",
                "sub": (
                    f"{high_critical:,} high or critical · "
                    f"{max(len(alerts) - high_critical, 0):,} medium or low"
                ),
                "tone": "danger" if high_critical else "",
            },
            {
                "icon": "layers",
                "label": "Threat classes",
                "value": f"{len(class_count_map)}",
                "sub": (
                    f"top: {top_class[0]} ({top_class[1]:,})"
                    if top_class is not None
                    else "none observed yet"
                ),
            },
            {
                "icon": "clock",
                "label": "Last processing latency",
                "value": f"{last_ms:.2f} ms",
                "sub": f"pending lag {pending:,} events",
            },
            {
                "icon": "filter",
                "label": "Visible after filters",
                "value": f"{len(filtered_alerts):,} / {len(alerts):,}",
                "sub": "sidebar filters apply across tabs",
            },
        ]
    )
elif ui_mode == "file":
    render_kpi_grid(
        [
            {
                "icon": "database",
                "label": "Records loaded",
                "value": f"{len(alerts):,}",
                "sub": "exported alert records",
            },
            {
                "icon": "filter",
                "label": "Visible after filters",
                "value": f"{len(filtered_alerts):,}",
                "sub": "sidebar filters applied",
            },
            {
                "icon": "alert-triangle",
                "label": "High / critical",
                "value": f"{high_critical:,}",
                "sub": "severity triage view",
                "tone": "danger" if high_critical else "",
            },
            {
                "icon": "layers",
                "label": "Threat classes",
                "value": f"{len(class_count_map)}",
                "sub": "distinct alert classes",
            },
            {
                "icon": "file-text",
                "label": "Mode",
                "value": "File review",
                "sub": "read-only · offline",
            },
        ]
    )
else:
    render_kpi_grid(
        [
            {"icon": "activity", "label": "Events processed", "value": "—", "sub": "awaiting input"},
            {"icon": "alert-triangle", "label": "Alerts emitted", "value": "—", "sub": "awaiting input"},
            {"icon": "layers", "label": "Threat classes", "value": "—", "sub": "awaiting input"},
            {"icon": "cpu", "label": "Detection engine", "value": "heuristics-v0.1", "sub": "deterministic core"},
            {"icon": "filter", "label": "Visible after filters", "value": "—", "sub": "awaiting alerts"},
        ]
    )

if (
    ui_mode == "replay"
    and active_controller is not None
    and active_controller.total_events > 0
    and active_controller.finished
):
    render_banner(
        "ok",
        "check-circle",
        f"<strong>Replay complete</strong> · {active_controller.index:,} events processed · "
        f"{len(alerts):,} alerts · {len(class_count_map)} threat classes observed.",
    )

# ------------------------------------------------------------------ tabs
tab_monitor, tab_alerts, tab_traffic, tab_ml, tab_benchmark = st.tabs(
    [
        ":material/monitoring: Monitor",
        ":material/notifications_active: Alerts & Evidence",
        ":material/satellite_alt: Traffic & Captures",
        ":material/psychology: AI / ML Lab",
        ":material/science: Benchmark & Safety",
    ]
)

# ------------------------------------------------------------------ Monitor
with tab_monitor:
    if not filtered_alerts:
        if alerts:
            render_empty(
                "filter",
                "No alerts match the current filters.",
                f"Adjust or clear the sidebar filters to see the {len(alerts):,} emitted alert(s).",
            )
        else:
            if ui_mode == "replay":
                guidance = (
                    "Press <strong>Start / Resume</strong> in the sidebar, or "
                    "<strong>Finish replay</strong>, to process the fixture."
                )
            elif ui_mode in ("replay", "passive", "file"):
                guidance = "No alerts were found in this input."
            else:
                guidance = (
                    "Load a replay, capture, or alert file from the sidebar to populate the monitor."
                )
            render_empty("shield", "No alerts to display yet.", guidance)
    else:
        chart_cols = st.columns(2)
        filtered_serious = severity_counts(filtered_alerts)
        with chart_cols[0]:
            with panel("severity"):
                panel_header(
                    "pie-chart",
                    "Severity mix",
                    "Share of visible alerts by severity. Severity is the only hue-coded dimension.",
                )
                severity_labels = [
                    severity for severity in SEVERITY_ORDER if filtered_serious.get(severity)
                ] + [
                    severity for severity in filtered_serious
                    if severity not in SEVERITY_ORDER
                ]
                donut_total = sum(filtered_serious[s] for s in severity_labels)
                donut = go.Figure(go.Pie(
                    labels=severity_labels,
                    values=[filtered_serious[severity] for severity in severity_labels],
                    hole=0.62,
                    sort=False,
                    marker={
                        "colors": [
                            SEVERITY_COLORS.get(str(severity), PLOT_NEUTRAL)
                            for severity in severity_labels
                        ],
                        "line": {"color": PLOT_SURFACE, "width": 2},
                    },
                    textinfo="none",
                    hovertemplate="%{label}: %{value} alerts (%{percent:.1%})<extra></extra>",
                ))
                style_figure(donut, height=310)
                donut.update_layout(
                    showlegend=False,
                    margin={"l": 8, "r": 8, "t": 8, "b": 8},
                    annotations=[
                        {
                            "text": f"{donut_total:,}",
                            "x": 0.5, "y": 0.54, "xref": "paper", "yref": "paper",
                            "showarrow": False,
                            "font": {"size": 24, "color": PLOT_TITLE, "family": FONT_STACK},
                        },
                        {
                            "text": "visible alerts",
                            "x": 0.5, "y": 0.42, "xref": "paper", "yref": "paper",
                            "showarrow": False,
                            "font": {"size": 10, "color": PLOT_FAINT, "family": FONT_STACK},
                        },
                    ],
                )
                show_figure(donut)
                legend_items = "".join(
                    f'<span class="dg-legend-item">'
                    f'<span class="dg-dot sev-{esc(severity)}"></span>'
                    f"{esc(str(severity).title())} <b>{filtered_serious[severity]:,}</b>"
                    f'<span class="dg-legend-pct">'
                    f"{(100.0 * filtered_serious[severity] / donut_total if donut_total else 0.0):.0f}%</span></span>"
                    for severity in severity_labels
                )
                st.markdown(f'<div class="dg-legend">{legend_items}</div>', unsafe_allow_html=True)
        with chart_cols[1]:
            with panel("classes"):
                panel_header(
                    "bar-chart",
                    "Alerts by threat class",
                    "Deterministic heuristic alerts grouped by threat class for the current filters.",
                )
                filtered_classes = dict(sorted(count_by_field(filtered_alerts, "threat_class").items()))
                class_bar = go.Figure(go.Bar(
                    x=list(filtered_classes.values()),
                    y=list(filtered_classes.keys()),
                    orientation="h",
                    marker={"color": [
                        CLASS_COLORS.get(str(cls), PLOT_ACCENT) for cls in filtered_classes
                    ]},
                    text=list(filtered_classes.values()),
                    textposition="outside",
                    cliponaxis=False,
                    hovertemplate="%{y}: %{x} alerts<extra></extra>",
                ))
                style_figure(class_bar, height=310)
                class_bar.update_layout(
                    margin={"l": 10, "r": 34, "t": 8, "b": 10},
                    showlegend=False,
                )
                class_bar.update_xaxes(title=None, rangemode="tozero")
                class_bar.update_yaxes(title=None, showgrid=False, automargin=True)
                show_figure(class_bar)

        with panel("timeline"):
            panel_header(
                "activity",
                "Alert timeline",
                "Marker size scales with detector confidence; color and marker shape encode "
                "severity. Hover for flow, detector, and confidence details.",
            )
            points = timeline_points(filtered_alerts)
            timeline_epochs = [p["epoch"] for p in points if p.get("epoch") is not None]
            use_epoch = len(timeline_epochs) == len(points) and len(points) > 1
            timeline = go.Figure()
            for severity in SEVERITY_ORDER + sorted(
                {str(p.get("severity")) for p in points} - set(SEVERITY_ORDER)
            ):
                subset = [p for p in points if str(p.get("severity")) == severity]
                if not subset:
                    continue
                timeline.add_trace(go.Scatter(
                    x=[
                        datetime.fromtimestamp(p["epoch"], tz=timezone.utc).isoformat()
                        if use_epoch else p.get("timestamp")
                        for p in subset
                    ],
                    y=[p.get("threat_class") for p in subset],
                    mode="markers",
                    name=severity.title(),
                    marker={
                        "size": [9 + 11 * float(p.get("confidence") or 0.0) for p in subset],
                        "color": SEVERITY_COLORS.get(severity, PLOT_NEUTRAL),
                        "symbol": SEVERITY_SYMBOLS.get(severity, "circle"),
                        "opacity": 0.92,
                        "line": {"width": 1, "color": PLOT_SURFACE},
                    },
                    text=[
                        f"{p.get('flow_id')} · confidence={p.get('confidence')} · {p.get('detector_id')}"
                        for p in subset
                    ],
                    hoverinfo="text+x+y",
                ))
            style_figure(timeline, height=390)
            legend_top(timeline)
            timeline.update_layout(
                xaxis_title="Event timestamp (UTC)" if use_epoch else "Event timestamp",
                yaxis_title="Threat class",
            )
            if use_epoch:
                timeline.update_xaxes(
                    tickformat="%m-%d %H:%M",
                    hoverformat="%Y-%m-%d %H:%M:%S UTC",
                )
            show_figure(timeline)

# ------------------------------------------------------------------ Alerts & Evidence
with tab_alerts:
    if not filtered_alerts:
        render_empty(
            "filter",
            "No alerts match the current filters.",
            "Adjust the sidebar filters or run the replay to populate the alert feed.",
        )
    else:
        with panel("feed"):
            feed_header = st.columns([3, 1])
            with feed_header[0]:
                panel_header(
                    "list",
                    f"Alert feed · {len(filtered_alerts):,} visible",
                    "Structured alerts with detector version and confidence. Provenance, model "
                    "version, and deduplication status appear in the evidence detail below. All "
                    "values are metadata-only.",
                )
            with feed_header[1]:
                jsonl_export = "\n".join(
                    json.dumps(alert, sort_keys=True) for alert in filtered_alerts
                )
                st.download_button(
                    "Download filtered JSONL",
                    data=jsonl_export,
                    file_name="diodeguard_filtered_alerts.jsonl",
                    mime="application/x-ndjson",
                    icon=":material/download:",
                    width="stretch",
                    key="download_filtered_alerts",
                )
            feed_records = [
                {
                    "Timestamp": a.get("timestamp"),
                    "Class": a.get("threat_class"),
                    "Severity": a.get("severity"),
                    "Confidence": a.get("confidence"),
                    "Flow": a.get("flow_id"),
                    "Source": a.get("src_ip"),
                    "Destination": a.get("dst_ip"),
                    "Detector": a.get("detector_id"),
                }
                for a in filtered_alerts
            ]
            render_table(
                [
                    {"key": "Timestamp", "label": "Timestamp"},
                    {"key": "Class", "label": "Class", "cls": "mono"},
                    {
                        "key": "Severity",
                        "label": "Severity",
                        "render": lambda value, _row: badge_html(value),
                    },
                    {
                        "key": "Confidence",
                        "label": "Confidence",
                        "render": lambda value, _row: confidence_cell(value),
                    },
                    {"key": "Flow", "label": "Flow", "cls": "mono"},
                    {"key": "Source", "label": "Source", "cls": "mono"},
                    {"key": "Destination", "label": "Destination", "cls": "mono"},
                    {"key": "Detector", "label": "Detector", "cls": "mono"},
                ],
                feed_records,
                max_height=340,
                empty_text="No alerts match the current filters.",
            )

        panel_header(
            "search",
            "Evidence detail and optional copilot",
            "Inspect exact feature values, provenance, confidence semantics, missing fields, "
            "and an optional advisory summary.",
        )
        selected_index = st.selectbox(
            "Select alert to inspect",
            range(len(filtered_alerts)),
            index=len(filtered_alerts) - 1,
            format_func=lambda i: (
                f"{filtered_alerts[i].get('timestamp')} · "
                f"{filtered_alerts[i].get('threat_class')} · "
                f"{filtered_alerts[i].get('flow_id')} · "
                f"{filtered_alerts[i].get('severity')}"
            ),
            key="selected_alert_index",
        )
        selected_alert = filtered_alerts[selected_index]
        st.markdown(
            f'<div class="dg-detail-head">{badge_html(selected_alert.get("severity"))}'
            f'<span class="dg-detail-class">{esc(selected_alert.get("threat_class"))}</span>'
            f'<span class="dg-detail-flow">flow <b>{esc(selected_alert.get("flow_id"))}</b>'
            f" · {esc(selected_alert.get('timestamp'))}</span></div>",
            unsafe_allow_html=True,
        )
        detail_cols = st.columns(4)
        detail_cols[0].metric("Threat class", str(selected_alert.get("threat_class")))
        detail_cols[1].metric("Severity", str(selected_alert.get("severity")))
        detail_cols[2].metric("Confidence", str(selected_alert.get("confidence")))
        detail_cols[3].metric(
            "Schema", str(selected_alert.get("schema_version", "legacy"))
        )
        st.markdown(
            '<div class="dg-explain"><strong>Why this fired</strong>'
            f"{esc(selected_alert.get('explanation', 'No explanation provided.'))}</div>",
            unsafe_allow_html=True,
        )
        provenance_cols = st.columns(2)
        with provenance_cols[0]:
            with panel("provenance"):
                panel_header("shield-check", "Detection provenance")
                st.write(
                    f"Detector: `{selected_alert.get('detector_id', 'n/a')}` · "
                    f"model: `{selected_alert.get('model_version', 'n/a')}`"
                )
                st.write(f"Source: `{selected_alert.get('source_id', 'n/a')}`")
                st.write(
                    f"First seen: `{selected_alert.get('first_seen', 'n/a')}` · "
                    f"last seen: `{selected_alert.get('last_seen', 'n/a')}`"
                )
                st.write(
                    f"Source / destination: `{selected_alert.get('src_ip', 'n/a')}` → "
                    f"`{selected_alert.get('dst_ip', 'n/a')}`"
                )
        with provenance_cols[1]:
            with panel("dedup"):
                panel_header("layers", "Deduplication and confidence semantics")
                st.write(
                    f"Status: `{selected_alert.get('deduplication_status', 'n/a')}` · "
                    f"key: `{selected_alert.get('deduplication_key', 'n/a')}`"
                )
                st.write(
                    "Semantics: `"
                    f"{selected_alert.get('confidence_semantics', 'unspecified (treat as heuristic)')}`"
                )
                missing_fields = selected_alert.get("missing_fields") or []
                st.write(
                    "Missing fields: "
                    + (
                        ", ".join(f"`{field}`" for field in missing_fields)
                        if missing_fields
                        else "none reported"
                    )
                )
                if selected_alert.get("metadata_only") is not None:
                    st.write(
                        f"Metadata only: `{selected_alert.get('metadata_only')}` · "
                        f"payload decrypted: `{selected_alert.get('payload_decrypted', 'n/a')}`"
                    )
        with st.expander("Evidence features (JSON)", expanded=True):
            render_json_block(selected_alert.get("evidence_features", {}))

        copilot_key = f"{selected_alert.get('flow_id')}:{selected_alert.get('deduplication_key')}"
        cached_copilot = st.session_state.get("copilot_result")
        copilot_summary = (
            cached_copilot.get("result")
            if isinstance(cached_copilot, dict) and cached_copilot.get("key") == copilot_key
            else None
        )
        with st.expander(
            "Optional analyst copilot (advisory only, never detection)",
            expanded=copilot_summary is not None,
        ):
            st.caption(
                "Input is restricted to structured alert fields; payload/secret keys are stripped. "
                "The core detector decision is never changed. Local deterministic mode works offline; "
                "external LLM use requires explicit opt-in and OPENAI_API_KEY."
            )
            opt_in_external = st.checkbox(
                "Explicitly opt in to external LLM API (requires OPENAI_API_KEY)",
                value=False,
                key=f"copilot_opt_in_{abs(hash(copilot_key))}",
                help="Disabled by default. If unchecked, a deterministic local summary is shown.",
            )
            if st.button(
                "Summarize selected alert",
                icon=":material/summarize:",
                key=f"copilot_btn_{abs(hash(copilot_key))}",
            ):
                api_key = os.environ.get("OPENAI_API_KEY") if opt_in_external else None
                config = CopilotConfig(
                    enabled=bool(opt_in_external and api_key), api_key=api_key
                )
                copilot_summary = summarize_alert(selected_alert, config)
                st.session_state.copilot_result = {
                    "key": copilot_key,
                    "result": copilot_summary,
                }
            if copilot_summary:
                mode = str(copilot_summary.get("mode", "unknown"))
                st.markdown(
                    f"**Mode:** `{esc(mode)}` · "
                    f"**Advisory only:** `{copilot_summary.get('advisory_only', True)}`"
                )
                st.markdown("**Summary**")
                st.write(copilot_summary.get("summary"))
                copilot_cols = st.columns(2)
                with copilot_cols[0]:
                    st.markdown("**Evidence citations**")
                    for citation in copilot_summary.get("evidence_citations", []) or []:
                        st.markdown(f"- {citation}")
                with copilot_cols[1]:
                    st.markdown("**Investigation questions**")
                    for question in copilot_summary.get("investigation_questions", []) or []:
                        st.markdown(f"- {question}")
                st.caption(f"Uncertainty: {copilot_summary.get('uncertainty', 'not stated')}")
                if copilot_summary.get("fallback_reason"):
                    st.caption(f"Fallback reason: {copilot_summary['fallback_reason']}")

# ------------------------------------------------------------------ Traffic & Captures
with tab_traffic:
    if not history:
        render_empty(
            "database",
            "No traffic metadata history loaded.",
            "Choose Demo replay, Local capture or export, Upload Wireshark capture, or "
            "Passive adapter snapshot to explore normalized flow, DNS, and TLS metadata. "
            "Alert-file review mode only loads alerts.",
        )
    else:
        fmt_name = (
            format_display_name(active_controller.adapter_format)
            if active_controller is not None else "unknown"
        )
        with panel("capture"):
            panel_header(
                "database",
                "Capture and metadata source",
                "Wireshark-compatible passive view: packet and flow headers, DNS question metadata, "
                "and TLS ClientHello fingerprint/SNI only. Payload bytes are never stored, "
                "displayed, or decrypted.",
            )
            source_cols = st.columns(4)
            source_cols[0].metric("Format", fmt_name)
            source_cols[1].metric("Metadata records", f"{len(history):,}")
            source_cols[2].metric(
                "Input parse errors",
                f"{int(getattr(active_controller, 'fixture_errors', 0) or 0):,}",
            )
            source_cols[3].metric(
                "Replay cap",
                "5,000 (hit)" if getattr(active_controller, "truncated", False) else "within cap",
            )
            source_search = st.text_input(
                "Display filter (Wireshark-style)",
                key="capture_metadata_search",
                placeholder="dns · quic · ip.src == 198.51.100.10 · tcp.dstport == 443 · tls.sni contains telemetry",
                help=(
                    "Wireshark-style filters, ANDed: protocol words (dns, tls, quic, tcp, "
                    "udp, http), field comparisons (ip.src, ip.dst, ip.addr, tcp.port, "
                    "udp.port, tcp.dstport, ... with == or !=), dns.qry.name / tls.sni "
                    "text matches, or plain substring search."
                ),
            ).strip()

        summary = entity_summary(history)
        with panel("entities"):
            panel_header(
                "layers",
                "Entities and throughput in this capture",
                "Computed from the replayed metadata records in this session. Byte totals "
                "skip records where the exporter left the field missing.",
            )
            stat_items = [
                ("Unique sources", f"{summary['unique_sources']:,}"),
                ("Unique destinations", f"{summary['unique_destinations']:,}"),
                ("DNS events", f"{summary['dns_events']:,}"),
                ("TLS events", f"{summary['tls_events']:,}"),
                ("QUIC events", f"{summary['quic_events']:,}"),
                ("Top protocol", str(summary["top_protocol"])),
                ("Capture span", f"{summary['span_seconds']:,.0f} s"),
                ("Represented Mbps", f"{summary['represented_mbps']:,.4f}"),
                ("Bytes out", f"{summary['bytes_out']:,.0f}"),
                ("Bytes in", f"{summary['bytes_in']:,.0f}"),
            ]
            stats_html = "".join(
                f'<div class="dg-stat"><span class="dg-stat-label">{esc(label)}</span>'
                f'<div class="dg-stat-value">{esc(value)}</div></div>'
                for label, value in stat_items
            )
            st.markdown(f'<div class="dg-stats">{stats_html}</div>', unsafe_allow_html=True)
            destinations = top_destinations(history)
            panel_header(
                "table",
                "Top destinations by outbound bytes",
                "Largest destination IPs in the loaded metadata, with event and packet counts.",
            )
            rows_html = "".join(
                "<tr>"
                f"<td>{esc(row['Destination'])}</td>"
                f'<td class="num">{int(row["Events"]):,}</td>'
                f'<td class="num">{int(row["Bytes out"]):,}</td>'
                f'<td class="num">{int(row["Bytes in"]):,}</td>'
                f'<td class="num">{int(row["Packets"]):,}</td>'
                "</tr>"
                for row in destinations
            )
            st.markdown(
                '<table class="dg-table"><thead><tr>'
                "<th>Destination</th>"
                '<th class="num">Events</th>'
                '<th class="num">Bytes out</th>'
                '<th class="num">Bytes in</th>'
                '<th class="num">Packets</th>'
                f"</tr></thead><tbody>{rows_html}</tbody></table>",
                unsafe_allow_html=True,
            )

        metadata_rows: list[dict[str, object]] = []
        for row in history:
            event_type = str(row.get("event_type") or "flow")
            if event_type == "dns":
                info = f"DNS {row.get('record_type') or '?'} {row.get('query_name') or '?'}"
            elif event_type == "quic":
                info = (
                    f"QUIC {row.get('tls_version') or '?'} · "
                    f"{row.get('tls_fingerprint') or 'long header'}"
                )
            elif row.get("tls_fingerprint"):
                info = (
                    f"TLS {row.get('tls_version') or '?'} · SNI "
                    f"{row.get('tls_sni') or '-'} · {row.get('tls_fingerprint')}"
                )
            elif row.get("tcp_flags"):
                info = f"{row.get('protocol') or 'TCP'} {row.get('tcp_flags')}"
            else:
                info = str(event_type)
            record = {
                "Timestamp": row.get("timestamp"),
                "Flow": row.get("flow_id"),
                "Type": event_type,
                "Proto": row.get("protocol"),
                "Source": row.get("src_ip"),
                "Sport": row.get("src_port"),
                "Destination": row.get("dst_ip"),
                "Dport": row.get("dst_port"),
                "Info (metadata only)": info,
                "Bytes out": row.get("bytes_out"),
                "Bytes in": row.get("bytes_in"),
                "Packets": row.get("packets"),
                "Alerts": row.get("alerts"),
            }
            if source_search and not matches_display_filter(record, source_search):
                continue
            metadata_rows.append(record)
        with panel("explorer"):
            panel_header(
                "table",
                "Wireshark-style metadata explorer",
                f"Showing {len(metadata_rows):,} of {len(history):,} normalized metadata records. "
                "No payload columns exist by design.",
            )
            render_table(
                [
                    {"key": "Timestamp", "label": "Timestamp"},
                    {"key": "Flow", "label": "Flow", "cls": "mono"},
                    {"key": "Type", "label": "Type"},
                    {"key": "Proto", "label": "Proto"},
                    {"key": "Source", "label": "Source", "cls": "mono"},
                    {"key": "Sport", "label": "Sport", "align": "num"},
                    {"key": "Destination", "label": "Destination", "cls": "mono"},
                    {"key": "Dport", "label": "Dport", "align": "num"},
                    {"key": "Info (metadata only)", "label": "Info (metadata only)", "cls": "wrap"},
                    {"key": "Bytes out", "label": "Bytes out", "align": "num"},
                    {"key": "Bytes in", "label": "Bytes in", "align": "num"},
                    {"key": "Packets", "label": "Packets", "align": "num"},
                    {"key": "Alerts", "label": "Alerts", "align": "num"},
                ],
                metadata_rows,
                max_height=340,
                empty_text="No metadata records match the current filter.",
            )

        rate_cols = st.columns(2)
        with rate_cols[0]:
            with panel("rate"):
                panel_header(
                    "activity",
                    "Event rate trend",
                    "Normalized metadata events per second in 5-second buckets.",
                )
                series = rate_series(history, bucket_seconds=5.0)
                rate_figure = go.Figure(go.Scatter(
                    x=[p["timestamp"] for p in series],
                    y=[p["events_per_second"] for p in series],
                    mode="lines+markers",
                    name="events/sec",
                    line={"color": PLOT_ACCENT, "width": 2.4},
                    marker={"size": 6, "color": PLOT_ACCENT},
                    fill="tozeroy",
                    fillcolor=PLOT_ACCENT_FILL,
                    hovertemplate="%{x}<br>%{y:.2f} events/sec<extra></extra>",
                ))
                style_figure(rate_figure, height=290)
                rate_figure.update_layout(
                    xaxis_title="Bucket", yaxis_title="Events/sec", showlegend=False,
                )
                show_figure(rate_figure)
        with rate_cols[1]:
            with panel("bytes"):
                panel_header(
                    "bar-chart",
                    "Directional bytes per event",
                    "Outbound bytes are the primary series (solid); inbound bytes are the secondary series (dashed).",
                )
                byte_points = directional_bytes_points(history)
                byte_x = list(range(len(byte_points)))
                byte_ids = [str(p["flow_id"]) for p in byte_points]
                byte_step = max(1, (len(byte_points) + 7) // 8)
                byte_figure = go.Figure()
                byte_figure.add_trace(go.Scatter(
                    x=byte_x,
                    y=[p["bytes_out"] for p in byte_points],
                    customdata=byte_ids,
                    mode="lines+markers",
                    name="Bytes out",
                    line={"color": PLOT_ACCENT, "width": 2},
                    marker={"size": 5},
                    hovertemplate="%{customdata}<br>%{y:,} bytes<extra></extra>",
                ))
                byte_figure.add_trace(go.Scatter(
                    x=byte_x,
                    y=[p["bytes_in"] for p in byte_points],
                    customdata=byte_ids,
                    mode="lines+markers",
                    name="Bytes in",
                    line={"color": PLOT_NEUTRAL, "width": 1.8, "dash": "dot"},
                    marker={"size": 5},
                    hovertemplate="%{customdata}<br>%{y:,} bytes<extra></extra>",
                ))
                style_figure(byte_figure, height=290)
                legend_top(byte_figure)
                byte_figure.update_layout(
                    xaxis_title="Flow",
                    yaxis_title="Bytes",
                    xaxis={
                        "tickmode": "array",
                        "tickvals": byte_x[::byte_step],
                        "ticktext": byte_ids[::byte_step],
                        "tickangle": 0,
                        "range": [-0.5, max(len(byte_points) - 0.5, 0.5)],
                    },
                )
                show_figure(byte_figure)

        dns_cols = st.columns(2)
        with dns_cols[0]:
            with panel("dns"):
                panel_header(
                    "globe",
                    "DNS query length and character entropy",
                    "Query length (primary, left axis) and character entropy (secondary, right axis).",
                )
                dns_data = dns_points(history)
                if dns_data:
                    dns_x = list(range(len(dns_data)))
                    dns_ids = [str(p["flow_id"]) for p in dns_data]
                    dns_step = max(1, (len(dns_data) + 7) // 8)
                    dns_figure = go.Figure()
                    dns_figure.add_trace(go.Scatter(
                        x=dns_x,
                        y=[p["query_length"] for p in dns_data],
                        customdata=dns_ids,
                        mode="markers+lines",
                        name="Query length",
                        line={"color": PLOT_ACCENT, "width": 2},
                        marker={"size": 5},
                        hovertemplate="%{customdata}<br>%{y} chars<extra></extra>",
                    ))
                    dns_figure.add_trace(go.Scatter(
                        x=dns_x,
                        y=[p["query_entropy"] for p in dns_data],
                        customdata=dns_ids,
                        mode="markers+lines",
                        name="Character entropy",
                        line={"color": PLOT_NEUTRAL, "width": 1.8, "dash": "dot"},
                        marker={"size": 5},
                        yaxis="y2",
                        hovertemplate="%{customdata}<br>%{y:.2f} entropy<extra></extra>",
                    ))
                    style_figure(dns_figure, height=290)
                    legend_top(dns_figure)
                    dns_figure.update_layout(
                        xaxis={
                            "title": "Flow",
                            "tickmode": "array",
                            "tickvals": dns_x[::dns_step],
                            "ticktext": dns_ids[::dns_step],
                            "tickangle": 0,
                            "range": [-0.5, max(len(dns_data) - 0.5, 0.5)],
                        },
                        yaxis={"title": "Query length"},
                        yaxis2={
                            "title": "Character entropy",
                            "overlaying": "y",
                            "side": "right",
                            "showgrid": False,
                            "zeroline": False,
                            "tickfont": {"color": PLOT_FAINT},
                        },
                    )
                    show_figure(dns_figure)
                else:
                    render_empty(
                        "globe",
                        "No DNS metadata events yet.",
                        "DNS query length and entropy appear once DNS metadata has been replayed.",
                    )
        with dns_cols[1]:
            with panel("fanout"):
                panel_header(
                    "layers",
                    "Scan fan-out window features",
                    "Unique destination hosts (primary, solid) and unique destination ports (secondary, dashed).",
                )
                fanout_data = fanout_points(history)
                if fanout_data:
                    scan_figure = go.Figure()
                    scan_figure.add_trace(go.Scatter(
                        x=list(range(len(fanout_data))),
                        y=[p["unique_hosts"] for p in fanout_data],
                        mode="lines+markers",
                        name="Unique hosts",
                        line={"color": PLOT_ACCENT, "width": 2},
                        marker={"size": 5},
                    ))
                    scan_figure.add_trace(go.Scatter(
                        x=list(range(len(fanout_data))),
                        y=[p["unique_ports"] for p in fanout_data],
                        mode="lines+markers",
                        name="Unique ports",
                        line={"color": PLOT_NEUTRAL, "width": 1.8, "dash": "dot"},
                        marker={"size": 5},
                    ))
                    style_figure(scan_figure, height=290)
                    legend_top(scan_figure)
                    scan_figure.update_layout(
                        xaxis_title="Event index", yaxis_title="Count",
                    )
                    show_figure(scan_figure)
                else:
                    render_empty(
                        "layers",
                        "No fan-out window data yet.",
                        "Reconnaissance fan-out features appear once scan-window events are replayed.",
                    )

        with panel("beacon"):
            panel_header(
                "radio",
                "Beacon interval summaries",
                "Mean inter-arrival gap (primary, left axis) and coefficient of variation (secondary, right axis).",
            )
            beacon_data = beacon_points(history)
            if beacon_data:
                beacon_figure = go.Figure()
                beacon_figure.add_trace(go.Scatter(
                    x=[p["timestamp"] for p in beacon_data],
                    y=[p["interarrival_mean_s"] for p in beacon_data],
                    mode="markers",
                    name="Mean inter-arrival (s)",
                    marker={"color": PLOT_ACCENT, "size": 8},
                ))
                beacon_figure.add_trace(go.Scatter(
                    x=[p["timestamp"] for p in beacon_data],
                    y=[p["interarrival_cv"] for p in beacon_data],
                    mode="markers",
                    name="Coefficient of variation",
                    marker={"color": PLOT_NEUTRAL, "size": 8, "symbol": "diamond"},
                    yaxis="y2",
                ))
                style_figure(beacon_figure, height=280)
                legend_top(beacon_figure)
                beacon_figure.update_layout(
                    xaxis_title="Timestamp",
                    yaxis={"title": "Mean gap (s)"},
                    yaxis2={
                        "title": "CV",
                        "overlaying": "y",
                        "side": "right",
                        "showgrid": False,
                        "zeroline": False,
                        "tickfont": {"color": PLOT_FAINT},
                    },
                )
                show_figure(beacon_figure)
            else:
                render_empty(
                    "radio",
                    "No beacon interval data yet.",
                    "Repeated source-destination interval features appear once enough flows are replayed.",
                )

        with panel("capture_workflow"):
            panel_header(
                "terminal",
                "Real network capture workflow",
                "DiodeGuard reads files only. Capture on a passive mirror, SPAN port, or "
                "data-diode enclave with your existing tooling, then load the resulting file here. "
                "The dashboard never opens a capture socket, sends traffic, or decrypts payload.",
            )
            workflow_cols = st.columns(3)
            workflow_steps = [
                (
                    "Step 1",
                    "Capture passively to a file",
                    "Run dumpcap or tshark against the mirror interface, or let the sensor "
                    "export Zeek logs, NetFlow, IPFIX, or sFlow records.",
                ),
                (
                    "Step 2",
                    "Load the file in DiodeGuard",
                    "Use Local capture / export for a path on this host, Upload Wireshark "
                    "capture for a .pcap / .pcapng / .cap file, or set "
                    "DIODEGUARD_PASSIVE_ADAPTER for periodic snapshots.",
                ),
                (
                    "Step 3",
                    "Replay and inspect metadata",
                    "Run or finish the replay to stream events through the heuristic core, then "
                    "review alerts and metadata. TLS and DNS remain metadata-only.",
                ),
            ]
            for col, (step, title, body) in zip(workflow_cols, workflow_steps):
                with col:
                    st.markdown(
                        f'<div class="dg-card"><div class="dg-card-icon">{icon("terminal", 16)}</div>'
                        f'<div><span class="dg-card-step">{esc(step)}</span>'
                        f"<h4>{esc(title)}</h4><p>{esc(body)}</p></div></div>",
                        unsafe_allow_html=True,
                    )
            st.code(
                "# Example: write a passive capture to a local file (sends no packets)\n"
                "tshark -i <mirror-interface> -w D:\\captures\\edge.pcapng\n\n"
                "# Then choose Local capture / export -> D:\\captures\\edge.pcapng (Auto-detect)\n"
                "# Or configure a periodic snapshot adapter before starting Streamlit:\n"
                '$env:DIODEGUARD_PASSIVE_ADAPTER = "D:\\captures\\edge.pcapng"',
                language=None,
            )
            st.caption(
                "The dashboard never captures live interfaces and never decrypts payload. "
                "For captures larger than the 5,000-event dashboard cap, use the CLI or spool worker."
            )

# ------------------------------------------------------------------ AI / ML Lab
with tab_ml:
    panel_header(
        "cpu",
        "Three-layer detection architecture",
        "The deterministic heuristic core, optional ML bundle, and advisory analyst copilot are "
        "separate layers by design.",
    )
    layer_cols = st.columns(3)
    layer_cards = [
        (
            "Layer 1",
            "shield-check",
            "Deterministic heuristic core",
            "Always active for alerts. Explainable rate, periodicity, entropy, fan-out and "
            "asymmetry rules cover the six threat classes. No LLM dependency.",
        ),
        (
            "Layer 2",
            "cpu",
            "Optional ML bundle",
            "Pure-Python per-class logistic models (with optional scikit-learn / LightGBM training "
            "adapters) can be trained on labeled features and scored on snapshots.",
        ),
        (
            "Layer 3",
            "message-square",
            "Advisory analyst copilot",
            "Optional summary in Alerts & Evidence. Local deterministic mode works offline; "
            "external LLM calls require explicit opt-in and sanitized alert fields only.",
        ),
    ]
    for col, (step, icon_name, title, body) in zip(layer_cols, layer_cards):
        with col:
            st.markdown(
                f'<div class="dg-card"><div class="dg-card-icon">{icon(icon_name, 16)}</div>'
                f'<div><span class="dg-card-step">{esc(step)}</span>'
                f"<h4>{esc(title)}</h4><p>{esc(body)}</p></div></div>",
                unsafe_allow_html=True,
            )

    bundle_dir = ROOT / "models_bundle"
    bundle_manifest_path = bundle_dir / "bundle.json"
    with panel("disk_bundle"):
        panel_header(
            "cpu",
            "Trained ML model bundle on disk (models_bundle/)",
            "One-vs-rest per-class artifacts plus a bundle.json manifest, trained by "
            "scripts/train_models.py. Scoring below exports feature snapshots from the "
            "loaded replay/capture and runs pure-Python inference locally. Advisory "
            "only: heuristic alerts are never changed.",
        )
        if bundle_manifest_path.exists():
            bundle_sig = (str(bundle_manifest_path), bundle_manifest_path.stat().st_mtime_ns)
            cached_disk_bundle = st.session_state.get("disk_bundle")
            if not cached_disk_bundle or cached_disk_bundle.get("sig") != bundle_sig:
                try:
                    loaded_bundle = ModelBundle.load(bundle_dir)
                    eval_report: dict = {}
                    eval_path = bundle_dir / "evaluation_report.json"
                    if eval_path.exists():
                        eval_report = json.loads(eval_path.read_text(encoding="utf-8"))
                    cached_disk_bundle = {
                        "sig": bundle_sig,
                        "bundle": loaded_bundle,
                        "report": eval_report,
                    }
                    st.session_state.disk_bundle = cached_disk_bundle
                except Exception as exc:  # noqa: BLE001 - surface bundle load errors in UI
                    cached_disk_bundle = None
                    render_banner(
                        "danger",
                        "alert-circle",
                        f"<strong>Model bundle could not be loaded</strong> · {esc(exc)}",
                    )
            if cached_disk_bundle:
                disk_bundle = cached_disk_bundle["bundle"]
                disk_report = cached_disk_bundle["report"] or {}
                macro = disk_report.get("macro_average", {}) if isinstance(disk_report, dict) else {}
                bundle_cols = st.columns(4)
                bundle_cols[0].metric("Models", f"{len(disk_bundle.models)} classes")
                bundle_cols[1].metric("Features", f"{len(disk_bundle.feature_names):,}")
                bundle_cols[2].metric(
                    "Validation F1 (macro)",
                    f"{float(macro.get('f1', 0.0) or 0.0):.3f}" if macro else "—",
                )
                bundle_cols[3].metric(
                    "Training rows",
                    f"{int(disk_report.get('samples', 0) or 0):,}" if disk_report else "—",
                )
                st.caption(
                    f"Trained: {disk_report.get('trained_at', 'unknown')} · "
                    f"source: {disk_report.get('dataset_source', 'unknown')} · "
                    "validation metrics are fixture-split only, not production accuracy."
                )
                bundle_rows = []
                for threat_class in THREAT_ORDER:
                    artifact = disk_bundle.models.get(threat_class)
                    if artifact is None:
                        continue
                    validation = (artifact.metadata or {}).get("validation_metrics", {}) or {}
                    bundle_rows.append({
                        "Threat class": threat_class,
                        "Model": artifact.model_type,
                        "Version": artifact.model_version,
                        "Calibrated": "yes" if (artifact.metadata or {}).get("calibrated") else "no",
                        "Threshold": f"{float(artifact.threshold):.3f}",
                        "Validation F1": f"{float(validation.get('f1', 0.0) or 0.0):.3f}",
                    })
                render_table(
                    [
                        {"key": "Threat class", "label": "Threat class"},
                        {"key": "Model", "label": "Model"},
                        {"key": "Version", "label": "Version", "cls": "mono"},
                        {"key": "Calibrated", "label": "Calibrated"},
                        {"key": "Threshold", "label": "Threshold", "align": "num"},
                        {"key": "Validation F1", "label": "Validation F1", "align": "num"},
                    ],
                    bundle_rows,
                    max_height=320,
                    empty_text="No model artifacts in this bundle.",
                )
                if active_controller is not None and active_controller.events:
                    if st.button(
                        "Score loaded replay/capture with this bundle",
                        icon=":material/model_training:",
                        key="btn_score_disk_bundle",
                        type="primary",
                    ):
                        with st.spinner("Exporting feature snapshots and scoring with the on-disk bundle..."):
                            try:
                                scoring_adapter = create_adapter(
                                    active_controller.fixture_path,
                                    format="auto",
                                    source_id="disk-bundle-scoring",
                                )
                                scoring_records = list(
                                    export_feature_records(
                                        scoring_adapter, source_id="disk-bundle-scoring"
                                    )
                                )[:500]
                                scoring_result = score_bundle_records(disk_bundle, scoring_records)
                                st.session_state.disk_bundle_scoring = {
                                    "signature": passive_file_signature(
                                        active_controller.fixture_path, "disk-bundle"
                                    ),
                                    "result": scoring_result,
                                }
                            except Exception as exc:  # noqa: BLE001 - surface scoring errors in UI
                                st.session_state.disk_bundle_scoring = None
                                render_banner(
                                    "danger",
                                    "alert-circle",
                                    f"<strong>Bundle scoring failed</strong> · {esc(exc)}",
                                )
                    scoring_state = st.session_state.get("disk_bundle_scoring")
                    expected_sig = passive_file_signature(active_controller.fixture_path, "disk-bundle")
                    if scoring_state and scoring_state.get("signature") == expected_sig:
                        scoring = scoring_state["result"]
                        flagged_flows = {
                            str(p.get("flow_id"))
                            for p in scoring.get("predictions", [])
                            if p.get("flagged")
                        }
                        heuristic_flows = {
                            str(a.get("flow_id")) for a in alerts if a.get("flow_id")
                        }
                        overlap = len(flagged_flows & heuristic_flows)
                        render_banner(
                            "ok",
                            "check-circle",
                            f"<strong>On-disk bundle scoring</strong> · "
                            f"{scoring.get('records_flagged', 0):,} of "
                            f"{scoring.get('records_scored', 0):,} records flagged · "
                            f"agreement with heuristic alerts: {overlap} of "
                            f"{len(flagged_flows)} flagged flows also heuristic-alerted "
                            f"(heuristic flows: {len(heuristic_flows)}) · "
                            f"semantics: {esc(scoring.get('confidence_semantics', 'unknown'))} · "
                            "advisory only, heuristic alerts unchanged.",
                        )
                        flagged = [
                            p for p in scoring.get("predictions", []) if p.get("flagged")
                        ]
                        flagged_rows = [
                            {
                                "Timestamp": p.get("timestamp"),
                                "Flow": p.get("flow_id"),
                                "Top class": p.get("top_class"),
                                "Top score": f"{float(p.get('top_score', 0.0) or 0.0):.3f}",
                                "Flagged classes": ", ".join(p.get("predicted_classes") or []) or "—",
                            }
                            for p in flagged[:25]
                        ]
                        if flagged_rows:
                            render_table(
                                [
                                    {"key": "Timestamp", "label": "Timestamp"},
                                    {"key": "Flow", "label": "Flow", "cls": "mono"},
                                    {"key": "Top class", "label": "Top class"},
                                    {"key": "Top score", "label": "Top score", "align": "num"},
                                    {"key": "Flagged classes", "label": "Flagged classes", "cls": "wrap"},
                                ],
                                flagged_rows,
                                max_height=320,
                            )
                        else:
                            st.caption("No records crossed a per-class threshold with this bundle.")
                else:
                    st.caption(
                        "Load a replay or capture source first to score it with this bundle "
                        "(alert-file review has no feature snapshots)."
                    )
        else:
            render_banner(
                "warn",
                "alert-triangle",
                "<strong>No trained bundle found</strong> · expected models_bundle/bundle.json. "
                "Train and persist one with:",
            )
            st.code(
                "python scripts/train_models.py --output-dir models_bundle "
                "--synthetic-samples-per-class 120 --epochs 300",
                language=None,
            )

    if active_controller is None or not active_controller.events:
        render_empty(
            "cpu",
            "ML simulation needs a replay or capture source.",
            "Load the demo fixture, a local capture or export, an uploaded Wireshark capture, or a "
            "passive adapter snapshot first. Alert-file review mode has no feature snapshots to score.",
        )
    else:
        with panel("ml_form"):
            panel_header(
                "cpu",
                "Synthetic ML simulation",
                "Trains a local per-class model bundle on generated synthetic features, then scores the "
                "current replay's exported feature snapshots. This is a simulation lab only: it never "
                "changes heuristic alerts, never calls an external service, and is not a production "
                "accuracy claim.",
            )
            with st.form("ml_simulation_form"):
                form_cols = st.columns(4)
                with form_cols[0]:
                    ml_samples = st.selectbox(
                        "Synthetic samples / class", [30, 60, 120], index=1, key="ml_samples"
                    )
                with form_cols[1]:
                    ml_epochs = st.selectbox(
                        "Training epochs", [80, 150, 250], index=1, key="ml_epochs"
                    )
                with form_cols[2]:
                    ml_seed = st.number_input(
                        "Seed", min_value=1, max_value=999999, value=1337, step=1, key="ml_seed"
                    )
                with form_cols[3]:
                    ml_max_records = st.selectbox(
                        "Max events scored", [64, 250, 500], index=2, key="ml_max_records"
                    )
                ml_submitted = st.form_submit_button(
                    "Train synthetic model and score replay",
                    type="primary",
                    icon=":material/model_training:",
                )
            if ml_submitted:
                cache_key = (
                    str(Path(active_controller.fixture_path).resolve()),
                    int(ml_samples),
                    int(ml_epochs),
                    int(ml_seed),
                    int(ml_max_records),
                )
                with st.spinner("Training synthetic per-class models and scoring feature snapshots..."):
                    try:
                        ml_report = run_ml_simulation(
                            active_controller.fixture_path,
                            input_format="auto",
                            source_id="ml-simulation",
                            samples_per_class=int(ml_samples),
                            epochs=int(ml_epochs),
                            seed=int(ml_seed),
                            max_records=int(ml_max_records),
                        )
                        st.session_state.ml_report = {
                            "cache_key": cache_key,
                            "report": ml_report,
                        }
                    except Exception as exc:  # noqa: BLE001 - surface simulation errors in UI
                        st.session_state.ml_report = None
                        render_banner(
                            "danger",
                            "alert-circle",
                            f"<strong>ML simulation failed</strong> · {esc(exc)}",
                        )

        ml_state = st.session_state.get("ml_report")
        if ml_state:
            report = ml_state["report"]
            training = report.get("training", {})
            scoring = report.get("scoring", {})
            render_banner(
                "warn",
                "alert-triangle",
                f"<strong>Advisory simulation</strong> · "
                f"{esc(report.get('disclosure', 'Synthetic simulation only; not production accuracy.'))}",
            )
            st.caption(
                f"Scored input: {scoring.get('input_path', 'n/a')} · format "
                f"{format_display_name(scoring.get('input_format'))} · training source: "
                f"{training.get('dataset_source', 'synthetic')} · "
                "calibration: local synthetic validation split only."
            )
            macro = training.get("macro_average", {})
            render_kpi_grid(
                [
                    {
                        "icon": "database",
                        "label": "Synthetic training rows",
                        "value": f"{int(training.get('samples', 0) or 0):,}",
                        "sub": "7 classes including benign",
                    },
                    {
                        "icon": "layers",
                        "label": "Model features",
                        "value": f"{int(training.get('feature_count', 0) or 0):,}",
                        "sub": "pure-Python bundle",
                    },
                    {
                        "icon": "activity",
                        "label": "Records scored",
                        "value": f"{int(scoring.get('records_scored', 0) or 0):,}",
                        "sub": "current replay snapshots",
                    },
                    {
                        "icon": "alert-triangle",
                        "label": "Model-flagged",
                        "value": f"{int(scoring.get('records_flagged', 0) or 0):,}",
                        "sub": "any class at or above threshold",
                    },
                    {
                        "icon": "bar-chart",
                        "label": "Validation F1 (macro)",
                        "value": f"{float(macro.get('f1', 0.0) or 0.0):.3f}",
                        "sub": "synthetic split only",
                    },
                    {
                        "icon": "bar-chart",
                        "label": "Validation PR-AUC (macro)",
                        "value": f"{float(macro.get('pr_auc', 0.0) or 0.0):.3f}",
                        "sub": "synthetic split only",
                    },
                ]
            )

            metrics_rows = []
            for threat_class in THREAT_ORDER:
                entry = training.get("classes", {}).get(threat_class)
                if not entry:
                    continue
                validation = entry.get("validation_metrics", {})
                metrics_rows.append({
                    "Threat class": threat_class,
                    "Selected model": entry.get("model_type"),
                    "Calibrated": "yes" if entry.get("calibrated") else "no",
                    "Precision": f"{float(validation.get('precision', 0.0)):.3f}",
                    "Recall": f"{float(validation.get('recall', 0.0)):.3f}",
                    "F1": f"{float(validation.get('f1', 0.0)):.3f}",
                    "PR-AUC": f"{float(validation.get('pr_auc', 0.0)):.3f}",
                    "FPR": f"{float(validation.get('false_positive_rate', 0.0)):.3f}",
                    "Threshold": f"{float(entry.get('threshold', 0.5)):.3f}",
                })
            with panel("ml_metrics"):
                panel_header(
                    "table",
                    "Synthetic validation metrics by class",
                    "Generated synthetic train/validation split only; these numbers are not production accuracy.",
                )
                render_table(
                    [
                        {"key": "Threat class", "label": "Threat class"},
                        {"key": "Selected model", "label": "Selected model"},
                        {"key": "Calibrated", "label": "Calibrated"},
                        {"key": "Precision", "label": "Precision", "align": "num"},
                        {"key": "Recall", "label": "Recall", "align": "num"},
                        {"key": "F1", "label": "F1", "align": "num"},
                        {"key": "PR-AUC", "label": "PR-AUC", "align": "num"},
                        {"key": "FPR", "label": "FPR", "align": "num"},
                        {"key": "Threshold", "label": "Threshold", "align": "num"},
                    ],
                    metrics_rows,
                    max_height=320,
                    empty_text="No synthetic validation metrics available.",
                )

            model_chart_cols = st.columns(2)
            with model_chart_cols[0]:
                with panel("ml_dist"):
                    panel_header(
                        "bar-chart",
                        "Model top-class distribution (simulation)",
                        "Advisory model top-class assignment across the scored replay snapshots.",
                    )
                    top_counts = scoring.get("top_class_counts", {})
                    order = [cls for cls in ["benign"] + THREAT_ORDER if cls in top_counts]
                    model_dist = go.Figure(go.Bar(
                        x=[top_counts[cls] for cls in order],
                        y=order,
                        orientation="h",
                        marker={"color": [CLASS_COLORS.get(cls, PLOT_ACCENT) for cls in order]},
                        text=[top_counts[cls] for cls in order],
                        textposition="outside",
                        cliponaxis=False,
                        hovertemplate="%{y}: %{x} events<extra></extra>",
                    ))
                    style_figure(model_dist, height=300)
                    model_dist.update_layout(margin={"l": 10, "r": 30, "t": 8, "b": 10})
                    model_dist.update_xaxes(title=None, rangemode="tozero")
                    model_dist.update_yaxes(title=None, showgrid=False, automargin=True)
                    show_figure(model_dist)
            with model_chart_cols[1]:
                with panel("ml_heuristic"):
                    panel_header(
                        "bar-chart",
                        "Heuristic alerts in current session (unchanged)",
                        "Deterministic heuristic alerts remain the only alert source; the simulation never modifies them.",
                    )
                    heuristic_classes = dict(sorted(class_counts(alerts).items()))
                    if heuristic_classes:
                        heuristic_fig = go.Figure(go.Bar(
                            x=list(heuristic_classes.values()),
                            y=list(heuristic_classes.keys()),
                            orientation="h",
                            marker={"color": [
                                CLASS_COLORS.get(cls, PLOT_ACCENT) for cls in heuristic_classes
                            ]},
                            text=list(heuristic_classes.values()),
                            textposition="outside",
                            cliponaxis=False,
                            hovertemplate="%{y}: %{x} alerts<extra></extra>",
                        ))
                        style_figure(heuristic_fig, height=300)
                        heuristic_fig.update_layout(margin={"l": 10, "r": 30, "t": 8, "b": 10})
                        heuristic_fig.update_xaxes(title=None, rangemode="tozero")
                        heuristic_fig.update_yaxes(title=None, showgrid=False, automargin=True)
                        show_figure(heuristic_fig)
                    else:
                        render_empty(
                            "shield",
                            "No heuristic alerts in this session yet.",
                            "Run or resume the replay to produce deterministic alerts for comparison.",
                        )

            predictions = scoring.get("predictions", [])
            if predictions:
                ranked = sorted(
                    (p for p in predictions if p.get("flagged")),
                    key=lambda p: float(p.get("top_score", 0.0)),
                    reverse=True,
                ) or predictions
                display_limit = min(25, len(ranked))
                prediction_rows = [
                    {
                        "Timestamp": p.get("timestamp"),
                        "Flow": p.get("flow_id"),
                        "Source": p.get("src_ip"),
                        "Destination": p.get("dst_ip"),
                        "Model top class": p.get("top_class"),
                        "Top score": f"{float(p.get('top_score', 0.0)):.3f}",
                        "All flagged classes": ", ".join(p.get("predicted_classes") or []) or "—",
                        "Feature coverage": f"{float(p.get('feature_coverage', 0.0)) * 100:.0f}%",
                    }
                    for p in ranked[:display_limit]
                ]
                with panel("ml_predictions"):
                    panel_header(
                        "list",
                        f"Top model-scored events ({display_limit} of {len(predictions)} scored)",
                        "Advisory simulation scores only; deterministic heuristic alerts are not modified.",
                    )
                    render_table(
                        [
                            {"key": "Timestamp", "label": "Timestamp"},
                            {"key": "Flow", "label": "Flow", "cls": "mono"},
                            {"key": "Source", "label": "Source", "cls": "mono"},
                            {"key": "Destination", "label": "Destination", "cls": "mono"},
                            {"key": "Model top class", "label": "Model top class"},
                            {"key": "Top score", "label": "Top score", "align": "num"},
                            {"key": "All flagged classes", "label": "All flagged classes", "cls": "wrap"},
                            {"key": "Feature coverage", "label": "Feature coverage", "align": "num"},
                        ],
                        prediction_rows,
                        max_height=320,
                        empty_text="No model-scored events available.",
                    )
                with st.expander("Inspect per-class model scores for one event"):
                    inspect_index = st.selectbox(
                        "Model-scored event",
                        range(len(predictions)),
                        format_func=lambda i: (
                            f"{predictions[i].get('flow_id')} · "
                            f"{predictions[i].get('timestamp')} · "
                            f"top={predictions[i].get('top_class')} "
                            f"({predictions[i].get('top_score')})"
                        ),
                        key="ml_inspect_index",
                    )
                    chosen = predictions[inspect_index]
                    score_table = [
                        {
                            "Threat class": threat_class,
                            "Model score": f"{float(chosen.get('scores', {}).get(threat_class, 0.0)):.3f}",
                            "Threshold": f"{float(scoring.get('thresholds', {}).get(threat_class) or 0.0):.3f}",
                            "Flagged": "yes" if threat_class in (chosen.get("predicted_classes") or []) else "no",
                        }
                        for threat_class in THREAT_ORDER
                    ]
                    render_table(
                        [
                            {"key": "Threat class", "label": "Threat class"},
                            {"key": "Model score", "label": "Model score", "align": "num"},
                            {"key": "Threshold", "label": "Threshold", "align": "num"},
                            {"key": "Flagged", "label": "Flagged"},
                        ],
                        score_table,
                        max_height=260,
                    )
                    st.caption(
                        f"Top: `{chosen.get('top_class')}` · flagged classes: "
                        f"{chosen.get('predicted_classes') or []} · semantics: "
                        f"`{scoring.get('confidence_semantics', 'unknown')}` · "
                        f"feature coverage: `{chosen.get('feature_coverage')}`"
                    )
            st.download_button(
                "Download simulation report JSON",
                data=json.dumps(report, indent=2, sort_keys=True),
                file_name="diodeguard_ml_simulation_report.json",
                mime="application/json",
                icon=":material/download:",
                key="download_ml_report",
            )

# ------------------------------------------------------------------ Benchmark & Safety
with tab_benchmark:
    panel_header(
        "gauge",
        "Local replay benchmark",
        "Benchmark runs are local replay measurements on this machine and the loaded input only; "
        "they are never production throughput claims.",
    )
    with panel("bench"):
        st.code("python scripts/benchmark.py --input data/demo_flows.jsonl", language=None)
        bench_label = (
            "Run local benchmark on loaded events"
            if active_controller is not None and active_controller.events
            else "Run local benchmark on demo fixture"
        )
        if st.button(
            bench_label,
            icon=":material/speed:",
            key="btn_run_benchmark",
        ):
            try:
                if active_controller is not None and active_controller.events:
                    benchmark_source: object = [
                        json.dumps(event, separators=(",", ":"), sort_keys=True)
                        for event in active_controller.events
                    ]
                else:
                    benchmark_source = DEMO_PATH
                st.session_state.benchmark_report = run_benchmark(
                    benchmark_source, source_id="dashboard-benchmark"
                )
            except Exception as exc:  # noqa: BLE001 - surface benchmark errors in dashboard
                render_banner(
                    "danger",
                    "alert-circle",
                    f"<strong>Benchmark could not run</strong> · {esc(exc)}",
                )
        report = st.session_state.benchmark_report
        if report:
            bench_cols = st.columns(4)
            bench_cols[0].metric("Events/sec", f"{report.get('events_per_second')}")
            bench_cols[1].metric(
                "p95 latency (ms)", f"{report.get('event_processing_latency_ms_p95')}"
            )
            bench_cols[2].metric("Represented Mbps", str(report.get("represented_mbps")))
            bench_cols[3].metric("Peak memory (KB)", f"{report.get('peak_memory_kb')}")
            with st.expander("Full benchmark report JSON", expanded=False):
                render_json_block(report)
        else:
            render_empty(
                "gauge",
                "No benchmark run yet in this session.",
                "Run the local benchmark to measure events per second, p95 latency, represented "
                "Mbps, and peak memory on this machine.",
            )

    st.markdown('<div style="height:14px"></div>', unsafe_allow_html=True)
    panel_header(
        "shield-check",
        "Safety boundary contract",
        "Machine-enforced passive, read-only guarantees exposed by diodeguard.safety.",
    )
    safety_cols = st.columns(4)
    safety_cards = [
        ("Passive only", "passive_only", "lock", "No probes, handshakes, or return path."),
        ("Read-only ingest", "read_only_ingest", "shield-check", "Inputs are never modified or blocked."),
        ("No decryption", "no_decryption", "eye-off", "TLS/DNS metadata only; payload discarded."),
        (
            "LLM-independent core",
            "core_detection_independent_of_llm",
            "cpu",
            "Copilot never drives detection.",
        ),
    ]
    for col, (title, key, icon_name, text) in zip(safety_cols, safety_cards):
        with col:
            st.markdown(
                f'<div class="dg-card"><div class="dg-card-icon ok">{icon(icon_name, 16)}</div>'
                f'<div><span class="dg-card-step">Control</span><h4>{esc(title)}</h4>'
                f"<p>{esc(text)}</p>"
                f'<p class="dg-card-meta">{esc(key)} = {esc(SAFETY.get(key))}</p></div></div>',
                unsafe_allow_html=True,
            )
    with st.expander("Machine-readable safety summary"):
        render_json_block(SAFETY)

# ------------------------------------------------------------------ footer
st.markdown(
    '<div class="dg-footer">'
    "<div><strong>DiodeGuard prototype</strong> · passive metadata only · synthetic replay and "
    "simulation metrics are not field accuracy or production capacity.</div>"
    f'<div class="dg-footer-flags">passive_only={SAFETY["passive_only"]} · '
    f'no_decryption={SAFETY["no_decryption"]} · '
    f'no_active_probing={SAFETY["no_active_probing"]}</div>'
    "</div>",
    unsafe_allow_html=True,
)

if (
    ui_mode == "replay"
    and active_controller is not None
    and st.session_state.running
    and not active_controller.finished
):
    time.sleep(tick_delay)
    st.rerun()

# Live spool polling for diode-fed enclaves: rerun on an interval; the
# passive-snapshot signature (path + size + mtime) rebuilds the controller
# only when the local file actually changed. Local file reads only.
if (
    ui_mode in ("passive", "passive_error")
    and st.session_state.get("passive_auto_refresh")
):
    time.sleep(int(st.session_state.get("passive_refresh_seconds", 5) or 5))
    st.rerun()
