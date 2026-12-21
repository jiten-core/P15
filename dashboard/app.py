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
from diodeguard.models.simulation import score_bundle_records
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
if "dg_light_mode" not in st.session_state:
    try:
        st.session_state["dg_light_mode"] = str(st.query_params.get("theme", "")).lower() == "light"
    except Exception:
        st.session_state["dg_light_mode"] = False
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


def _short_ip(value: object) -> str:
    text = str(value or "")
    if len(text) <= 18 or ":" not in text:
        return text
    return f"{text[:9]}…{text[-6:]}"


def style_figure(figure: go.Figure, *, height: int = 300) -> go.Figure:
    figure.update_layout(
        template="plotly_white" if LIGHT_MODE else "plotly_dark",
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


def _sparkline_svg(points: list[float], kind: str = "area") -> str:
    if not points:
        return '<div class="dg-spark-empty">no series data</div>'
    w, h = 220, 38
    lo = 0.0
    hi = max(max(points), 1e-6)
    span = max(hi - lo, 1e-6)
    n = len(points)
    if kind == "bars":
        gap = 2.0
        bw = max(2.0, (w - gap * max(n - 1, 0)) / max(n, 1))
        bars = []
        for i, v in enumerate(points):
            bh = max(2.0, (v - lo) / span * (h - 4))
            x = i * (bw + gap)
            y = h - bh
            bars.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bw:.1f}" height="{bh:.1f}" rx="1.5" fill="var(--dg-text)" opacity="0.82"/>')
        return f'<svg class="dg-spark" viewBox="0 0 {w} {h}" preserveAspectRatio="none">{"".join(bars)}</svg>'
    if kind == "dots":
        dots = []
        for i, v in enumerate(points):
            x = (w / 2) if n == 1 else (i / (n - 1)) * (w - 8) + 4
            y = h - 4 - ((v - lo) / span) * (h - 10)
            dots.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="2.6" fill="var(--dg-text)" opacity="0.86"/>')
        return f'<svg class="dg-spark" viewBox="0 0 {w} {h}" preserveAspectRatio="none">{"".join(dots)}</svg>'
    coords = []
    for i, v in enumerate(points):
        x = (w / 2) if n == 1 else (i / (n - 1)) * w
        y = h - 2 - ((v - lo) / span) * (h - 6)
        coords.append(f"{x:.1f},{y:.1f}")
    line_pts = " ".join(coords)
    area_pts = f"0,{h} {line_pts} {w},{h}"
    return (
        f'<svg class="dg-spark" viewBox="0 0 {w} {h}" preserveAspectRatio="none">'
        f'<polygon points="{area_pts}" fill="var(--dg-text)" opacity="0.12"/>'
        f'<polyline points="{line_pts}" fill="none" stroke="var(--dg-text)" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>'
        "</svg>"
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
            f'<div class="dg-kpi-row">'
            f'<div class="dg-kpi-tile">{icon(str(item.get("icon", "dot")), 18)}</div>'
            f'<div class="dg-kpi-body">'
            f'<div class="dg-kpi-label">{esc(item.get("label", ""))}</div>'
            f'<div class="dg-kpi-value">{esc(item.get("value", "—"))}{suffix}</div>'
            f'<div class="dg-kpi-sub">{tone_cls}{esc(item.get("sub", ""))}</div>'
            f'</div></div>'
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
    st.markdown(
        f'<div class="dg-side-brand"><span class="dg-side-brand-mark">{icon("shield-check", 17)}</span>'
        '<div><div class="dg-side-brand-name">DiodeGuard</div>'
        '<div class="dg-side-brand-sub">Passive Console</div></div></div>',
        unsafe_allow_html=True,
    )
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

    _spool_suffixes = {
        ".pcap", ".pcapng", ".cap", ".jsonl", ".ndjson",
        ".log", ".zeek", ".nf", ".netflow", ".nfv5", ".nfv9",
        ".nfv10", ".ipfix", ".sflow", ".sf",
    }
    _spool_dir = ROOT / "var" / "spool"
    _spool_candidates = (
        sorted(
            (p for p in _spool_dir.iterdir() if p.is_file() and p.suffix.lower() in _spool_suffixes),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if _spool_dir.is_dir()
        else []
    )
    if _spool_candidates:
        _latest_spool = _spool_candidates[0]
        if st.button(
            f"Load live spool ({_latest_spool.name})",
            icon=":material/radar:",
            key="btn_latest_spool",
            width="stretch",
            help=(
                f"Loads the newest passive capture/export in var/spool/: {_latest_spool.name}. "
                "Feed this folder using scripts/capture_spool.py or a data-diode mirror."
            ),
        ):
            st.session_state["source_choice"] = SRC_LOCAL
            st.session_state["local_path_input"] = str(_latest_spool)
            st.session_state["local_format"] = "auto"
            st.session_state["source_label_local"] = f"spool:{_latest_spool.stem}"
            st.session_state["dg_demo_finish"] = True
            st.rerun()

    _corpus_pcap = ROOT / "var" / "corpus" / "heavy_labeled.pcap"
    if _corpus_pcap.is_file():
        if st.button(
            "Load heavy labeled corpus",
            icon=":material/dataset:",
            key="btn_heavy_corpus",
            width="stretch",
            help=(
                "Loads var/corpus/heavy_labeled.pcap (RFC 5737 wire-format heavy corpus "
                "generated by scripts/make_heavy_corpus.py, capped at 5,000 events in the UI)."
            ),
        ):
            st.session_state["source_choice"] = SRC_LOCAL
            st.session_state["local_path_input"] = str(_corpus_pcap)
            st.session_state["local_format"] = "auto"
            st.session_state["source_label_local"] = "heavy-corpus"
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
                    f"`{cached['filename']}` · {cached['size_bytes']:,} B · "
                    f"{format_display_name(local_detected)} · SHA-256 `{cached['sha256'][:12]}…`"
                )
    elif source_choice == SRC_PASSIVE:
        passive_configured = os.environ.get("DIODEGUARD_PASSIVE_ADAPTER")
        if passive_configured and Path(passive_configured).exists():
            replay_source_label = st.text_input(
                "Passive source label", value="passive-adapter", key="passive_source_label"
            )
            st.caption(f"Input: `{passive_configured}`")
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
            st.code(
                '$env:DIODEGUARD_PASSIVE_ADAPTER = "C:\\captures\\mirror.pcapng"',
                language=None,
            )
    else:  # alert review
        alert_path_input = st.text_input(
            "Alert JSONL path", value="alerts.jsonl", key="alert_path_input"
        )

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
            st.session_state.copilot_result = None
            st.rerun()

        with st.expander("Advanced replay", expanded=False):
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

    multi_sensor_only = st.toggle(
        "Multi-sensor only",
        value=False,
        key="dg_multi_sensor_only",
        help="Show only incidents confirmed by 2+ passive sensors (e.g. DG+S, DG+Z+S).",
    )
    st.divider()
    st.markdown(
        '<div class="dg-side-footer"><b>0 sockets · 0 payloads stored</b><br>'
        'Read-only enclave · no return path</div>',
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

from dashboard.logic import (
    read_real_sensor_status as _read_sensor_status,
    sensor_badge as _sensor_badge,
)
from diodeguard.correlator import correlate_alerts as _correlate_top
from diodeguard.policy import (
    AllowlistPolicy as _AllowlistPolicy,
    VALID_TRIAGE_LABELS as _VALID_TRIAGE_LABELS,
    alert_feedback_key as _alert_feedback_key,
    append_feedback as _append_feedback,
    latest_feedback_map as _latest_feedback_map,
)
_allowlist_path = ROOT / "var" / "allowlist.json"
_feedback_path = ROOT / "var" / "state" / "feedback.jsonl"
_active_policy = _AllowlistPolicy.load(_allowlist_path)
_feedback_map = _latest_feedback_map(_feedback_path)
_allow_rule_count = (
    len(_active_policy.cidrs)
    + len(_active_policy.domains)
    + len(_active_policy.ports)
    + len(_active_policy.ja4s)
)
_tagged_all = _active_policy.apply_to_alerts(alerts) if alerts else []
_muted_policy_count = sum(1 for a in _tagged_all if a.get("policy_status") == "suppressed_by_policy")

_correlated_alerts = _correlate_top(alerts, [], window_seconds=60.0) if alerts else []
if multi_sensor_only:
    filtered_alerts = [
        a for a in filtered_alerts
        if int(a.get("tool_agreement_count") or 1) >= 2
    ]
_confirmed_total = sum(1 for a in filtered_alerts if int(a.get("tool_agreement_count") or 1) >= 2)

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

_real_sensors = _read_sensor_status(ROOT)
_sensor_dots_html = "".join(
    f'<span class="dg-sensor-item"><span class="dg-dot {esc(s["tone"])}"></span>'
    f'{esc(s["label"])} <b>{esc(s["value"])}</b></span>'
    for s in _real_sensors
)
_tb_left, _tb_right = st.columns([11.5, 0.7])
with _tb_left:
    st.markdown(
        '<div class="dg-appbar">'
        '<div class="dg-brand-text">'
        f'<span class="dg-brand-icon">{icon("shield", 16)}</span>'
        '<span class="dg-brand-name">DiodeGuard</span>'
        f'<span class="dg-mode"><span class="{mode_dot_cls}"></span>{esc(mode_label)}</span>'
        f'<span class="dg-sensor-strip">{_sensor_dots_html}</span>'
        "</div>"
        '<div class="dg-appbar-right">'
        f'<span class="dg-badge">{icon("lock", 12)}PASSIVE · NO DECRYPT · READ-ONLY</span>'
        "</div></div>",
        unsafe_allow_html=True,
    )
with _tb_right:
    if st.button(
        "",
        icon=":material/dark_mode:" if LIGHT_MODE else ":material/light_mode:",
        key="btn_theme_toggle",
        help="Switch to dark mode" if LIGHT_MODE else "Switch to light mode",
        width="stretch",
    ):
        new_mode = not LIGHT_MODE
        st.session_state["dg_light_mode"] = new_mode
        try:
            st.query_params["theme"] = "light" if new_mode else "dark"
        except Exception:
            pass
        st.rerun()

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
            "<strong>Viewing latest 5,000 events in dashboard</strong> · capture continues streaming in the background.",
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
    _ent_mbps = entity_summary(history)["represented_mbps"] if history else 0.0
    _suppressed_cnt = int((metrics.get("deduplication") or {}).get("suppressed", 0))
    _parse_errs = int(metrics.get("parse_errors", 0))
    _dropped_ev = int(metrics.get("dropped_events", 0))
    _bounded_ev = int((metrics.get("features") or {}).get("events", 0))
    render_kpi_grid(
        [
            {
                "icon": "activity",
                "label": "Throughput",
                "value": f"{events_per_sec:,.0f} pkt/s",
                "sub": f"{_ent_mbps:,.4f} Mbps observed",
            },
            {
                "icon": "database",
                "label": "Packets seen",
                "value": f"{processed:,} / {total_events:,}",
                "sub": f"{_parse_errs:,} parse errors · {_dropped_ev:,} dropped",
            },
            {
                "icon": "alert-triangle",
                "label": "Active alerts",
                "value": f"{len(alerts):,}",
                "sub": f"{_confirmed_total:,} multi-sensor · {_suppressed_cnt:,} suppressed",
                "tone": "danger" if high_critical else "",
            },
            {
                "icon": "shield-check",
                "label": "False-pos guard",
                "value": "Allowlist ON" if _allow_rule_count else "Allowlist idle",
                "sub": f"{_allow_rule_count} rule(s) · {_muted_policy_count} muted",
            },
            {
                "icon": "clock",
                "label": "Last latency",
                "value": f"{last_ms:.2f} ms",
                "sub": f"bounded {_bounded_ev:,} ev · lag {pending:,}",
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

# ------------------------------------------------------------------ Auto-ML advisory cache
def _resolve_default_bundle() -> Path | None:
    """Automatically select the best trained bundle on disk (no user picker)."""
    for candidate in (
        ROOT / "models_bundle",
        ROOT / "var" / "datasets" / "models_bundle_iot23",
        ROOT / "var" / "corpus" / "models_bundle_heavy",
    ):
        if (candidate / "bundle.json").is_file():
            return candidate
    return None


_auto_ml_on = st.session_state.get("dg_auto_ml_badge", True)
_auto_ml_bundle_dir = _resolve_default_bundle()
_auto_ml_by_flow: dict[str, dict] = {}
_auto_ml_result: dict | None = None
_auto_ml_status = "off"
if _auto_ml_on and _auto_ml_bundle_dir is not None and history:
    _auto_ml_sig = (
        str(_auto_ml_bundle_dir),
        (_auto_ml_bundle_dir / "bundle.json").stat().st_mtime_ns,
        len(history),
        str(history[-1].get("flow_id") if history else ""),
        len(history) if len(history) <= 500 else 500,
    )
    _auto_ml_cache = st.session_state.get("_dg_auto_ml_cache")
    if isinstance(_auto_ml_cache, dict) and _auto_ml_cache.get("sig") == _auto_ml_sig:
        _auto_ml_by_flow = _auto_ml_cache["by_flow"]
        _auto_ml_result = _auto_ml_cache.get("result")
        _auto_ml_status = _auto_ml_cache["status"]
    else:
        try:
            _auto_bundle = ModelBundle.load(_auto_ml_bundle_dir)
            _sample_rows = list(history)[:500]
            _auto_ml_result = score_bundle_records(_auto_bundle, _sample_rows)
            for _pred in _auto_ml_result.get("predictions") or []:
                _fid = _pred.get("flow_id")
                if _fid:
                    _auto_ml_by_flow[str(_fid)] = _pred
            _flagged_n = int(_auto_ml_result.get("records_flagged", 0))
            _auto_ml_status = f"{_auto_ml_bundle_dir.name} ({_flagged_n}/{len(_sample_rows)} flagged)"
            st.session_state["_dg_auto_ml_cache"] = {
                "sig": _auto_ml_sig,
                "by_flow": _auto_ml_by_flow,
                "result": _auto_ml_result,
                "status": _auto_ml_status,
            }
        except Exception:
            _auto_ml_status = "unavailable"
elif _auto_ml_bundle_dir is not None:
    _auto_ml_status = f"{_auto_ml_bundle_dir.name} (idle)"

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
        from dashboard.logic import (
            peak_spike_annotation as _peak_spike,
            threat_analysis_cards as _threat_cards,
        )
        from diodeguard.exporters import format_advisory_mitigation as _fmt_mitig
        from diodeguard.schema import MITRE_ATTACK as _MON_MITRE

        # ---- Middle Row (1440x900 above the fold): Combined Traffic + Alert Timeline | Multi-Sensor Consensus Feed ----
        mid_left, mid_right = st.columns([1.45, 1.0])
        with mid_left:
            with panel("combined_timeline"):
                _tl_hdr, _tl_win = st.columns([3.0, 1.0])
                with _tl_hdr:
                    panel_header(
                        "activity",
                        "Live alert & traffic timeline",
                        "Smoothed rate curve with severity-coded alert markers.",
                    )
                with _tl_win:
                    _win_label = st.selectbox(
                        "Window",
                        ["All", "Last 15m", "Last 5m", "Last 1m"],
                        index=0,
                        key="mon_timeline_window",
                        label_visibility="collapsed",
                    )
                _win_secs = {"All": None, "Last 15m": 900.0, "Last 5m": 300.0, "Last 1m": 60.0}[_win_label]
                _mon_rate = rate_series(history, bucket_seconds=5.0) if history else []
                _pts = timeline_points(filtered_alerts)
                if _win_secs is not None:
                    _epochs = [p["epoch"] for p in _mon_rate if p.get("epoch") is not None] + [
                        p["epoch"] for p in _pts if p.get("epoch") is not None
                    ]
                    if _epochs:
                        _cutoff = max(_epochs) - _win_secs
                        _mon_rate = [p for p in _mon_rate if p.get("epoch") is None or p["epoch"] >= _cutoff]
                        _pts = [p for p in _pts if p.get("epoch") is None or p["epoch"] >= _cutoff]
                _comb = go.Figure()
                if _mon_rate:
                    _rx = [
                        datetime.fromtimestamp(p["epoch"], tz=timezone.utc).isoformat()
                        if p.get("epoch") is not None else p.get("timestamp")
                        for p in _mon_rate
                    ]
                    _ry = [float(p["events_per_second"]) for p in _mon_rate]
                    _comb.add_trace(go.Scatter(
                        x=_rx,
                        y=_ry,
                        mode="lines",
                        fill="tozeroy",
                        fillcolor=PLOT_ACCENT_FILL,
                        line={"color": PLOT_ACCENT, "width": 2.2, "shape": "spline", "smoothing": 0.65},
                        name="Traffic (ev/s)",
                        yaxis="y",
                        hovertemplate="%{x}<br><b>%{y:.1f} ev/s</b><extra></extra>",
                    ))
                    if len(_mon_rate) >= 3:
                        _peak = _peak_spike(_mon_rate, filtered_alerts)
                        if _peak and float(_peak.get("events_per_second") or 0) > 0:
                            _py = float(_peak["events_per_second"])
                            _peak_match = next(
                                (p for p in _mon_rate if p.get("timestamp") == _peak.get("timestamp")),
                                None,
                            )
                            _px = (
                                datetime.fromtimestamp(_peak_match["epoch"], tz=timezone.utc).isoformat()
                                if _peak_match and _peak_match.get("epoch") is not None
                                else _peak.get("timestamp")
                            )
                            _ptxt = (
                                f"Peak {_py:.1f} ev/s · {_peak['threat_class']}"
                                if _peak.get("threat_class")
                                else f"Peak {_py:.1f} ev/s"
                            )
                            _comb.add_annotation(
                                x=_px,
                                y=_py,
                                text=_ptxt,
                                showarrow=True,
                                arrowhead=2,
                                arrowsize=0.8,
                                arrowcolor=PLOT_NEUTRAL,
                                ax=0,
                                ay=-26,
                                bgcolor=PLOT_SURFACE,
                                bordercolor=PLOT_BORDER,
                                borderwidth=1,
                                font={"size": 10.5, "color": PLOT_TEXT},
                            )
                for _sev in SEVERITY_ORDER + sorted(
                    {str(p.get("severity")) for p in _pts} - set(SEVERITY_ORDER)
                ):
                    _sub = [p for p in _pts if str(p.get("severity")) == _sev]
                    if not _sub:
                        continue
                    _comb.add_trace(go.Scatter(
                        x=[
                            datetime.fromtimestamp(p["epoch"], tz=timezone.utc).isoformat()
                            if p.get("epoch") is not None else p.get("timestamp")
                            for p in _sub
                        ],
                        y=[float(p.get("confidence") or 0.0) for p in _sub],
                        mode="markers",
                        name=_sev.title(),
                        yaxis="y2" if _mon_rate else "y",
                        marker={
                            "size": [10 + 9 * float(p.get("confidence") or 0.0) for p in _sub],
                            "color": SEVERITY_COLORS.get(_sev, PLOT_NEUTRAL),
                            "symbol": SEVERITY_SYMBOLS.get(_sev, "circle"),
                            "line": {"width": 1.3, "color": PLOT_SURFACE},
                        },
                        text=[
                            f"{p.get('threat_class')} · {p.get('flow_id')} · conf={p.get('confidence')}"
                            for p in _sub
                        ],
                        hoverinfo="text+x",
                    ))
                style_figure(_comb, height=275)
                legend_top(_comb)
                _comb.update_layout(
                    margin={"l": 10, "r": 12, "t": 26, "b": 10},
                    xaxis_title="Event time (UTC)",
                    xaxis={"showgrid": False},
                    yaxis={
                        "title": "ev/s" if _mon_rate else "confidence",
                        "rangemode": "tozero",
                        "title_font": {"color": PLOT_TEXT},
                    },
                    xaxis_title_font={"color": PLOT_TEXT},
                    hovermode="closest",
                )
                if _mon_rate:
                    _comb.update_layout(
                        yaxis2={
                            "title": "conf",
                            "overlaying": "y",
                            "side": "right",
                            "range": [0, 1.08],
                            "showgrid": False,
                            "tickfont": {"color": PLOT_FAINT},
                            "title_font": {"color": PLOT_TEXT},
                        }
                    )
                _comb.update_xaxes(tickformat="%H:%M:%S", hoverformat="%Y-%m-%d %H:%M:%S UTC")
                show_figure(_comb)

        with mid_right:
            with panel("consensus_feed"):
                panel_header(
                    "list",
                    "Multi-sensor consensus feed",
                    "Real sensor correlation badges (DG = DiodeGuard, Z = Zeek, S = Suricata).",
                )
                _SHORT_CLASS = {
                    "encrypted_session_anomaly": "tls_anom",
                    "dga_dns_tunnelling": "dga_dns",
                    "data_exfiltration": "exfil",
                    "reconnaissance": "recon",
                    "c2_beaconing": "c2_beacon",
                    "ddos": "ddos",
                }
                _feed_rows = [
                    {
                        "Time": str(a.get("timestamp") or "")[11:19],
                        "Class": str(a.get("threat_class") or ""),
                        "Sensors": _sensor_badge(a),
                        "Confirmed": int(a.get("tool_agreement_count") or 1) >= 2,
                        "Severity": a.get("severity"),
                    }
                    for a in list(reversed(filtered_alerts))[:6]
                ]
                render_table(
                    [
                        {"key": "Time", "label": "Time", "cls": "mono"},
                        {
                            "key": "Class",
                            "label": "Class",
                            "cls": "mono",
                            "render": lambda v, _r: (
                                f'<span title="{esc(v)}">{esc(_SHORT_CLASS.get(str(v), str(v)))}</span>'
                            ),
                        },
                        {
                            "key": "Sensors",
                            "label": "Sensors",
                            "render": lambda v, r: (
                                f'<span class="dg-consent-pill{" confirmed" if r.get("Confirmed") else ""}">{esc(v)}</span>'
                            ),
                        },
                        {"key": "Severity", "label": "Sev", "render": lambda v, _r: badge_html(v)},
                    ],
                    _feed_rows,
                    max_height=260,
                    empty_text="No consensus alerts.",
                )

        # ---- Bottom Row: 6-Class MITRE Sparklines (3x2) | Selected Incident · Advisory Action ----
        bot_left, bot_right = st.columns([1.45, 1.0])
        with bot_left:
            _cards = _threat_cards(history, filtered_alerts)
            _card_html = "".join(
                f'<div class="dg-threat-card">'
                f'<div class="dg-threat-head">'
                f'<span class="dg-threat-title">'
                f'<span class="dg-dot {"sev-" + c["severity"] if c["severity"] != "none" else ""}"></span>'
                f'{esc(c["title"])}</span>'
                f'<span class="dg-threat-mitre">{esc(c["mitre"])}</span></div>'
                + _sparkline_svg(c.get("spark_points") or [], str(c.get("spark_kind") or "area"))
                + f'<div class="dg-threat-row"><span>Alerts</span><b>{c["alerts"]:,}</b></div>'
                f'<div class="dg-threat-row"><span>{esc(c["metrics"][0][0])}</span><b>{esc(c["metrics"][0][1])}</b></div>'
                f'</div>'
                for c in _cards
            )
            st.markdown(f'<div class="dg-threat-grid compact">{_card_html}</div>', unsafe_allow_html=True)

        with bot_right:
            with panel("selected_incident"):
                panel_header(
                    "shield-check",
                    "Selected incident · advisory action",
                    "Inline triage & offline rule chips. Never auto-executed.",
                )
                _inc = filtered_alerts[-1]
                _inc_flow_id = str(_inc.get("flow_id") or "")
                _inc_hist = next((r for r in history if str(r.get("flow_id") or "") == _inc_flow_id), {})
                _inc_ev = _inc.get("evidence_features") if isinstance(_inc.get("evidence_features"), dict) else {}
                _inc_sport = _inc_hist.get("src_port")
                _inc_dport = _inc_hist.get("dst_port")
                _tuple_txt = (
                    f"{_short_ip(_inc.get('src_ip'))}:{_inc_sport or '-'} → "
                    f"{_short_ip(_inc.get('dst_ip'))}:{_inc_dport or '-'}"
                )
                _inc_mitre = _inc.get("mitre_attack") or _MON_MITRE.get(str(_inc.get("threat_class") or ""), "n/a")
                _ja3 = _inc_hist.get("tls_fingerprint") or _inc_ev.get("tls_fingerprint")
                _ja4 = _inc_hist.get("tls_ja4") or _inc_ev.get("tls_ja4")
                _ja3s = _inc_hist.get("tls_ja3s") or _inc_ev.get("tls_ja3s")
                _chips = [f'<span class="dg-chip privacy">MITRE {esc(_inc_mitre)}</span>']
                if _ja3:
                    _chips.append(f'<span class="dg-chip">JA3: {esc(str(_ja3)[:16])}…</span>')
                if _ja4:
                    _chips.append(f'<span class="dg-chip">JA4: {esc(str(_ja4)[:18])}…</span>')
                if _ja3s:
                    _chips.append(f'<span class="dg-chip">JA3S: {esc(str(_ja3s)[:16])}…</span>')
                _chips.append('<span class="dg-chip privacy">METADATA ONLY · NOT DECRYPTED</span>')
                _inc_fb_key = _alert_feedback_key(_inc)
                _inc_fb = _feedback_map.get(_inc_fb_key)
                _inc_state = _inc_fb["label"] if _inc_fb else "open"
                st.markdown(
                    f'<div class="dg-incident-tuple">{esc(_tuple_txt)}</div>'
                    f'<div style="font-size:11.5px;color:var(--dg-text-3);margin-bottom:4px;">'
                    f'{badge_html(_inc.get("severity"))} &nbsp;<b>{esc(_inc.get("threat_class"))}</b> · '
                    f'flow <code>{esc(_inc_flow_id)}</code> · triage: <code>{esc(_inc_state)}</code></div>'
                    f'<div class="dg-chip-row">{"".join(_chips)}</div>',
                    unsafe_allow_html=True,
                )
                _tb1, _tb2, _tb3 = st.columns(3)
                if _tb1.button("Ack", key="mon_btn_ack", width="stretch"):
                    _append_feedback(_feedback_path, alert=_inc, label="acknowledged", note="Inline monitor ack")
                    st.rerun()
                if _tb2.button("False Pos", key="mon_btn_fp", width="stretch"):
                    _append_feedback(_feedback_path, alert=_inc, label="false_positive", note="Inline monitor FP")
                    st.rerun()
                if _tb3.button("Escalate", key="mon_btn_esc", width="stretch"):
                    _append_feedback(_feedback_path, alert=_inc, label="escalated", note="Inline monitor escalate")
                    st.rerun()

                st.caption("Offline Mitigation Pack (Not Auto-Executed)")
                _adv = _fmt_mitig(_inc)
                _mc_r1 = st.columns(2)
                _mc_r1[0].download_button("nftables", data=_adv["suggested_nftables"], file_name="advisory.nft", mime="text/plain", key="mon_dl_nft", width="stretch")
                _mc_r1[1].download_button("iptables", data=_adv["suggested_iptables"], file_name="advisory_ipt.sh", mime="text/plain", key="mon_dl_ipt", width="stretch")
                _mc_r2 = st.columns(2)
                _mc_r2[0].download_button("Suricata", data=_adv["suggested_suricata"], file_name="advisory.rules", mime="text/plain", key="mon_dl_suri", width="stretch")
                _mc_r2[1].download_button("WinFW", data=_adv["suggested_windows_firewall"], file_name="advisory_fw.ps1", mime="text/plain", key="mon_dl_win", width="stretch")

# ------------------------------------------------------------------ Alerts & Evidence
with tab_alerts:
    _suri_eve_path = ROOT / "var" / "corpus" / "heavy_suricata_eve.json"
    _correlate_on = False
    if _suri_eve_path.is_file() and filtered_alerts:
        _correlate_on = st.toggle(
            "Correlate alerts with passive Suricata eve.json (cross-sensor consensus)",
            value=False,
            key="dg_correlate_suricata",
        )
    if _correlate_on:
        from diodeguard.adapters.suricata import load_suricata_alerts as _load_suri
        from diodeguard.correlator import correlate_alerts as _correlate

        _display_alerts = _correlate(filtered_alerts, _load_suri(_suri_eve_path), window_seconds=60.0)
        _confirmed_cnt = sum(1 for a in _display_alerts if a.get("consensus_tier") == "multi_sensor_confirmed")
        st.caption(
            f"Cross-sensor consensus active: **{_confirmed_cnt}** multi-sensor confirmed incident(s) "
            f"across {len(_display_alerts)} correlated alert(s)."
        )
    else:
        _display_alerts = filtered_alerts
    if not _display_alerts:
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
                import csv as _csv
                import io as _io
                from diodeguard.exporters import CSV_COLUMNS as _CSV_COLS, alert_to_csv_row as _csv_row

                _csv_buf = _io.StringIO()
                _writer = _csv.writer(_csv_buf)
                _writer.writerow(_CSV_COLS)
                for _al in _display_alerts:
                    _writer.writerow(_csv_row(_al))
                st.download_button(
                    "Download filtered CSV",
                    data=_csv_buf.getvalue(),
                    file_name="diodeguard_filtered_alerts.csv",
                    mime="text/csv",
                    icon=":material/table_view:",
                    width="stretch",
                    key="download_filtered_csv",
                )
            _FULL_SHORT_CLASS = {
                "encrypted_session_anomaly": "tls_anom",
                "dga_dns_tunnelling": "dga_dns",
                "data_exfiltration": "exfil",
                "reconnaissance": "recon",
                "c2_beaconing": "c2_beacon",
                "ddos": "ddos",
            }
            feed_records = [
                {
                    "Time": str(a.get("timestamp") or "")[11:19] or str(a.get("timestamp") or ""),
                    "TimestampFull": str(a.get("timestamp") or ""),
                    "Class": a.get("threat_class"),
                    "Severity": a.get("severity"),
                    "Confidence": a.get("confidence"),
                    "Flow": a.get("flow_id"),
                    "Source": _short_ip(a.get("src_ip")),
                    "Destination": _short_ip(a.get("dst_ip")),
                    "Detector": (
                        f"{a.get('detector_id')} ({','.join(a.get('sensor_sources') or [])})"
                        if a.get("tool_agreement_count", 1) >= 2
                        else a.get("detector_id")
                    ),
                }
                for a in _display_alerts
            ]
            render_table(
                [
                    {
                        "key": "Time",
                        "label": "Time",
                        "cls": "mono",
                        "render": lambda v, r: f'<span title="{esc(r.get("TimestampFull", ""))}">{esc(v)}</span>',
                    },
                    {
                        "key": "Class",
                        "label": "Class",
                        "cls": "mono",
                        "render": lambda v, _r: (
                            f'<span title="{esc(v)}">{esc(_FULL_SHORT_CLASS.get(str(v), str(v)))}</span>'
                        ),
                    },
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
            (
                "Evidence detail and optional copilot"
                if os.environ.get("OPENAI_API_KEY")
                else "Evidence detail"
            ),
            "Inspect exact feature values, provenance, confidence semantics, and missing fields.",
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
        _sel_tagged = _active_policy.apply_to_alerts([selected_alert])[0]
        _sel_fb_key = _alert_feedback_key(selected_alert)
        _sel_fb = _feedback_map.get(_sel_fb_key)
        _sel_triage = _sel_fb["label"] if _sel_fb else "open"
        _sel_consensus = selected_alert.get("consensus_tier", "single_sensor")
        from diodeguard.schema import MITRE_ATTACK as _MITRE_ATTACK

        _sel_mitre = selected_alert.get("mitre_attack") or _MITRE_ATTACK.get(
            str(selected_alert.get("threat_class") or ""), "n/a"
        )
        _sel_ml_pred = _auto_ml_by_flow.get(str(selected_alert.get("flow_id") or ""))
        _ml_badge_html = ""
        if _sel_ml_pred:
            _ml_cls = _sel_ml_pred.get("top_class") or "benign"
            _ml_sc = _sel_ml_pred.get("top_score")
            _ml_sc_txt = f" {float(_ml_sc):.2f}" if isinstance(_ml_sc, (int, float)) else ""
            _ml_badge_html = f'<span class="dg-badge">ML {esc(_ml_cls)}{esc(_ml_sc_txt)}</span>'
        st.markdown(
            f'<div class="dg-detail-head">{badge_html(selected_alert.get("severity"))}'
            f'<span class="dg-detail-class">{esc(selected_alert.get("threat_class"))}</span>'
            f'<span class="dg-badge">MITRE {esc(_sel_mitre)}</span>'
            f'{_ml_badge_html}'
            f'<span class="dg-detail-flow">flow <b>{esc(selected_alert.get("flow_id"))}</b>'
            f" · {esc(selected_alert.get('timestamp'))}</span></div>",
            unsafe_allow_html=True,
        )
        detail_items = [
            ("Threat class", selected_alert.get("threat_class")),
            ("Severity", selected_alert.get("severity")),
            ("Confidence", selected_alert.get("confidence")),
            ("Policy / Triage", f"{_sel_tagged['policy_status']} · {_sel_triage}"),
        ]
        detail_html = "".join(
            f'<div class="dg-mini-metric"><div class="dg-mini-metric-label">{esc(lbl)}</div>'
            f'<div class="dg-mini-metric-value">{esc(val)}</div></div>'
            for lbl, val in detail_items
        )
        st.markdown(f'<div class="dg-wrap-grid">{detail_html}</div>', unsafe_allow_html=True)
        with st.expander(f"Analyst triage (local feedback store · current: {_sel_triage})", expanded=False):
            tc1, tc2, tc3 = st.columns([1.4, 2.2, 1.0])
            chosen_label = tc1.selectbox(
                "Triage status",
                list(_VALID_TRIAGE_LABELS),
                index=list(_VALID_TRIAGE_LABELS).index(_sel_triage) if _sel_triage in _VALID_TRIAGE_LABELS else 0,
                key=f"triage_sel_{_sel_fb_key}",
            )
            triage_note = tc2.text_input(
                "Analyst note",
                value=_sel_fb.get("note", "") if _sel_fb else "",
                placeholder="e.g., expected CDN download, confirmed SYN flood",
                key=f"triage_note_{_sel_fb_key}",
            )
            if tc3.button("Save triage", key=f"triage_save_{_sel_fb_key}", width="stretch"):
                _append_feedback(_feedback_path, alert=selected_alert, label=chosen_label, note=triage_note)
                st.success(f"Saved `{chosen_label}` to var/state/feedback.jsonl")
                st.rerun()
            st.caption(
                f"Consensus tier: `{_sel_consensus}` · Policy: `{_sel_tagged['policy_status']}` "
                f"({ _sel_tagged['policy_reason'] or 'no allowlist match' }). "
                "Triage labels stay strictly local in var/state/feedback.jsonl."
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
        with st.expander("Evidence features (JSON)", expanded=False):
            render_json_block(selected_alert.get("evidence_features", {}))

        with st.expander("Mitigation Rules (Advisory — not auto-executed)", expanded=False):
            from diodeguard.exporters import (
                build_mitigation_rule_pack,
                format_advisory_mitigation,
            )

            advisory = format_advisory_mitigation(selected_alert)
            rule_pack = build_mitigation_rule_pack(filtered_alerts)
            mt1, mt2, mt3, mt4 = st.tabs(["nftables", "iptables", "Suricata", "WinFW"])
            with mt1:
                st.code(advisory["suggested_nftables"], language="bash")
                st.download_button("Download full pack (.nft)", data=rule_pack["nftables_script"], file_name="diodeguard_advisory.nft", mime="text/plain", key="dl_nft_pack")
            with mt2:
                st.code(advisory["suggested_iptables"], language="bash")
                st.download_button("Download full pack (.sh)", data=rule_pack["iptables_script"], file_name="diodeguard_advisory_iptables.sh", mime="text/plain", key="dl_ipt_pack")
            with mt3:
                st.code(advisory["suggested_suricata"], language="text")
                st.download_button("Download full pack (.rules)", data=rule_pack["suricata_rules"], file_name="diodeguard_advisory.rules", mime="text/plain", key="dl_suri_pack")
            with mt4:
                st.code(advisory["suggested_windows_firewall"], language="powershell")
                st.download_button("Download full pack (.ps1)", data=rule_pack["windows_firewall_ps1"], file_name="diodeguard_advisory_fw.ps1", mime="text/plain", key="dl_win_pack")

        if os.environ.get("OPENAI_API_KEY"):
            copilot_key = f"{selected_alert.get('flow_id')}:{selected_alert.get('deduplication_key')}"
            cached_copilot = st.session_state.get("copilot_result")
            copilot_summary = (
                cached_copilot.get("result")
                if isinstance(cached_copilot, dict) and cached_copilot.get("key") == copilot_key
                else None
            )
            with st.expander(
                "Analyst copilot (opt-in LLM summary)",
                expanded=copilot_summary is not None,
            ):
                if st.button(
                    "Summarize selected alert",
                    icon=":material/summarize:",
                    key=f"copilot_btn_{abs(hash(copilot_key))}",
                ):
                    api_key = os.environ.get("OPENAI_API_KEY")
                    config = CopilotConfig(enabled=bool(api_key), api_key=api_key)
                    copilot_summary = summarize_alert(selected_alert, config)
                    st.session_state.copilot_result = {"key": copilot_key, "result": copilot_summary}
                if copilot_summary:
                    st.write(copilot_summary.get("summary"))
                    st.caption(f"Uncertainty: {copilot_summary.get('uncertainty', 'not stated')}")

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
        fmt_raw = active_controller.adapter_format if active_controller is not None else "unknown"
        fmt_short_map = {
            "pcap": "PCAP / pcapng",
            "jsonl": "JSONL",
            "zeek": "Zeek TSV/JSON",
            "suricata": "Suricata EVE",
            "netflow": "NetFlow v5/v9",
            "ipfix": "IPFIX v10",
            "sflow": "sFlow v5",
        }
        fmt_name = fmt_short_map.get(str(fmt_raw).lower(), format_display_name(fmt_raw))
        with panel("capture"):
            panel_header(
                "database",
                "Capture and metadata source",
                "Wireshark-compatible passive view: packet and flow headers, DNS question metadata, "
                "and TLS ClientHello/ServerHello JA3/JA4/JA3S metadata only. Payload bytes are never "
                "stored, displayed, or decrypted.",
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
            preset_cols = st.columns(6)
            for p_col, (p_label, p_query) in zip(
                preset_cols,
                [
                    ("All", ""),
                    ("TLS / JA4", "tls"),
                    ("QUIC", "quic"),
                    ("DNS", "dns"),
                    ("SYN", "SYN"),
                    ("TCP", "tcp"),
                ],
            ):
                if p_col.button(p_label, key=f"preset_{p_label}", width="stretch"):
                    st.session_state["capture_metadata_search"] = p_query
                    st.rerun()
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
        filtered_raw_rows: list[dict[str, object]] = []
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
            filtered_raw_rows.append(row)
        with panel("explorer"):
            panel_header(
                "table",
                "Pane 1 · Packet / flow list (Wireshark-style)",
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
                max_height=300,
                empty_text="No metadata records match the current filter.",
            )

        if filtered_raw_rows:
            from dashboard.logic import (
                build_dissection_tree as _build_dissection,
                follow_flow_series as _follow_flow,
            )

            def _ws_kv_html(mapping: dict[str, object]) -> str:
                items = "".join(
                    f'<div class="dg-ws-kv-item"><div class="dg-ws-kv-k">{esc(k)}</div>'
                    f'<div class="dg-ws-kv-v">{esc("—" if v is None else v)}</div></div>'
                    for k, v in mapping.items()
                )
                return f'<div class="dg-ws-kv">{items}</div>'

            _default_pkt_idx = next(
                (i for i, r in enumerate(filtered_raw_rows) if (r.get("alerts") or 0) > 0),
                0,
            )
            with panel("dissector"):
                panel_header(
                    "search",
                    "Pane 2 · Protocol dissection tree (metadata only)",
                    "Select any packet/flow from Pane 1 to expand its Layer 2–7 metadata headers.",
                )
                _pkt_idx = st.selectbox(
                    "Select packet / flow to dissect",
                    range(len(filtered_raw_rows)),
                    index=min(_default_pkt_idx, len(filtered_raw_rows) - 1),
                    format_func=lambda idx: (
                        f"#{idx + 1} · {filtered_raw_rows[idx].get('flow_id')} · "
                        f"{filtered_raw_rows[idx].get('protocol') or '?'} · "
                        f"{filtered_raw_rows[idx].get('src_ip')}:{filtered_raw_rows[idx].get('src_port') or '-'} → "
                        f"{filtered_raw_rows[idx].get('dst_ip')}:{filtered_raw_rows[idx].get('dst_port') or '-'}"
                        + ("  [ALERT]" if (filtered_raw_rows[idx].get("alerts") or 0) > 0 else "")
                    ),
                    key=f"ws_pkt_select_{len(filtered_raw_rows)}_{source_search}",
                )
                _sel_pkt = filtered_raw_rows[_pkt_idx]
                _tree = _build_dissection(_sel_pkt, alerts)

                _compact_kv: dict[str, object] = {}
                _compact_kv.update(_tree["frame"])
                _compact_kv.update(_tree["network"])
                _compact_kv.update(_tree["transport"])
                if _tree["application"]:
                    _compact_kv.update(_tree["application"])
                st.markdown(_ws_kv_html(_compact_kv), unsafe_allow_html=True)

            with panel("privacy_pane"):
                panel_header(
                    "eye-off",
                    "Pane 3 · Privacy proof & linked alert (replaces raw hex dump)",
                    "Unlike Wireshark's hex pane, DiodeGuard discards payload bytes at ingest.",
                )
                st.markdown(
                    '<div class="dg-ws-privacy">'
                    f'{icon("shield-check", 16)}'
                    '<strong>PAYLOAD BYTES DISCARDED</strong>'
                    '<span>metadata_only=True · payload_decrypted=False · payload_bytes_stored=0 · Constraint (b)</span>'
                    '</div>',
                    unsafe_allow_html=True,
                )
                _linked = _tree["linked_alerts"]
                if _linked:
                    from diodeguard.schema import MITRE_ATTACK as _WS_MITRE

                    for _la in _linked:
                        _mcode = _la.get("mitre_attack") or _WS_MITRE.get(str(_la.get("threat_class") or ""), "n/a")
                        st.markdown(
                            f'<div class="dg-detail-head">{badge_html(_la.get("severity"))}'
                            f'<span class="dg-detail-class">{esc(_la.get("threat_class"))}</span>'
                            f'<span class="dg-badge">MITRE {esc(_mcode)}</span>'
                            f'<span class="dg-detail-flow">conf <b>{esc(_la.get("confidence"))}</b>'
                            f' · detector <b>{esc(_la.get("detector_id"))}</b></span></div>',
                            unsafe_allow_html=True,
                        )
                    with st.expander("Linked alert evidence (JSON)", expanded=False):
                        render_json_block(_linked[0].get("evidence_features", {}))
                else:
                    st.caption("No alert fired on this specific packet/flow.")

            with st.expander(
                f"Follow Flow Timing & Sizes (SPLT metadata) · "
                f"{_sel_pkt.get('src_ip')} ↔ {_sel_pkt.get('dst_ip')}",
                expanded=False,
            ):
                _ff = _follow_flow(history, _sel_pkt.get("src_ip"), _sel_pkt.get("dst_ip"))
                _ff_items = [
                    ("Events in stream", f"{_ff['count']:,}"),
                    ("Mean Δt (ms)", f"{_ff['mean_gap_ms']}" if _ff["mean_gap_ms"] is not None else "n/a"),
                    ("Interval CV", f"{_ff['gap_cv']}" if _ff["gap_cv"] is not None else "n/a"),
                    ("Out / In ratio", f"{_ff['out_in_ratio']}" if _ff["out_in_ratio"] is not None else "n/a"),
                ]
                _ff_html = "".join(
                    f'<div class="dg-mini-metric"><div class="dg-mini-metric-label">{esc(lbl)}</div>'
                    f'<div class="dg-mini-metric-value">{esc(val)}</div></div>'
                    for lbl, val in _ff_items
                )
                st.markdown(f'<div class="dg-wrap-grid">{_ff_html}</div>', unsafe_allow_html=True)
                _ff_pts = _ff["points"]
                if _ff_pts:
                    _fc1, _fc2 = st.columns(2)
                    with _fc1:
                        _size_fig = go.Figure(go.Bar(
                            x=[p["index"] for p in _ff_pts],
                            y=[p["signed_bytes"] for p in _ff_pts],
                            marker_color=[
                                PLOT_ACCENT if p["signed_bytes"] >= 0 else PLOT_NEUTRAL
                                for p in _ff_pts
                            ],
                            hovertext=[f"{p['direction']} {p['flow_id']} ({p['bytes_abs']:.0f} B)" for p in _ff_pts],
                            hoverinfo="text+y",
                            name="Signed bytes (+out / -in)",
                        ))
                        style_figure(_size_fig, height=230)
                        _size_fig.update_layout(
                            title="Directional packet sizes (+out / -in)",
                            xaxis_title="Packet index",
                            yaxis_title="Bytes",
                            margin={"l": 8, "r": 8, "t": 34, "b": 8},
                        )
                        show_figure(_size_fig)
                    with _fc2:
                        _gap_pts = [p for p in _ff_pts if p["gap_ms"] is not None]
                        if _gap_pts:
                            _gap_fig = go.Figure(go.Scatter(
                                x=[p["index"] for p in _gap_pts],
                                y=[p["gap_ms"] for p in _gap_pts],
                                mode="lines+markers",
                                line={"color": PLOT_ACCENT, "width": 2},
                                marker={"size": 5},
                                name="Δt (ms)",
                            ))
                            style_figure(_gap_fig, height=230)
                            _gap_fig.update_layout(
                                title="Inter-arrival timing (Δt ms)",
                                xaxis_title="Packet index",
                                yaxis_title="Gap (ms)",
                                margin={"l": 8, "r": 8, "t": 34, "b": 8},
                            )
                            show_figure(_gap_fig)
                        else:
                            st.caption("Need at least 2 timestamped packets to plot inter-arrival gaps.")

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

        with st.expander("Passive capture command", expanded=False):
            st.code(
                "dumpcap -i <mirror-interface> -w D:\\captures\\edge.pcapng\n"
                '$env:DIODEGUARD_PASSIVE_ADAPTER = "D:\\captures\\edge.pcapng"',
                language=None,
            )

# ------------------------------------------------------------------ AI / ML Lab
with tab_ml:
    bundle_dir = _auto_ml_bundle_dir or (ROOT / "models_bundle")
    bundle_manifest_path = bundle_dir / "bundle.json"
    with panel("disk_bundle"):
        panel_header(
            "cpu",
            "Automatic ML Advisory Model",
            "Auto-selected and runs silently on loaded traffic. Rule alerts remain authoritative.",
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
                bundle_cols[0].metric("Classes", f"{len(disk_bundle.models)}")
                bundle_cols[1].metric("Features", f"{len(disk_bundle.feature_names):,}")
                bundle_cols[2].metric(
                    "Macro F1",
                    f"{float(macro.get('f1', 0.0) or 0.0):.3f}" if macro else "—",
                )
                bundle_cols[3].metric(
                    "Training rows",
                    f"{int(disk_report.get('samples', 0) or 0):,}" if disk_report else "—",
                )
                st.caption(
                    f"Active: `{bundle_dir.name}/` · source: {disk_report.get('dataset_source', 'unknown')} · "
                    "not a production accuracy claim."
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
                        "F1": f"{float(validation.get('f1', 0.0) or 0.0):.3f}",
                        "PR-AUC": f"{float(validation.get('pr_auc', 0.0) or 0.0):.3f}",
                        "FPR": f"{float(validation.get('false_positive_rate', 0.0) or 0.0):.3f}",
                        "Threshold": f"{float(artifact.threshold):.3f}",
                    })
                render_table(
                    [
                        {"key": "Threat class", "label": "Threat class"},
                        {"key": "Model", "label": "Model"},
                        {"key": "F1", "label": "F1", "align": "num"},
                        {"key": "PR-AUC", "label": "PR-AUC", "align": "num"},
                        {"key": "FPR", "label": "FPR", "align": "num"},
                        {"key": "Threshold", "label": "Threshold", "align": "num"},
                    ],
                    bundle_rows,
                    max_height=290,
                    empty_text="No model artifacts in this bundle.",
                )
                if _auto_ml_result:
                    flagged_flows = {
                        str(p.get("flow_id"))
                        for p in _auto_ml_result.get("predictions", [])
                        if p.get("flagged")
                    }
                    heuristic_flows = {str(a.get("flow_id")) for a in alerts if a.get("flow_id")}
                    overlap = len(flagged_flows & heuristic_flows)
                    render_banner(
                        "ok",
                        "check-circle",
                        f"<strong>Auto-scored active stream</strong> · "
                        f"{_auto_ml_result.get('records_flagged', 0):,} / "
                        f"{_auto_ml_result.get('records_scored', 0):,} flows flagged · "
                        f"{overlap} overlap with rule alerts ({len(heuristic_flows)} rule flows).",
                    )
                    flagged = [p for p in _auto_ml_result.get("predictions", []) if p.get("flagged")]
                    if flagged:
                        render_table(
                            [
                                {"key": "Time", "label": "Time", "cls": "mono"},
                                {"key": "Flow", "label": "Flow", "cls": "mono"},
                                {"key": "Top class", "label": "Top class"},
                                {"key": "Score", "label": "Score", "align": "num"},
                            ],
                            [
                                {
                                    "Time": str(p.get("timestamp") or "")[11:19],
                                    "Flow": p.get("flow_id"),
                                    "Top class": p.get("top_class"),
                                    "Score": f"{float(p.get('top_score', 0.0) or 0.0):.3f}",
                                }
                                for p in flagged[:15]
                            ],
                            max_height=240,
                        )
        else:
            render_banner(
                "warn",
                "alert-triangle",
                "<strong>No trained bundle found</strong> · add <code>models_bundle/bundle.json</code> to enable advisory ML scoring.",
            )

    # ---- Two-Stage Cascade Telemetry (real measured metrics, zero fake values) ----
    _cascade = metrics.get("cascade") if isinstance(metrics.get("cascade"), dict) else {}
    if _cascade and int(_cascade.get("stage1_evaluated", 0) or 0) > 0:
        with panel("cascade_telemetry"):
            panel_header(
                "zap",
                "Two-Stage Cascade · Math Gate → ML Telemetry",
                "Stage 1 deterministic rules + offline intel run first and bypass ML on hits.",
            )
            _cc = st.columns(4)
            _cc[0].metric("Stage 1 Evaluated", f"{int(_cascade.get('stage1_evaluated', 0)):,}")
            _cc[1].metric("Stage 1 Hits (ML Bypassed)", f"{int(_cascade.get('ml_bypassed', 0)):,}")
            _cc[2].metric("Bypass Rate", f"{float(_cascade.get('ml_bypass_rate_pct', 0.0)):.1f}%")
            _s1_p95 = _cascade.get("stage1_latency_ms_p95")
            _cc[3].metric("Stage 1 p95 Latency", f"{_s1_p95:.3f} ms" if _s1_p95 is not None else "—")

    # ---- Specialized Real-Data Models (pure-JSON GBDT + calibrated IsolationForest) ----
    _dga_rpt_p = ROOT / "var" / "reports" / "dga_gbdt_report.json"
    _exfil_rpt_p = ROOT / "var" / "reports" / "exfil_iforest.json"
    if _dga_rpt_p.is_file() or _exfil_rpt_p.is_file():
        _spec_cols = st.columns(2)
        if _dga_rpt_p.is_file():
            with _spec_cols[0]:
                with panel("dga_gbdt_panel"):
                    _dr = json.loads(_dga_rpt_p.read_text(encoding="utf-8"))
                    _seen = _dr.get("seen_families_val") or {}
                    _lofo = _dr.get("unseen_families_lofo_val") or {}
                    panel_header(
                        "shield-check",
                        "Real DGA GBDT (pure-JSON trees)",
                        f"{int(_dr.get('train_rows', 0)):,} real domains · {_dr.get('trees', 0)} trees · parity Δ={_dr.get('sklearn_vs_pure_python_max_diff', 0)}",
                    )
                    render_table(
                        [
                            {"key": "Split", "label": "Split"},
                            {"key": "Precision", "label": "Prec", "align": "num"},
                            {"key": "Recall", "label": "Rec", "align": "num"},
                            {"key": "F1", "label": "F1", "align": "num"},
                            {"key": "PR-AUC", "label": "PR-AUC", "align": "num"},
                            {"key": "FPR", "label": "FPR", "align": "num"},
                        ],
                        [
                            {
                                "Split": "Seen (21 families)",
                                "Precision": f"{_seen.get('precision', 0):.3f}",
                                "Recall": f"{_seen.get('recall', 0):.3f}",
                                "F1": f"{_seen.get('f1', 0):.3f}",
                                "PR-AUC": f"{_seen.get('pr_auc', 0):.3f}",
                                "FPR": f"{_seen.get('fpr', 0):.4f}",
                            },
                            {
                                "Split": "Unseen LOFO (4 fam)",
                                "Precision": f"{_lofo.get('precision', 0):.3f}",
                                "Recall": f"{_lofo.get('recall', 0):.3f}",
                                "F1": f"{_lofo.get('f1', 0):.3f}",
                                "PR-AUC": f"{_lofo.get('pr_auc', 0):.3f}",
                                "FPR": f"{_lofo.get('fpr', 0):.4f}",
                            },
                        ],
                        max_height=180,
                    )
        if _exfil_rpt_p.is_file():
            with _spec_cols[1]:
                with panel("exfil_if_panel"):
                    _er = json.loads(_exfil_rpt_p.read_text(encoding="utf-8"))
                    _ifm = _er.get("isolation_forest_val") or {}
                    _rum = _er.get("deterministic_rule_val") or {}
                    panel_header(
                        "activity",
                        "Exfil IsolationForest (benign-only)",
                        f"Calibrated FPR ≤ {float(_er.get('target_fpr', 0.01)) * 100:.0f}% · thr={_er.get('calibrated_threshold', '—')}",
                    )
                    render_table(
                        [
                            {"key": "Detector", "label": "Detector"},
                            {"key": "Precision", "label": "Prec", "align": "num"},
                            {"key": "Recall", "label": "Rec", "align": "num"},
                            {"key": "F1", "label": "F1", "align": "num"},
                            {"key": "FPR", "label": "FPR", "align": "num"},
                        ],
                        [
                            {
                                "Detector": "IsolationForest",
                                "Precision": f"{_ifm.get('precision', 0):.3f}",
                                "Recall": f"{_ifm.get('recall', 0):.3f}",
                                "F1": f"{_ifm.get('f1', 0):.3f}",
                                "FPR": f"{_ifm.get('fpr', 0):.4f}",
                            },
                            {
                                "Detector": "Asymmetry Rule",
                                "Precision": f"{_rum.get('precision', 0):.3f}",
                                "Recall": f"{_rum.get('recall', 0):.3f}",
                                "F1": f"{_rum.get('f1', 0):.3f}",
                                "FPR": f"{_rum.get('fpr', 0):.4f}",
                            },
                        ],
                        max_height=180,
                    )

# ------------------------------------------------------------------ Benchmark & Safety
with tab_benchmark:
    panel_header(
        "gauge",
        "Local replay benchmark",
        "Runs live inside this dashboard on the loaded input (no terminal required).",
    )
    with panel("bench"):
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
            bench_items = [
                ("Events/sec", report.get("events_per_second")),
                ("p95 latency (ms)", report.get("event_processing_latency_ms_p95")),
                ("Represented Mbps", report.get("represented_mbps")),
                ("Peak memory (KB)", report.get("peak_memory_kb")),
            ]
            bench_html = "".join(
                f'<div class="dg-mini-metric"><div class="dg-mini-metric-label">{esc(lbl)}</div>'
                f'<div class="dg-mini-metric-value">{esc(val)}</div></div>'
                for lbl, val in bench_items
            )
            st.markdown(f'<div class="dg-wrap-grid">{bench_html}</div>', unsafe_allow_html=True)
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
        "layers",
        "End-to-end streaming architecture (one-way enclave)",
        "Production traffic enters passively through a read-only copy. No return path ever exists.",
    )
    _pipe_steps = [
        ("Step 01", "Read-Only Ingest", "PCAP/pcapng, NetFlow, IPFIX, sFlow, Zeek, Suricata eve.json."),
        ("Step 02", "Metadata & Features", "Event-time windows, sketches, Welford baselines, JA3/JA4/JA3S."),
        ("Step 03", "6 Detectors + ML", "Deterministic rules + optional pure-Python calibrated bundles."),
        ("Step 04", "Forensic Alerts", "SHA-256 prev_hash chain, MITRE tags, dedup, offline rule packs."),
        ("Step 05", "SOC Console", "Monitor, 3-pane Wireshark view, triage feedback, health endpoint."),
    ]
    _pipe_html = "".join(
        f'<div class="dg-pipe-step"><div class="dg-pipe-num">{esc(num)}</div>'
        f'<div class="dg-pipe-title">{esc(title)}</div>'
        f'<div class="dg-pipe-sub">{esc(desc)}</div></div>'
        for num, title, desc in _pipe_steps
    )
    st.markdown(f'<div class="dg-pipeline-strip">{_pipe_html}</div>', unsafe_allow_html=True)

    panel_header(
        "shield-check",
        "Safety Contract",
        "Machine-enforced guarantees from diodeguard.safety.",
    )
    _safety_pills = [
        ("passive_only", SAFETY.get("passive_only")),
        ("read_only_ingest", SAFETY.get("read_only_ingest")),
        ("no_decryption", SAFETY.get("no_decryption")),
        ("no_active_probing", SAFETY.get("no_active_probing")),
        ("no_inline_enforcement", SAFETY.get("no_inline_enforcement")),
        ("llm_independent", SAFETY.get("core_detection_independent_of_llm")),
    ]
    _safety_pills_html = "".join(
        f'<span class="dg-chip privacy">{esc(k)}={esc(v)}</span>'
        for k, v in _safety_pills
    )
    st.markdown(f'<div class="dg-chip-row">{_safety_pills_html}</div>', unsafe_allow_html=True)
    with st.expander("Machine-readable safety summary", expanded=False):
        render_json_block(SAFETY)

    st.markdown('<div style="height:14px"></div>', unsafe_allow_html=True)
    panel_header(
        "lock",
        "Forensic hash-chain verification",
        "Checks SHA-256 prev_hash chaining across an append-only alert JSONL log (chain of custody).",
    )
    _chain_default = str(ROOT / "var" / "alerts_chained.jsonl")
    _chain_input = st.text_input(
        "Alert JSONL path to verify",
        value=_chain_default if (ROOT / "var" / "alerts_chained.jsonl").is_file() else str(ROOT / "alerts.jsonl"),
        key="chain_verify_path",
    )
    if st.button("Verify hash chain", key="btn_verify_chain", icon=":material/verified_user:"):
        from diodeguard.alerts import verify_alert_chain as _verify_chain

        _chain_res = _verify_chain(_chain_input)
        if _chain_res.get("ok"):
            st.success(
                f"Chain intact: {_chain_res['records']} record(s) verified · "
                f"last hash `{str(_chain_res.get('last_hash', ''))[:16]}…`"
            )
        else:
            st.error(
                f"Chain verification failed at record {_chain_res.get('tampered_at')}: "
                f"{_chain_res.get('error', 'mismatch')}"
            )

    _ablation_path = ROOT / "var" / "reports" / "ablation.json"
    if _ablation_path.is_file():
        with st.expander("Rules vs. ML ablation report (var/reports/ablation.json)", expanded=False):
            _ab_data = json.loads(_ablation_path.read_text(encoding="utf-8"))
            render_json_block(_ab_data)

# ------------------------------------------------------------------ footer
st.markdown(
    '<div class="dg-footer">'
    "<div><strong>DiodeGuard</strong> · passive metadata-only monitor · local metrics are not field accuracy claims.</div>"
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
