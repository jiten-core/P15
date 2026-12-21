"""Visual language for the DiodeGuard Streamlit console.

Single source of truth for design tokens, the SVG icon set, chart colours,
and component styles. The rules below are strict and enforced by review:

Colour language
  * Vercel-style light and dark modes share one structure: ``CSS`` defines
    the dark ramp; ``LIGHT_CSS`` (injected when the sidebar light-mode
    toggle is on) redefines every ``--dg-*`` token for light. Plotly tokens
    likewise come from ``PLOT_TOKENS["dark" | "light"]`` so charts flip with
    the toggle on the same rerun.
  * Neutrals only for structure: background, surfaces, borders, and all
    text use one neutral ramp per mode. No blue-tinted slate, no gradients,
    no glows, no tinted washes. Light mode adds one quiet surface shadow
    (``--dg-shadow``); dark mode uses flat borders only.
  * Interactive emphasis is monochrome: selected/active/primary states use
    ``--dg-accent`` (white on black in dark, black on white in light),
    never a hue.
  * Hue is reserved for meaning, and only in small doses: severity dots,
    chart slices/markers (``SEVERITY_COLORS``) and status icon/dot/left
    border (``STATUS_COLORS``). Threat classes never get per-class hues;
    charts use white for the primary series and neutral grey (dashed) for
    the secondary series. Low severity is neutral grey, not a hue.

Icons
  * No emoji, anywhere. Custom HTML uses the inline SVG stroke set below
    (1.8px stroke, round caps, sizes 13-24 only); native Streamlit widgets
    use Material Symbols. One job per icon, always paired with a text label.

Type and space
  * Scale: 11 / 12 / 13 / 14 / 16 / 20 / 26px. Micro labels are 11px
    uppercase with 0.08em tracking; body copy is sentence case. Numerals
    use tabular figures. Spacing follows the 4pt token scale
    (``--dg-space-*``); radii are 6px (controls) and 8px (surfaces).

Motion
  * Short, quiet motion only: 160ms colour/border transitions and a 240ms
    rise-in on surfaces, using ``--dg-ease``. A pulsing dot marks a running
    replay. ``prefers-reduced-motion`` disables all of it.
"""

from __future__ import annotations

import html

# --------------------------------------------------------------------------
# Design tokens shared by CSS and Plotly figures (single source of truth).
# --------------------------------------------------------------------------
SEVERITY_COLORS: dict[str, str] = {
    "critical": "#f26d6d",
    "high": "#e8934a",
    "medium": "#d9b45b",
    "low": "#a1a1aa",
    "unknown": "#6e6e76",
}
LIGHT_SEVERITY_COLORS: dict[str, str] = {
    "critical": "#d92d20",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#666666",
    "unknown": "#999999",
}
STATUS_COLORS: dict[str, str] = {
    "ok": "#5fc98e",
    "warn": "#e0b25f",
    "danger": "#f26d6d",
    "neutral": "#a1a1aa",
}
LIGHT_STATUS_COLORS: dict[str, str] = {
    "ok": "#067647",
    "warn": "#b54708",
    "danger": "#d92d20",
    "neutral": "#666666",
}
PLOT_TOKENS: dict[str, dict[str, str]] = {
    "dark": {
        "accent": "#fafafa",
        "neutral": "#8e8e96",
        "accent_fill": "rgba(250, 250, 250, 0.07)",
        "text": "#a1a1aa",
        "faint": "#6e6e76",
        "title": "#f4f4f5",
        "surface": "#111113",
        "border": "#34343a",
        "hover_bg": "#17171a",
        "hover_text": "#f4f4f5",
        "grid": "rgba(255, 255, 255, 0.06)",
        "axis_line": "rgba(255, 255, 255, 0.10)",
        "class_color": "#d4d4d8",
        "class_benign": "#55555e",
    },
    "light": {
        "accent": "#171717",
        "neutral": "#737373",
        "accent_fill": "rgba(23, 23, 23, 0.06)",
        "text": "#525252",
        "faint": "#737373",
        "title": "#171717",
        "surface": "#ffffff",
        "border": "#d4d4d4",
        "hover_bg": "#171717",
        "hover_text": "#ffffff",
        "grid": "rgba(0, 0, 0, 0.06)",
        "axis_line": "rgba(0, 0, 0, 0.10)",
        "class_color": "#171717",
        "class_benign": "#d4d4d4",
    },
}
PLOT_ACCENT = PLOT_TOKENS["dark"]["accent"]
PLOT_NEUTRAL = PLOT_TOKENS["dark"]["neutral"]
PLOT_ACCENT_FILL = PLOT_TOKENS["dark"]["accent_fill"]
PLOT_TEXT = PLOT_TOKENS["dark"]["text"]
PLOT_FAINT = PLOT_TOKENS["dark"]["faint"]
PLOT_TITLE = PLOT_TOKENS["dark"]["title"]
PLOT_SURFACE = PLOT_TOKENS["dark"]["surface"]
PLOT_BORDER = PLOT_TOKENS["dark"]["border"]
PLOT_HOVER_BG = PLOT_TOKENS["dark"]["hover_bg"]
PLOT_HOVER_TEXT = PLOT_TOKENS["dark"]["hover_text"]
PLOT_GRID = PLOT_TOKENS["dark"]["grid"]
PLOT_AXIS_LINE = PLOT_TOKENS["dark"]["axis_line"]
CLASS_COLOR = PLOT_TOKENS["dark"]["class_color"]
CLASS_BENIGN = PLOT_TOKENS["dark"]["class_benign"]
CLASS_COLOR_LIGHT = PLOT_TOKENS["light"]["class_color"]
CLASS_BENIGN_LIGHT = PLOT_TOKENS["light"]["class_benign"]
FONT_STACK = "Inter, Geist, Segoe UI, system-ui, sans-serif"

CSS = """
<style>
:root {
  --dg-bg: #000000;
  --dg-side: #0a0a0a;
  --dg-surface: #0a0a0a;
  --dg-surface-2: #111111;
  --dg-surface-3: #1a1a1a;
  --dg-border: #262626;
  --dg-border-strong: #383838;
  --dg-border-hover: #525252;
  --dg-text: #ededed;
  --dg-text-2: #a1a1aa;
  --dg-text-3: #737373;
  --dg-accent: #ededed;
  --dg-on-accent: #000000;
  --dg-shadow: none;
  --dg-ok: #5fc98e;
  --dg-warn: #e0b25f;
  --dg-danger: #f26d6d;
  --dg-critical: #f26d6d;
  --dg-high: #e8934a;
  --dg-medium: #d9b45b;
  --dg-low: #a1a1aa;
  --dg-unknown: #737373;
  --dg-space-1: 4px;
  --dg-space-2: 8px;
  --dg-space-3: 12px;
  --dg-space-4: 16px;
  --dg-space-5: 20px;
  --dg-space-6: 24px;
  --dg-space-8: 32px;
  --dg-radius: 8px;
  --dg-radius-sm: 6px;
  --dg-ease: cubic-bezier(0.22, 1, 0.36, 1);
  --dg-dur: 160ms;
  --dg-dur-slow: 240ms;
  --dg-font: "Inter", "Segoe UI", system-ui, -apple-system, BlinkMacSystemFont, sans-serif;
  --dg-mono: "JetBrains Mono", "Cascadia Code", "SFMono-Regular", Consolas, monospace;
}
html, body, .stApp { font-family: var(--dg-font); }
body { -webkit-font-smoothing: antialiased; text-rendering: optimizeLegibility; }
.stApp { background: var(--dg-bg); color: var(--dg-text); font-size: 14px; }
::selection { background: rgba(250, 250, 250, 0.18); }
*::-webkit-scrollbar { width: 10px; height: 10px; }
*::-webkit-scrollbar-thumb { background: var(--dg-surface-3); border: 2px solid var(--dg-bg); border-radius: 6px; }
*::-webkit-scrollbar-thumb:hover { background: var(--dg-border-strong); }
*::-webkit-scrollbar-track { background: transparent; }
header[data-testid="stHeader"] { background: transparent; height: auto; pointer-events: none; }
[data-testid="stToolbar"] { background: transparent; pointer-events: none; }
[data-testid="stToolbarActions"], [data-testid="stAppDeployButton"],
[data-testid="stMainMenu"], #MainMenu, [data-testid="stDecoration"] { display: none !important; }
header[data-testid="stHeader"] [data-testid="stExpandSidebarButton"],
[data-testid="stExpandSidebarButton"],
[data-testid="collapsedControl"] {
  pointer-events: auto; display: inline-flex !important; visibility: visible !important;
  position: fixed; top: 10px; left: 10px; z-index: 999999;
  background: var(--dg-surface); border: 1px solid var(--dg-border-strong);
  border-radius: var(--dg-radius-sm); color: var(--dg-text);
  box-shadow: var(--dg-shadow);
}
.block-container { padding: var(--dg-space-4) var(--dg-space-6) var(--dg-space-8) var(--dg-space-6); max-width: 1480px; }

/* Sidebar */
section[data-testid="stSidebar"] { background: var(--dg-side); border-right: 1px solid var(--dg-border); }
section[data-testid="stSidebar"] > div { padding-top: var(--dg-space-3); }
section[data-testid="stSidebar"] [data-testid="stWidgetLabel"] p {
  color: var(--dg-text-3); font-size: 11px; font-weight: 600;
  letter-spacing: 0.08em; text-transform: uppercase;
}
[data-testid="stWidgetLabel"] p { color: var(--dg-text-2); font-size: 13px; font-weight: 500; }
section[data-testid="stSidebar"] label p { font-size: 13px; color: var(--dg-text-2); }
section[data-testid="stSidebar"] hr { margin: var(--dg-space-4) 0; border-color: var(--dg-border); }
section[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p { font-size: 13px; color: var(--dg-text-2); line-height: 1.55; }
[data-testid="stCaptionContainer"] p { color: var(--dg-text-3); font-size: 12px; line-height: 1.55; }
.dg-side-brand { display: flex; align-items: center; gap: var(--dg-space-2); padding: 0 0 var(--dg-space-3) 0; }
.dg-side-brand-mark {
  width: 28px; height: 28px; border-radius: var(--dg-radius-sm); background: var(--dg-surface-2);
  border: 1px solid var(--dg-border-strong); color: var(--dg-text); flex: none;
  display: flex; align-items: center; justify-content: center;
}
.dg-side-brand-name { font-size: 14px; font-weight: 650; color: var(--dg-text); letter-spacing: -0.01em; line-height: 1.25; }
.dg-side-brand-sub { font-size: 11px; color: var(--dg-text-3); letter-spacing: 0.08em; text-transform: uppercase; font-weight: 600; }
.dg-side-section {
  display: flex; align-items: center; gap: 6px; color: var(--dg-text-2);
  font-size: 11px; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase;
  margin: var(--dg-space-2) 0 var(--dg-space-1) 0;
}
.dg-side-section .dg-icon { color: var(--dg-text-3); }
.dg-side-note {
  display: flex; gap: var(--dg-space-2); align-items: flex-start; color: var(--dg-text-3);
  font-size: 12px; line-height: 1.5; background: var(--dg-surface);
  border: 1px solid var(--dg-border); border-radius: var(--dg-radius); padding: var(--dg-space-3);
}
.dg-side-note .dg-icon { flex: none; color: var(--dg-text-2); margin-top: 1px; }
.dg-side-note strong { display: block; color: var(--dg-text-2); font-weight: 600; margin-bottom: 1px; }

/* App bar: wordmark left, plain status items right. No pill backgrounds. */
.dg-appbar {
  display: flex; align-items: center; gap: var(--dg-space-3); flex-wrap: wrap;
  padding: var(--dg-space-1) 0 var(--dg-space-4) 0; margin-bottom: var(--dg-space-4);
  border-bottom: 1px solid var(--dg-border);
}
.dg-brand-text { display: flex; align-items: baseline; gap: var(--dg-space-2); flex-wrap: wrap; }
.dg-brand-icon { color: var(--dg-text-2); display: inline-flex; align-self: center; }
.dg-brand-name { font-size: 16px; font-weight: 650; letter-spacing: -0.01em; color: var(--dg-text); }
.dg-brand-sep { color: var(--dg-border-hover); font-weight: 400; }
.dg-brand-sub { font-size: 13px; color: var(--dg-text-2); font-weight: 500; }
.dg-appbar-right { margin-left: auto; display: flex; align-items: center; gap: var(--dg-space-3); flex-wrap: wrap; }
.dg-mode { display: inline-flex; align-items: center; gap: 7px; font-size: 13px; font-weight: 600; color: var(--dg-text); white-space: nowrap; }
.dg-mode-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--dg-text-3); flex: none; }
.dg-mode-dot.neutral { background: var(--dg-text-2); }
.dg-mode-dot.ok { background: var(--dg-ok); }
.dg-mode-dot.warn { background: var(--dg-warn); }
.dg-mode-dot.danger { background: var(--dg-danger); }
.dg-mode-dot.live { animation: dg-pulse 1.6s ease-in-out infinite; }
.dg-status-item { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--dg-text-2); white-space: nowrap; }
.dg-status-item .dg-icon { color: var(--dg-text-3); }
.dg-icon { display: inline-block; vertical-align: middle; flex: none; }

/* Source context bar */
.dg-sourcebar {
  display: flex; align-items: flex-start; gap: var(--dg-space-3); padding: var(--dg-space-4);
  background: var(--dg-surface); border: 1px solid var(--dg-border);
  border-left: 2px solid var(--dg-border-strong);
  border-radius: var(--dg-radius); margin-bottom: var(--dg-space-3);
}
.dg-sourcebar.warn { border-left-color: var(--dg-warn); }
.dg-sourcebar.danger { border-left-color: var(--dg-danger); }
.dg-source-icon {
  width: 32px; height: 32px; flex: none; display: flex; align-items: center; justify-content: center;
  border-radius: var(--dg-radius-sm); background: var(--dg-surface-2);
  border: 1px solid var(--dg-border); color: var(--dg-text-2);
}
.dg-sourcebar.warn .dg-source-icon { color: var(--dg-warn); }
.dg-sourcebar.danger .dg-source-icon { color: var(--dg-danger); }
.dg-source-copy { min-width: 0; flex: 1; }
.dg-source-title { font-weight: 600; color: var(--dg-text); font-size: 14px; line-height: 1.35; }
.dg-source-detail { color: var(--dg-text-2); font-size: 13px; line-height: 1.55; margin-top: 2px; }
.dg-source-detail code {
  font-family: var(--dg-mono); font-size: 12px; color: var(--dg-text);
  background: var(--dg-surface-2); border: 1px solid var(--dg-border);
  border-radius: 5px; padding: 1px 6px; overflow-wrap: anywhere;
}
.dg-source-meta { display: flex; flex-wrap: wrap; gap: var(--dg-space-1) var(--dg-space-4); margin-top: var(--dg-space-2); }
.dg-meta-tag {
  display: inline-flex; align-items: baseline; gap: 6px; font-size: 11px; color: var(--dg-text-3);
  letter-spacing: 0.06em; text-transform: uppercase; font-weight: 600; white-space: nowrap;
}
.dg-meta-tag b {
  color: var(--dg-text-2); font-weight: 500; letter-spacing: 0;
  text-transform: none; font-family: var(--dg-mono); font-size: 12px;
}
.dg-boundary {
  display: flex; align-items: flex-start; gap: var(--dg-space-2); color: var(--dg-text-3);
  font-size: 12.5px; line-height: 1.55; margin: 0 0 var(--dg-space-4) 0;
}
.dg-boundary .dg-icon { flex: none; margin-top: 1px; color: var(--dg-text-3); }
.dg-boundary strong { color: var(--dg-text-2); font-weight: 600; }

/* Banners: neutral surface, hue only in the left rule and icon. */
.dg-banner {
  display: flex; align-items: flex-start; gap: var(--dg-space-2); padding: var(--dg-space-3) var(--dg-space-4);
  margin-bottom: var(--dg-space-3);
  border-radius: var(--dg-radius); border: 1px solid var(--dg-border); border-left: 2px solid var(--dg-border-strong);
  background: var(--dg-surface); color: var(--dg-text-2); font-size: 13px; line-height: 1.55;
}
.dg-banner strong { color: var(--dg-text); font-weight: 600; }
.dg-banner code { font-family: var(--dg-mono); font-size: 12px; color: var(--dg-text); }
.dg-banner .dg-icon { flex: none; margin-top: 1px; color: var(--dg-text-3); }
.dg-banner.warn { border-left-color: var(--dg-warn); }
.dg-banner.warn .dg-icon { color: var(--dg-warn); }
.dg-banner.danger { border-left-color: var(--dg-danger); }
.dg-banner.danger .dg-icon { color: var(--dg-danger); }
.dg-banner.ok { border-left-color: var(--dg-ok); }
.dg-banner.ok .dg-icon { color: var(--dg-ok); }

/* KPI strip */
.dg-kpi-grid { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: var(--dg-space-3); margin: 0 0 var(--dg-space-4) 0; }
.dg-kpi-grid.cols-6 { grid-template-columns: repeat(6, minmax(0, 1fr)); }
.dg-kpi {
  background: var(--dg-surface); border: 1px solid var(--dg-border);
  border-radius: var(--dg-radius); padding: var(--dg-space-4); min-width: 0;
  transition: border-color var(--dg-dur) var(--dg-ease);
}
.dg-kpi:hover { border-color: var(--dg-border-hover); }
.dg-kpi-head { display: flex; align-items: flex-start; gap: 6px; color: var(--dg-text-3); margin-bottom: var(--dg-space-2); }
.dg-kpi-head .dg-icon { margin-top: 1px; }
.dg-kpi-head .dg-icon { color: var(--dg-text-3); }
.dg-kpi-label {
  font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; line-height: 1.4;
  font-weight: 600;
}
.dg-kpi-value {
  font-size: 24px; font-weight: 650; color: var(--dg-text); line-height: 1.2;
  letter-spacing: -0.02em; font-variant-numeric: tabular-nums;
  overflow-wrap: anywhere;
}
.dg-kpi-value small { font-size: 14px; font-weight: 500; color: var(--dg-text-3); margin-left: 3px; }
.dg-kpi-sub { margin-top: var(--dg-space-1); color: var(--dg-text-3); font-size: 12px; line-height: 1.45; overflow: hidden; text-overflow: ellipsis; display: flex; align-items: center; gap: 6px; }
.dg-dot { width: 6px; height: 6px; border-radius: 50%; background: var(--dg-text-3); flex: none; display: inline-block; }
.dg-dot.ok { background: var(--dg-ok); }
.dg-dot.warn { background: var(--dg-warn); }
.dg-dot.danger { background: var(--dg-danger); }
.dg-dot.neutral { background: var(--dg-text-2); }
.dg-dot.sev-critical { background: var(--dg-critical); }
.dg-dot.sev-high { background: var(--dg-high); }
.dg-dot.sev-medium { background: var(--dg-medium); }
.dg-dot.sev-low { background: var(--dg-low); }
.dg-dot.sev-unknown { background: var(--dg-unknown); }

/* Severity legend under the donut (same dot language as badges). */
.dg-legend { display: flex; flex-wrap: wrap; gap: var(--dg-space-2) var(--dg-space-4); justify-content: center; padding-top: var(--dg-space-2); }
.dg-legend-item { display: inline-flex; align-items: center; gap: 7px; font-size: 12px; color: var(--dg-text-2); }
.dg-legend-item b { color: var(--dg-text); font-weight: 600; font-variant-numeric: tabular-nums; }
.dg-legend-pct { color: var(--dg-text-3); font-variant-numeric: tabular-nums; }

/* Tabs (Streamlit 1.68 React Aria tabs use role="tab"; keep both hooks). */
.stTabs [role="tablist"] { gap: 4px !important; border-bottom: 1px solid var(--dg-border); margin-bottom: var(--dg-space-4); flex-wrap: wrap; }
.stTabs [role="tab"] {
  height: auto; padding: var(--dg-space-2) var(--dg-space-3); border-radius: var(--dg-radius-sm) var(--dg-radius-sm) 0 0;
  background: transparent !important; border: none; border-bottom: 2px solid transparent !important;
  color: var(--dg-text-2) !important; font-weight: 550; font-size: 14px;
  display: inline-flex; align-items: center; gap: 7px;
  transition: color var(--dg-dur) var(--dg-ease), background-color var(--dg-dur) var(--dg-ease);
}
.stTabs [role="tab"] p { display: inline-flex; align-items: center; gap: 7px; margin: 0; color: inherit !important; }
.stTabs [role="tab"] span[role="img"] { font-size: 18px !important; line-height: 1; color: var(--dg-text-3) !important; transition: color var(--dg-dur) var(--dg-ease); }
.stTabs [role="tab"]:hover { color: var(--dg-text) !important; background: rgba(250, 250, 250, 0.04) !important; }
.stTabs [role="tab"]:hover span[role="img"] { color: var(--dg-text-2) !important; }
.stTabs [role="tab"][aria-selected="true"] { color: var(--dg-text) !important; border-bottom-color: var(--dg-text) !important; background: transparent !important; }
.stTabs [role="tab"][aria-selected="true"] span[role="img"] { color: var(--dg-text) !important; }
.stTabs .react-aria-SelectionIndicator { display: none !important; }
.stTabs [data-baseweb="tab-highlight"], .stTabs [data-baseweb="tab-border"] { display: none; }

/* Panels and content */
div[class*="st-key-dgpanel_"] {
  background: var(--dg-surface) !important;
  border: 1px solid var(--dg-border) !important;
  border-radius: var(--dg-radius) !important;
  padding: var(--dg-space-5) !important;
  box-shadow: var(--dg-shadow);
}
.dg-panel-head { display: flex; align-items: center; gap: var(--dg-space-2); margin: 0 0 var(--dg-space-1) 0; }
.dg-panel-head .dg-icon { color: var(--dg-text-3); flex: none; }
.dg-panel-title { font-size: 14px; font-weight: 600; color: var(--dg-text); letter-spacing: -0.01em; }
.dg-panel-sub { color: var(--dg-text-3); font-size: 12.5px; margin: 0 0 var(--dg-space-3) 0; line-height: 1.55; max-width: 72ch; }
div[data-testid="stVerticalBlock"] h3 { color: var(--dg-text); font-size: 15px; font-weight: 600; padding: 0 0 var(--dg-space-2) 0; letter-spacing: -0.01em; }
div[data-testid="stVerticalBlock"] h4 { color: var(--dg-text); font-size: 14px; font-weight: 600; padding: var(--dg-space-2) 0 var(--dg-space-1) 0; }
div[data-testid="stVerticalBlock"] h5 { color: var(--dg-text-2); font-size: 13px; font-weight: 600; padding: var(--dg-space-2) 0 var(--dg-space-1) 0; }
.dg-empty {
  display: flex; flex-direction: column; align-items: center; text-align: center; gap: var(--dg-space-2);
  border: 1px dashed var(--dg-border-strong); border-radius: var(--dg-radius);
  padding: var(--dg-space-8) var(--dg-space-6); color: var(--dg-text-2); background: var(--dg-surface);
}
.dg-empty .dg-icon { color: var(--dg-text-3); }
.dg-empty strong { color: var(--dg-text); font-weight: 600; font-size: 15px; }
.dg-empty span { max-width: 56ch; font-size: 13px; line-height: 1.55; color: var(--dg-text-2); }
.dg-card {
  display: flex; gap: var(--dg-space-3); align-items: flex-start; background: var(--dg-surface);
  border: 1px solid var(--dg-border); border-radius: var(--dg-radius); padding: var(--dg-space-4); height: 100%;
  box-shadow: var(--dg-shadow);
  transition: border-color var(--dg-dur) var(--dg-ease), transform var(--dg-dur) var(--dg-ease);
}
.dg-card:hover { border-color: var(--dg-border-hover); transform: translateY(-1px); }
.dg-card-icon {
  width: 32px; height: 32px; border-radius: var(--dg-radius-sm); background: var(--dg-surface-2);
  border: 1px solid var(--dg-border); color: var(--dg-text-2); flex: none;
  display: flex; align-items: center; justify-content: center;
}
.dg-card-icon.ok { color: var(--dg-ok); }
.dg-card h4 { margin: 0 0 var(--dg-space-1) 0; color: var(--dg-text); font-size: 14px; font-weight: 600; padding: 0; }
.dg-card p { margin: 0; color: var(--dg-text-2); font-size: 13px; line-height: 1.55; }
.dg-card p.dg-card-meta { margin-top: var(--dg-space-2); font-family: var(--dg-mono); font-size: 11px; color: var(--dg-text-3); overflow-wrap: anywhere; }
.dg-ws-privacy {
  display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
  background: var(--dg-surface-2); border: 1px solid var(--dg-border-strong);
  border-left: 3px solid var(--dg-ok); border-radius: var(--dg-radius);
  padding: 10px 14px; font-family: var(--dg-mono); font-size: 12px;
  color: var(--dg-text-2); margin: 8px 0 10px 0;
}
.dg-ws-privacy strong { color: var(--dg-text); }
.dg-ws-kv {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
  gap: 8px; padding: 6px 0;
}
.dg-ws-kv-item {
  background: var(--dg-surface-2); border: 1px solid var(--dg-border);
  border-radius: var(--dg-radius-sm); padding: 6px 10px; min-width: 0;
}
.dg-ws-kv-k {
  font-size: 10px; text-transform: uppercase; letter-spacing: 0.06em;
  color: var(--dg-text-3); font-family: var(--dg-mono);
}
.dg-ws-kv-v {
  font-size: 12px; color: var(--dg-text); font-family: var(--dg-mono);
  overflow-wrap: anywhere; margin-top: 2px;
}
.dg-threat-grid {
  display: grid; grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: var(--dg-space-3); margin: var(--dg-space-3) 0 var(--dg-space-4) 0;
}
@media (max-width: 1180px) { .dg-threat-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
@media (max-width: 720px) { .dg-threat-grid { grid-template-columns: 1fr; } }
.dg-threat-card {
  background: var(--dg-surface); border: 1px solid var(--dg-border);
  border-radius: var(--dg-radius); padding: 14px 16px;
  box-shadow: var(--dg-shadow); min-width: 0;
  transition: border-color var(--dg-dur) var(--dg-ease);
}
.dg-threat-card:hover { border-color: var(--dg-border-hover); }
.dg-threat-head {
  display: flex; align-items: center; justify-content: space-between;
  gap: 8px; margin-bottom: 10px; padding-bottom: 8px;
  border-bottom: 1px solid var(--dg-border);
}
.dg-threat-title {
  font-size: 13px; font-weight: 600; color: var(--dg-text);
  display: inline-flex; align-items: center; gap: 7px;
}
.dg-threat-mitre {
  font-family: var(--dg-mono); font-size: 10px; color: var(--dg-text-3);
  border: 1px solid var(--dg-border-strong); border-radius: 999px;
  padding: 2px 7px; white-space: nowrap;
}
.dg-threat-row {
  display: flex; justify-content: space-between; align-items: baseline;
  font-size: 12px; padding: 3px 0; gap: 8px;
}
.dg-threat-row span { color: var(--dg-text-3); }
.dg-threat-row b { color: var(--dg-text); font-family: var(--dg-mono); font-weight: 600; }
.dg-talker-list { display: flex; flex-direction: column; gap: 10px; padding: 4px 0; }
.dg-talker-meta {
  display: flex; justify-content: space-between; font-size: 12px;
  font-family: var(--dg-mono); margin-bottom: 4px; color: var(--dg-text);
}
.dg-talker-meta span { color: var(--dg-text-3); }
.dg-talker-track {
  height: 7px; width: 100%; border-radius: 999px;
  background: var(--dg-surface-2); border: 1px solid var(--dg-border);
  overflow: hidden;
}
.dg-talker-fill {
  height: 100%; border-radius: 999px; background: var(--dg-text);
}
.dg-pipeline-strip {
  display: grid; grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 10px; margin: 8px 0 14px 0;
}
@media (max-width: 1100px) { .dg-pipeline-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
@media (max-width: 640px) { .dg-pipeline-strip { grid-template-columns: 1fr; } }
.dg-pipe-step {
  background: var(--dg-surface); border: 1px solid var(--dg-border);
  border-radius: var(--dg-radius); padding: 12px 14px;
  box-shadow: var(--dg-shadow);
}
.dg-pipe-num {
  font-family: var(--dg-mono); font-size: 10px; text-transform: uppercase;
  letter-spacing: 0.08em; color: var(--dg-text-3); margin-bottom: 4px;
}
.dg-pipe-title { font-size: 13px; font-weight: 600; color: var(--dg-text); margin-bottom: 4px; }
.dg-pipe-sub { font-size: 11.5px; line-height: 1.45; color: var(--dg-text-2); }
.dg-kpi-row { display: flex; align-items: center; gap: 12px; }
.dg-kpi-tile {
  width: 38px; height: 38px; border-radius: 10px; flex: none;
  display: inline-flex; align-items: center; justify-content: center;
  background: var(--dg-surface-2); border: 1px solid var(--dg-border-strong);
  color: var(--dg-text);
}
.dg-kpi-body { min-width: 0; flex: 1; }
.dg-spark {
  width: 100%; height: 48px; display: block; margin: 2px 0 10px 0;
  border-radius: 6px; background: var(--dg-surface-2);
  border: 1px solid var(--dg-border); padding: 4px 6px;
}
.dg-spark-empty {
  height: 48px; display: flex; align-items: center; justify-content: center;
  margin: 2px 0 10px 0; border-radius: 6px; background: var(--dg-surface-2);
  border: 1px dashed var(--dg-border-strong); color: var(--dg-text-3);
  font-family: var(--dg-mono); font-size: 10px;
}
.dg-legend-col {
  display: flex; flex-direction: column; justify-content: center; gap: 8px;
  padding: 12px 4px;
}
.dg-legend-row {
  display: flex; align-items: center; justify-content: space-between;
  gap: 8px; font-size: 12px; color: var(--dg-text-2);
}
.dg-legend-row-l {
  display: inline-flex; align-items: center; gap: 7px; min-width: 0;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.dg-legend-row-r {
  font-family: var(--dg-mono); font-size: 12px; color: var(--dg-text);
  font-weight: 600; white-space: nowrap;
}
.dg-legend-row-r span { color: var(--dg-text-3); font-weight: 400; margin-left: 4px; }
/* ---- v2 Vercel/Linear compact passive SOC polish ---- */
.block-container { padding-top: 0.9rem !important; padding-bottom: 1.0rem !important; }
.dg-appbar { padding: 8px 14px !important; margin-bottom: 8px !important; }
.dg-kpi-grid { margin: 0 0 8px 0 !important; gap: 8px !important; }
.dg-kpi { padding: 11px 13px !important; }
.dg-kpi-value { font-size: 20px !important; }
.dg-kpi-tile { width: 34px !important; height: 34px !important; border-radius: 8px !important; }
.dg-sensor-strip {
  display: inline-flex; flex-wrap: wrap; align-items: center; gap: 10px;
  padding: 4px 10px; border: 1px solid var(--dg-border);
  border-radius: 999px; background: var(--dg-surface-2);
  font-family: var(--dg-mono); font-size: 11px; color: var(--dg-text-2);
}
.dg-sensor-item { display: inline-flex; align-items: center; gap: 5px; white-space: nowrap; }
.dg-sensor-item b { color: var(--dg-text); font-weight: 600; }
.dg-consent-pill {
  display: inline-flex; align-items: center; gap: 4px;
  padding: 2px 7px; border-radius: 999px; font-family: var(--dg-mono);
  font-size: 10.5px; font-weight: 600; color: var(--dg-text);
  background: var(--dg-surface-2); border: 1px solid var(--dg-border-strong);
  white-space: nowrap;
}
.dg-consent-pill.confirmed { border-color: var(--dg-ok); color: var(--dg-ok); }
.dg-chip-row { display: flex; flex-wrap: wrap; gap: 5px; margin: 6px 0; }
.dg-chip {
  font-family: var(--dg-mono); font-size: 10.5px; color: var(--dg-text-2);
  background: var(--dg-surface-2); border: 1px solid var(--dg-border-strong);
  border-radius: 6px; padding: 2px 7px; white-space: nowrap;
}
.dg-chip.privacy {
  color: var(--dg-text); border-color: var(--dg-border-strong);
  font-weight: 600; letter-spacing: 0.03em;
}
.dg-incident-tuple {
  font-family: var(--dg-mono); font-size: 12px; font-weight: 600;
  color: var(--dg-text); overflow-wrap: break-word; word-break: normal; margin-bottom: 4px;
}
.st-key-btn_theme_toggle button {
  max-width: 48px !important; margin-left: auto !important;
  display: inline-flex !important; align-items: center; justify-content: center;
}
.dg-threat-grid.compact {
  gap: 8px !important; margin: 0 !important;
}
.dg-threat-grid.compact .dg-threat-card { padding: 9px 11px !important; }
.dg-threat-grid.compact .dg-threat-head { margin-bottom: 5px !important; padding-bottom: 5px !important; }
.dg-threat-grid.compact .dg-spark { height: 32px !important; margin: 2px 0 6px 0 !important; }
.dg-threat-grid.compact .dg-spark-empty { height: 32px !important; margin: 2px 0 6px 0 !important; }
.dg-threat-grid.compact .dg-threat-row { font-size: 11px !important; padding: 1.5px 0 !important; }
.dg-side-footer {
  margin-top: 10px; padding: 8px 10px; border-top: 1px solid var(--dg-border);
  font-family: var(--dg-mono); font-size: 10.5px; color: var(--dg-text-3);
  line-height: 1.5;
}
.dg-side-footer b { color: var(--dg-text-2); }
.dg-card-step { font-size: 11px; color: var(--dg-text-3); font-weight: 600; text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: 2px; display: block; }
.dg-wrap-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: var(--dg-space-3); margin: 0 0 var(--dg-space-3) 0;
}
.dg-mini-metric {
  background: var(--dg-surface); border: 1px solid var(--dg-border);
  border-radius: var(--dg-radius); padding: var(--dg-space-3) var(--dg-space-4);
  box-shadow: var(--dg-shadow); min-width: 0;
}
.dg-mini-metric-label {
  font-size: 11px; font-weight: 600; text-transform: uppercase;
  letter-spacing: 0.06em; color: var(--dg-text-3); margin-bottom: 4px;
}
.dg-mini-metric-value {
  font-size: 18px; font-weight: 600; color: var(--dg-text);
  font-variant-numeric: tabular-nums; overflow-wrap: anywhere;
}

/* Severity badge: neutral text, hue lives only in the dot. */
.dg-badge {
  display: inline-flex; align-items: center; gap: 7px; padding: 3px 10px; border-radius: 999px;
  font-size: 11px; font-weight: 600; letter-spacing: 0.06em; text-transform: uppercase;
  border: 1px solid var(--dg-border-strong); background: var(--dg-surface-2); color: var(--dg-text-2);
  vertical-align: middle; --sev: var(--dg-unknown);
}
.dg-badge::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: var(--sev); flex: none; }
.dg-badge.sev-critical { --sev: var(--dg-critical); }
.dg-badge.sev-high { --sev: var(--dg-high); }
.dg-badge.sev-medium { --sev: var(--dg-medium); }
.dg-badge.sev-low { --sev: var(--dg-low); }
.dg-badge.sev-unknown { --sev: var(--dg-unknown); }
.dg-explain {
  border-left: 2px solid var(--dg-text); background: var(--dg-surface-2);
  border-radius: 0 var(--dg-radius-sm) var(--dg-radius-sm) 0; padding: var(--dg-space-3) var(--dg-space-4);
  margin: var(--dg-space-3) 0 var(--dg-space-4) 0;
  color: var(--dg-text); font-size: 13.5px; line-height: 1.55;
}
.dg-explain strong {
  display: block; color: var(--dg-text-3); font-size: 11px; text-transform: uppercase;
  letter-spacing: 0.08em; margin-bottom: var(--dg-space-1); font-weight: 600;
}
.dg-detail-head { display: flex; align-items: center; gap: var(--dg-space-3); flex-wrap: wrap; margin: var(--dg-space-1) 0 var(--dg-space-3) 0; }
.dg-detail-class {
  font-family: var(--dg-mono); font-size: 13px; color: var(--dg-text);
  background: var(--dg-surface-2); border: 1px solid var(--dg-border); border-radius: var(--dg-radius-sm); padding: 2px 8px;
}
.dg-detail-flow { color: var(--dg-text-3); font-size: 13px; font-family: var(--dg-mono); }
.dg-detail-flow b { color: var(--dg-text-2); font-weight: 600; }

/* Streamlit element refinements */
div[data-testid="stMetric"] {
  background: var(--dg-surface-2); border: 1px solid var(--dg-border);
  border-radius: var(--dg-radius); padding: var(--dg-space-3) var(--dg-space-4);
  box-shadow: var(--dg-shadow);
}
div[data-testid="stMetricLabel"] p {
  color: var(--dg-text-3) !important; font-size: 11px !important;
  text-transform: uppercase; letter-spacing: 0.08em; font-weight: 600 !important;
}
div[data-testid="stMetricValue"] { color: var(--dg-text); font-weight: 650; font-size: 20px; line-height: 1.25; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
div[data-testid="stMetricDelta"] { font-variant-numeric: tabular-nums; }
div.stButton > button, div.stDownloadButton > button, div[data-testid="stFormSubmitButton"] > button {
  border-radius: var(--dg-radius-sm); font-weight: 550; font-size: 13.5px; min-height: 36px;
  background: var(--dg-surface-2); border: 1px solid var(--dg-border-strong); color: var(--dg-text);
  transition: background-color var(--dg-dur) var(--dg-ease), border-color var(--dg-dur) var(--dg-ease), color var(--dg-dur) var(--dg-ease), transform var(--dg-dur) var(--dg-ease);
}
div.stButton > button:hover, div.stDownloadButton > button:hover, div[data-testid="stFormSubmitButton"] > button:hover {
  background: var(--dg-surface-3); border-color: var(--dg-border-hover); color: var(--dg-text);
}
div.stButton > button:active, div.stDownloadButton > button:active, div[data-testid="stFormSubmitButton"] > button:active { transform: translateY(1px); }
div.stButton > button p, div.stDownloadButton > button p,
div[data-testid="stFormSubmitButton"] > button p { color: inherit !important; }
[data-testid="stRadio"] label { color: var(--dg-text-2); }
[data-testid="stRadio"] label svg circle { fill: none !important; stroke: var(--dg-border-hover) !important; }
[data-testid="stRadio"] label svg path { fill: var(--dg-text-2) !important; }
div.stButton > button:focus-visible, div.stDownloadButton > button:focus-visible {
  outline: 2px solid var(--dg-text); outline-offset: 2px;
}
div.stButton > button[kind="primary"], div.stButton > button[data-testid="stBaseButton-primary"],
div[data-testid="stFormSubmitButton"] > button[kind="primary"] {
  background: var(--dg-accent); border: 1px solid var(--dg-accent); color: var(--dg-on-accent);
}
div.stButton > button[kind="primary"]:hover, div.stButton > button[data-testid="stBaseButton-primary"]:hover,
div[data-testid="stFormSubmitButton"] > button[kind="primary"]:hover {
  background: #d4d4d8; border-color: #d4d4d8; color: var(--dg-on-accent);
}
div.stButton > button[kind="primary"] p, div.stButton > button[data-testid="stBaseButton-primary"] p,
div[data-testid="stFormSubmitButton"] > button[kind="primary"] p { color: var(--dg-on-accent) !important; }
div.stButton > button[kind="primary"] [data-testid="stIconMaterial"],
div.stButton > button[data-testid="stBaseButton-primary"] [data-testid="stIconMaterial"],
div[data-testid="stFormSubmitButton"] > button[kind="primary"] [data-testid="stIconMaterial"] { color: var(--dg-on-accent); }
div.stButton > button:disabled, div.stDownloadButton > button:disabled,
div[data-testid="stFormSubmitButton"] > button:disabled {
  background: var(--dg-surface-2) !important; border-color: var(--dg-border) !important;
  color: var(--dg-text-3) !important; opacity: 0.75;
}
div.stButton > button:disabled p, div.stDownloadButton > button:disabled p,
div[data-testid="stFormSubmitButton"] > button:disabled p,
div.stButton > button:disabled [data-testid="stIconMaterial"],
div.stDownloadButton > button:disabled [data-testid="stIconMaterial"],
div[data-testid="stFormSubmitButton"] > button:disabled [data-testid="stIconMaterial"] { color: inherit !important; }
div.stButton > button[kind="primary"]:disabled, div.stButton > button[data-testid="stBaseButton-primary"]:disabled,
div[data-testid="stFormSubmitButton"] > button[kind="primary"]:disabled {
  background: var(--dg-accent) !important; border-color: var(--dg-accent) !important;
  color: var(--dg-on-accent) !important; opacity: 0.45;
}
div.stButton > button[kind="primary"]:disabled p,
div.stButton > button[data-testid="stBaseButton-primary"]:disabled p,
div.stButton > button[kind="primary"]:disabled [data-testid="stIconMaterial"],
div.stButton > button[data-testid="stBaseButton-primary"]:disabled [data-testid="stIconMaterial"],
div[data-testid="stFormSubmitButton"] > button[kind="primary"]:disabled p { color: var(--dg-on-accent) !important; }
section[data-testid="stSidebar"] div.stButton > button { width: 100%; padding: 6px 8px; }
section[data-testid="stSidebar"] div.stButton > button p { font-size: 13px; line-height: 1.25; white-space: nowrap; }
section[data-testid="stSidebar"] div.stButton > button [data-testid="stIconMaterial"] { font-size: 17px !important; }
div[data-testid="stTextInput"] input, div[data-testid="stNumberInput"] input,
div[data-baseweb="select"] > div,
div[data-testid="stSelectbox"] .react-aria-ComboBox > div[role="group"],
div[data-testid="stMultiSelect"] .react-aria-ComboBox > div[role="group"],
div[data-testid="stTextInput"] [data-testid="stTextInputRootElement"],
div[data-testid="stNumberInput"] [data-testid="stNumberInputContainer"] {
  background: var(--dg-surface-2) !important; border-color: var(--dg-border-strong) !important;
  color: var(--dg-text) !important; border-radius: var(--dg-radius-sm) !important;
  transition: border-color var(--dg-dur) var(--dg-ease), box-shadow var(--dg-dur) var(--dg-ease);
}
div[data-testid="stTextInput"] input,
div[data-testid="stNumberInput"] input { background: transparent !important; }
div[data-testid="stNumberInput"] [data-testid="stNumberInputStepDown"],
div[data-testid="stNumberInput"] [data-testid="stNumberInputStepUp"] {
  background: transparent !important; color: var(--dg-text-2) !important;
}
div[data-testid="stNumberInput"] [data-testid="stNumberInputStepDown"]:hover,
div[data-testid="stNumberInput"] [data-testid="stNumberInputStepUp"]:hover {
  background: var(--dg-surface-3) !important; color: var(--dg-text) !important;
}
div[data-testid="stSelectbox"] .react-aria-ComboBox input,
div[data-testid="stMultiSelect"] .react-aria-ComboBox input { background: transparent !important; color: var(--dg-text) !important; }
div[data-testid="stSelectbox"] .react-aria-ComboBox input::placeholder,
div[data-testid="stMultiSelect"] .react-aria-ComboBox input::placeholder { color: var(--dg-text-3) !important; }
div[data-testid="stSelectbox"] .react-aria-ComboBox > div[role="group"]:focus-within,
div[data-testid="stMultiSelect"] .react-aria-ComboBox > div[role="group"]:focus-within,
div[data-testid="stTextInput"] [data-testid="stTextInputRootElement"]:focus-within,
div[data-testid="stNumberInput"] [data-testid="stNumberInputContainer"]:focus-within {
  border-color: var(--dg-border-hover) !important;
  box-shadow: 0 0 0 1px var(--dg-border-hover) !important;
}
[data-testid="stMultiSelect"] span[data-tag] {
  background: var(--dg-surface-3) !important; color: var(--dg-text) !important;
  border: 1px solid var(--dg-border-strong) !important; border-radius: 5px !important;
}
[data-testid="stMultiSelect"] span[data-tag] span,
[data-testid="stMultiSelect"] span[data-tag] button { color: var(--dg-text) !important; }
[data-testid="stCheckbox"] .e1hn2pbo7 { background-color: var(--dg-surface-3) !important; }
[data-testid="stCheckbox"][data-selected="true"] .e1hn2pbo7 { background-color: var(--dg-accent) !important; }
[data-testid="stCheckbox"] .e1hn2pbo8 { background-color: var(--dg-text-2) !important; }
[data-testid="stCheckbox"][data-selected="true"] .e1hn2pbo8 { background-color: var(--dg-on-accent) !important; }
div[data-testid="stTextInput"]:focus-within input, div[data-testid="stNumberInput"]:focus-within input {
  border-color: var(--dg-border-hover) !important;
  box-shadow: 0 0 0 1px var(--dg-border-hover) !important;
}
div[data-testid="stCode"] pre {
  background: var(--dg-surface-2) !important; border: 1px solid var(--dg-border) !important;
  border-radius: var(--dg-radius-sm) !important;
}
div[data-testid="stCode"] code, div[data-testid="stCode"] .token { color: var(--dg-text) !important; background: transparent !important; }
div[data-testid="stExpander"] { border: 1px solid var(--dg-border); border-radius: var(--dg-radius); background: var(--dg-surface); overflow: hidden; }
div[data-testid="stExpander"] summary { font-weight: 600; font-size: 13.5px; color: var(--dg-text); padding: var(--dg-space-3) var(--dg-space-4); transition: background-color var(--dg-dur) var(--dg-ease); }
div[data-testid="stExpander"] summary:hover { background: rgba(250, 250, 250, 0.03); }
div[data-testid="stDataFrame"] { border: 1px solid var(--dg-border); border-radius: var(--dg-radius); overflow: hidden; background: var(--dg-surface); }
.stProgress > div > div { background-color: var(--dg-surface-3) !important; border-radius: 999px; }
.stProgress > div > div > div > div { background-color: var(--dg-text); border-radius: 999px; transition: width 320ms var(--dg-ease); }
div[data-testid="stAlert"] { border-radius: var(--dg-radius); }
/* Native popovers/menus/tooltips follow the token ramp in both modes. */
[data-baseweb="popover"], [data-baseweb="menu"], [role="listbox"] {
  background: var(--dg-surface) !important; color: var(--dg-text) !important;
  border: 1px solid var(--dg-border-strong) !important;
  border-radius: var(--dg-radius) !important; box-shadow: var(--dg-shadow);
}
[data-baseweb="menu"] li, [data-baseweb="menu"] div[role="option"] { color: var(--dg-text-2); }
[data-baseweb="menu"] li:hover, [data-baseweb="menu"] div[role="option"]:hover { background: var(--dg-surface-3); color: var(--dg-text); }
[role="listbox"] [role="option"], [role="listbox"] [role="option"] * { color: var(--dg-text-2) !important; }
[role="listbox"] [role="option"]:hover, [role="listbox"] [role="option"][data-focused="true"],
[role="listbox"] [role="option"][data-hovered="true"], [role="listbox"] [role="option"][aria-selected="true"] {
  background: var(--dg-surface-3) !important;
}
[role="listbox"] [role="option"]:hover *, [role="listbox"] [role="option"][data-focused="true"] *,
[role="listbox"] [role="option"][data-hovered="true"] *, [role="listbox"] [role="option"][aria-selected="true"] * {
  color: var(--dg-text) !important;
}
[data-testid="stTooltipContent"] {
  background: var(--dg-surface-2) !important; color: var(--dg-text) !important;
  border: 1px solid var(--dg-border-strong) !important; border-radius: var(--dg-radius-sm) !important;
  font-size: 12px; line-height: 1.5;
}
code {
  font-family: var(--dg-mono) !important; font-size: 0.82em !important;
  color: var(--dg-text) !important; background-color: var(--dg-surface-3) !important;
  border-radius: 4px;
}
div[class*="st-key-dgpanel_"] code { overflow-wrap: anywhere; }
.dg-footer {
  border-top: 1px solid var(--dg-border); margin-top: var(--dg-space-6); padding-top: var(--dg-space-4);
  color: var(--dg-text-3); font-size: 12px; line-height: 1.55; display: flex; gap: var(--dg-space-3);
  align-items: flex-start; justify-content: space-between; flex-wrap: wrap;
}
.dg-footer .dg-footer-flags { font-family: var(--dg-mono); font-size: 11px; color: var(--dg-text-3); }
.dg-footer strong { color: var(--dg-text-2); font-weight: 600; }
.dg-mono { font-family: var(--dg-mono); }

/* Token-based tables (flip with light/dark, unlike the native canvas grid). */
.dg-table-wrap {
  border: 1px solid var(--dg-border); border-radius: var(--dg-radius);
  background: var(--dg-surface); overflow: auto;
}
.dg-table { width: 100%; border-collapse: collapse; font-size: 13px; }
.dg-table th {
  position: sticky; top: 0; z-index: 1; background: var(--dg-surface-2);
  text-align: left; font-size: 11px; font-weight: 600; letter-spacing: 0.05em;
  text-transform: uppercase; color: var(--dg-text-3); white-space: nowrap;
  padding: var(--dg-space-2) 10px; border-bottom: 1px solid var(--dg-border-strong);
}
.dg-table td {
  color: var(--dg-text-2); padding: var(--dg-space-2) 10px;
  border-bottom: 1px solid var(--dg-border); font-variant-numeric: tabular-nums; white-space: nowrap;
}
.dg-table tbody tr:last-child td { border-bottom: none; }
.dg-table tbody tr:hover td { background: var(--dg-surface-2); }
.dg-table td:first-child, .dg-table td.mono { font-family: var(--dg-mono); font-size: 12px; color: var(--dg-text); }
.dg-table td.wrap { white-space: normal; min-width: 220px; }
.dg-table td.strong { color: var(--dg-text); }
.dg-table .num { text-align: right; }
.dg-table th.num { text-align: right; }
.dg-table td.dg-table-empty { text-align: center; color: var(--dg-text-3); padding: var(--dg-space-6); }
.dg-meter { display: inline-flex; align-items: center; gap: 8px; }
.dg-meter-track { display: inline-block; width: 52px; height: 4px; border-radius: 999px; background: var(--dg-surface-3); overflow: hidden; }
.dg-meter-fill { display: block; height: 100%; background: var(--dg-text); border-radius: 999px; }
.dg-meter-val { font-variant-numeric: tabular-nums; color: var(--dg-text-2); }

/* Compact stat blocks (no ellipsis truncation, unlike st.metric). */
.dg-stats { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: var(--dg-space-3); margin-bottom: var(--dg-space-4); }
.dg-stat {
  background: var(--dg-surface-2); border: 1px solid var(--dg-border);
  border-radius: var(--dg-radius); padding: var(--dg-space-3) var(--dg-space-4);
  min-width: 0; box-shadow: var(--dg-shadow);
}
.dg-stat-label {
  display: block; font-size: 11px; font-weight: 600; letter-spacing: 0.08em;
  text-transform: uppercase; color: var(--dg-text-3); margin-bottom: var(--dg-space-1);
}
.dg-stat-value { font-size: 20px; font-weight: 650; color: var(--dg-text); letter-spacing: -0.01em; font-variant-numeric: tabular-nums; }
@media (max-width: 1180px) { .dg-stats { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
@media (max-width: 760px) { .dg-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); } }

/* Motion: one quiet rise-in for surfaces; staggered across the KPI strip. */
@keyframes dg-rise { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: none; } }
@keyframes dg-pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.3; } }
.dg-appbar, .dg-sourcebar, .dg-kpi, .dg-banner, .dg-empty, .dg-card,
div[class*="st-key-dgpanel_"] { animation: dg-rise var(--dg-dur-slow) var(--dg-ease) both; }
.dg-kpi:nth-child(2) { animation-delay: 30ms; }
.dg-kpi:nth-child(3) { animation-delay: 60ms; }
.dg-kpi:nth-child(4) { animation-delay: 90ms; }
.dg-kpi:nth-child(5) { animation-delay: 120ms; }
.dg-kpi:nth-child(6) { animation-delay: 150ms; }

@media (max-width: 1180px) {
  .dg-kpi-grid, .dg-kpi-grid.cols-6 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
@media (max-width: 760px) {
  .block-container { padding: var(--dg-space-3) var(--dg-space-4) var(--dg-space-6) var(--dg-space-4); }
  .dg-kpi-grid, .dg-kpi-grid.cols-6 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .dg-appbar-right { margin-left: 0; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms !important; animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important; scroll-behavior: auto !important;
  }
}
</style>
"""

# Injected after CSS when the sidebar light-mode toggle is on. Redefining the
# --dg-* tokens here flips every token-based component (and, via PLOT_TOKENS
# selection in app.py, every chart) without a page reload.
LIGHT_CSS = """
<style>
:root {
  --dg-bg: #ffffff;
  --dg-side: #fafafa;
  --dg-surface: #ffffff;
  --dg-surface-2: #f5f5f5;
  --dg-surface-3: #eaeaea;
  --dg-border: #eaeaea;
  --dg-border-strong: #d4d4d4;
  --dg-border-hover: #999999;
  --dg-text: #171717;
  --dg-text-2: #525252;
  --dg-text-3: #737373;
  --dg-accent: #171717;
  --dg-on-accent: #ffffff;
  --dg-shadow: 0 1px 2px rgba(16, 24, 40, 0.05), 0 1px 3px rgba(16, 24, 40, 0.06);
  --dg-ok: #067647;
  --dg-warn: #b54708;
  --dg-danger: #d92d20;
  --dg-critical: #d92d20;
  --dg-high: #ea580c;
  --dg-medium: #ca8a04;
  --dg-low: #666666;
  --dg-unknown: #999999;
}
::selection { background: rgba(23, 23, 23, 0.14); }
.stTabs [role="tab"]:hover { background: rgba(23, 23, 23, 0.04) !important; }
div[data-testid="stExpander"] summary:hover { background: rgba(23, 23, 23, 0.03); }
div[data-testid="stExpander"] summary:focus,
div[data-testid="stExpander"] summary:active,
div[data-testid="stExpander"] details[open] > summary {
  background: var(--dg-surface-2) !important; color: var(--dg-text) !important;
}
div.stButton > button[kind="primary"], div.stButton > button[data-testid="stBaseButton-primary"],
div[data-testid="stFormSubmitButton"] > button[kind="primary"] {
  background: #171717 !important; border-color: #171717 !important; color: #fafafa !important;
}
div.stButton > button[kind="primary"] *, div.stButton > button[data-testid="stBaseButton-primary"] *,
div[data-testid="stFormSubmitButton"] > button[kind="primary"] * {
  color: #fafafa !important; fill: #fafafa !important;
}
div.stButton > button[kind="primary"]:hover, div.stButton > button[data-testid="stBaseButton-primary"]:hover,
div[data-testid="stFormSubmitButton"] > button[kind="primary"]:hover {
  background: #383838 !important; border-color: #383838 !important;
}
.st-key-btn_theme_toggle button,
.st-key-btn_theme_toggle button * {
  background-color: #ffffff !important; color: #171717 !important;
  fill: #171717 !important; border-color: #d4d4d4 !important;
}
section[data-testid="stSidebar"] div.stButton > button:not([kind="primary"]):not([data-testid="stBaseButton-primary"]):not([data-testid="baseButton-primary"]),
section[data-testid="stSidebar"] button[kind="secondary"],
section[data-testid="stSidebar"] button[data-testid="baseButton-secondary"],
section[data-testid="stSidebar"] button[data-testid="stBaseButton-secondary"],
div.stButton > button[kind="secondary"],
div.stButton > button[data-testid="stBaseButton-secondary"] {
  color: #171717 !important; background-color: #ffffff !important;
  border: 1px solid #d4d4d4 !important;
}
section[data-testid="stSidebar"] div.stButton > button:not([kind="primary"]):not([data-testid="stBaseButton-primary"]):not([data-testid="baseButton-primary"]) *,
section[data-testid="stSidebar"] button[kind="secondary"] *,
section[data-testid="stSidebar"] button[data-testid="baseButton-secondary"] *,
section[data-testid="stSidebar"] button[data-testid="stBaseButton-secondary"] *,
div.stButton > button[kind="secondary"] *,
div.stButton > button[data-testid="stBaseButton-secondary"] * {
  color: #171717 !important; fill: #171717 !important;
}
[data-testid="stTooltipIcon"] svg, [data-testid="stTooltipIcon"] span {
  color: var(--dg-text-2) !important; stroke: var(--dg-text-2) !important; opacity: 1 !important;
}
svg .xtitle, svg .ytitle, svg .gtitle { fill: #525252 !important; opacity: 1 !important; }
section[data-testid="stSidebar"] { border-right-color: var(--dg-border); }
/* Streamlit fills unselected radio circles from the (dark) config theme;
   in light mode that reads as a black disc. Ring + dot instead. */
[data-testid="stRadio"] .ex50key4 { background-color: transparent !important; border-color: var(--dg-border-strong) !important; }
[data-testid="stRadio"] .ex50key5 { background-color: var(--dg-text) !important; }
</style>
"""

ICON_PATHS: dict[str, str] = {
    "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
    "shield-check": (
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        '<path d="m9 12 2 2 4-4"/>'
    ),
    "activity": '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
    "alert-triangle": (
        '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/>'
        '<line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>'
    ),
    "alert-circle": (
        '<circle cx="12" cy="12" r="10"/>'
        '<line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>'
    ),
    "info": (
        '<circle cx="12" cy="12" r="10"/>'
        '<line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>'
    ),
    "lock": '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    "eye-off": (
        '<path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/>'
        '<path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/>'
        '<path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/>'
        '<line x1="2" y1="2" x2="22" y2="22"/>'
    ),
    "layers": (
        '<polygon points="12 2 2 7 12 12 22 7 12 2"/>'
        '<polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>'
    ),
    "clock": '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
    "filter": '<polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"/>',
    "play": '<polygon points="6 3 20 12 6 21 6 3"/>',
    "pause": '<rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/>',
    "rotate-ccw": (
        '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/>'
    ),
    "step-forward": '<line x1="6" y1="4" x2="6" y2="20"/><polygon points="10 4 20 12 10 20 10 4"/>',
    "fast-forward": (
        '<polygon points="13 19 22 12 13 5 13 19"/><polygon points="2 19 11 12 2 5 2 19"/>'
    ),
    "refresh": (
        '<path d="M21 12a9 9 0 0 1-15.5 6.2L3 16"/><path d="M3 21v-5h5"/>'
        '<path d="M3 12a9 9 0 0 1 15.5-6.2L21 8"/><path d="M21 3v5h-5"/>'
    ),
    "download": (
        '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>'
        '<polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>'
    ),
    "upload": (
        '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>'
        '<polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/>'
    ),
    "file-text": (
        '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>'
        '<polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/>'
        '<line x1="16" y1="17" x2="8" y2="17"/>'
    ),
    "database": (
        '<ellipse cx="12" cy="5" rx="9" ry="3"/>'
        '<path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>'
        '<path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"/>'
    ),
    "radio": (
        '<circle cx="12" cy="12" r="2"/><path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9"/>'
        '<path d="M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5"/>'
        '<path d="M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5"/>'
        '<path d="M19.1 4.9C23 8.8 23 15.1 19.1 19.1"/>'
    ),
    "cpu": (
        '<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/>'
        '<path d="M9 2v2"/><path d="M15 2v2"/><path d="M9 20v2"/><path d="M15 20v2"/>'
        '<path d="M2 9h2"/><path d="M2 15h2"/><path d="M20 9h2"/><path d="M20 15h2"/>'
    ),
    "message-square": '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
    "sliders": (
        '<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/>'
        '<line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/>'
        '<line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/>'
        '<line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/>'
        '<line x1="17" y1="16" x2="23" y2="16"/>'
    ),
    "search": '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>',
    "terminal": '<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>',
    "check-circle": (
        '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>'
        '<polyline points="22 4 12 14.01 9 11.01"/>'
    ),
    "bar-chart": (
        '<line x1="12" y1="20" x2="12" y2="10"/><line x1="18" y1="20" x2="18" y2="4"/>'
        '<line x1="6" y1="20" x2="6" y2="16"/>'
    ),
    "table": (
        '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18"/>'
        '<path d="M3 15h18"/><path d="M9 3v18"/>'
    ),
    "gauge": '<path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/>',
    "pie-chart": '<path d="M21.21 15.89A10 10 0 1 1 8 2.83"/><path d="M22 12A10 10 0 0 0 12 2v10z"/>',
    "list": (
        '<line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/>'
        '<line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/>'
        '<line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/>'
    ),
    "dot": '<circle cx="12" cy="12" r="3"/>',
    "arrow-right": '<line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/>',
    "globe": (
        '<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/>'
        '<path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>'
    ),
}


def icon(name: str, size: int = 18, class_name: str = "dg-icon") -> str:
    """Return an inline SVG icon using the strict line-icon set."""
    body = ICON_PATHS.get(name, ICON_PATHS["dot"])
    return (
        f'<svg class="{class_name}" width="{size}" height="{size}" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
        f'stroke-linejoin="round" aria-hidden="true">{body}</svg>'
    )


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value))
