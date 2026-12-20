from __future__ import annotations

import re
from pathlib import Path

from dashboard.theme import (
    CLASS_BENIGN,
    CLASS_COLOR,
    CLASS_COLOR_LIGHT,
    CSS,
    LIGHT_CSS,
    LIGHT_SEVERITY_COLORS,
    PLOT_ACCENT,
    PLOT_NEUTRAL,
    PLOT_TOKENS,
    SEVERITY_COLORS,
    esc,
    icon,
)

ROOT = Path(__file__).resolve().parents[1]
EMOJI_RE = re.compile(r"[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F]")


def _is_grey(hex_color: str) -> bool:
    # Zinc neutrals may differ by a few points per channel; hues differ by far more.
    value = hex_color.lstrip("#")
    channels = [int(value[i : i + 2], 16) for i in (0, 2, 4)]
    return max(channels) - min(channels) <= 10


def test_theme_has_no_emoji_and_defines_motion_tokens():
    assert not EMOJI_RE.search(CSS)
    assert "prefers-reduced-motion" in CSS
    assert "--dg-space-1: 4px" in CSS
    assert "dg-rise" in CSS
    assert "dg-pulse" in CSS


def test_dashboard_sources_use_no_emoji():
    for relative in ("dashboard/app.py", "dashboard/theme.py", "README.md"):
        text = (ROOT / relative).read_text(encoding="utf-8")
        assert not EMOJI_RE.search(text), relative


def test_colour_language_is_strictly_neutral_for_structure_and_classes():
    # Interactive/primary series and threat-class colours are greys, not hues.
    assert _is_grey(PLOT_ACCENT)
    assert _is_grey(CLASS_COLOR)
    assert _is_grey(CLASS_BENIGN)
    assert _is_grey(SEVERITY_COLORS["low"])
    # Previously shipped rainbow hex values must not return to the app file.
    app_text = (ROOT / "dashboard" / "app.py").read_text(encoding="utf-8")
    for old_hex in ("#38bdf8", "#ef4444", "#fb923c", "#fbbf24", "#94a3b8"):
        assert old_hex not in app_text
    # Secondary chart series is a neutral grey, drawn dashed in the figures.
    assert _is_grey(PLOT_NEUTRAL)
    assert '"dash": "dot"' in app_text


def test_light_mode_tokens_flip_every_surface_to_light_values():
    # Vercel-style light ramp: white background, near-black text, black accent.
    assert "--dg-bg: #ffffff" in LIGHT_CSS
    assert "--dg-text: #171717" in LIGHT_CSS
    assert "--dg-accent: #171717" in LIGHT_CSS
    assert "--dg-shadow:" in LIGHT_CSS
    assert "--dg-bg: #000000" in CSS
    # Both plot token sets exist, are grey where structure is concerned, and
    # the light hover label stays readable (white on near-black).
    assert set(PLOT_TOKENS) == {"dark", "light"}
    assert PLOT_TOKENS["light"]["accent"] == "#171717"
    assert PLOT_TOKENS["light"]["hover_bg"] == "#171717"
    assert PLOT_TOKENS["light"]["hover_text"] == "#ffffff"
    assert _is_grey(PLOT_TOKENS["light"]["accent"])
    assert _is_grey(CLASS_COLOR_LIGHT)
    assert set(LIGHT_SEVERITY_COLORS) == set(SEVERITY_COLORS)
    # The sun/moon icon button is wired in the app and re-reads session
    # state each rerun; there is no text toggle for the theme anymore.
    app_text = (ROOT / "dashboard" / "app.py").read_text(encoding="utf-8")
    assert 'key="btn_theme_toggle"' in app_text
    assert ":material/light_mode:" in app_text
    assert ":material/dark_mode:" in app_text
    assert "st.toggle(\n        \"Light mode\"" not in app_text
    assert "LIGHT_CSS" in app_text
    assert "PLOT_TOKENS" in app_text


def test_severity_scale_covers_all_levels():
    assert set(SEVERITY_COLORS) == {"critical", "high", "medium", "low", "unknown"}


def test_icon_renders_inline_svg_and_escapes_html():
    rendered = icon("shield-check", 16)
    assert rendered.startswith("<svg")
    assert 'stroke-width="1.8"' in rendered
    assert icon("does-not-exist").startswith("<svg")
    assert esc("<script>") == "&lt;script&gt;"
