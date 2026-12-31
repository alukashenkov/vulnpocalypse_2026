'''Presentation-slide versions of the monthly dashboard's charts.

Every chart on the monthly page is drawn here a second time as a 16:9 slide
(the weekly NVD-status chart as two, one per panel, plus the per-CNA status
bar chart that keeps the weekly share panel company):
the same numbers (each renderer reads the same ``_prep_*`` result the web chart
is drawn from), rethought for a projector — one fixed frame, a title and a
one-line takeaway across the top, direct labels in the right margin instead of
legend boxes, and far fewer numbers per picture.

The frame is PowerPoint's default widescreen slide, 13.333 x 7.5 in, saved at
its exact size (no tight cropping, so every slide has the same ratio). Because
the figure is the size of the slide, a font size here *is* the point size the
audience sees once the picture fills the slide.

Local runs only: ``monthly._SLIDES`` is off on the published path, and the
page lists only the six files in ``monthly.CHART_FILES``.
'''
import collections
import csv
import os
import re
import textwrap
import time
import traceback
from datetime import date, datetime, timedelta

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import matplotlib.lines
import matplotlib.patches
import matplotlib.patheffects as path_effects

from . import monthly as m

# ── Frame ────────────────────────────────────────────────────────────────────
SLIDE_W, SLIDE_H = 13.333, 7.5   # inches; PowerPoint's default 16:9 slide
SLIDE_DPI = 200                  # 2667 x 1500 px

BG = "#1E1E1E"
INK = "#FFFFFF"                  # titles, values
INK2 = "#A4B0BE"                 # subtitles, secondary labels
INK3 = "#747D8C"                 # footer, ruler
GRID = "#3A3F47"
SPINE = "#666B73"

F_TITLE = 24
F_SUB = 12.5
F_TICK = 12
F_LABEL = 11.5      # the main line of a direct label
F_SMALL = 9.5       # the second line of a direct label, pills, small values
F_FOOT = 9.5

# Figure-fraction bands shared by every slide: title, subtitle, content, footer.
TITLE_Y = 0.945
SUB_Y = 0.878
CONTENT_TOP = 0.805
AXES_BOTTOM = 0.15     # charts with x tick labels
FOOT_Y = 0.03

SLIDE_FILES = {
    "yearly_cumulative": "cve_monthly_stats_comparison_yearly_cumulative_slide.png",
    "ytd_growth": "cve_monthly_stats_comparison_ytd_growth_slide.png",
    "sankey_flow": "cve_monthly_stats_comparison_sankey_monthly_slide.png",
    "incomplete_month": "cve_monthly_stats_comparison_incomplete_month_slide.png",
    "projections": "cve_monthly_stats_comparison_projection_slide.png",
    "candidate_track": "cve_monthly_stats_comparison_candidate_track_slide.png",
    "active_cnas": "cve_monthly_stats_comparison_active_cnas_slide.png",
    "daily_by_month": "cve_monthly_stats_comparison_daily_by_month_slide.png",
    "status_yearly": "cve_monthly_stats_comparison_nvd_status_yearly_slide.png",
    "status_weekly_absolute": "cve_monthly_stats_comparison_nvd_status_weekly_absolute_slide.png",
    "status_weekly_normalized": "cve_monthly_stats_comparison_nvd_status_weekly_normalized_slide.png",
    "status_by_cna": "cve_monthly_stats_comparison_nvd_status_by_cna_slide.png",
    "unanalyzed_enrichment_by_cna": "cve_monthly_stats_comparison_nvd_unanalyzed_enrichment_by_cna_slide.png",
    "fanin_chrome": "cve_monthly_stats_comparison_fanin_chrome_slide.png",
    "fanin_chrome_estate": "cve_monthly_stats_comparison_fanin_chrome_estate_slide.png",
    "cwe_chrome": "cve_monthly_stats_comparison_cwe_chrome_slide.png",
    "cwe_android": "cve_monthly_stats_comparison_cwe_android_slide.png",
    "fanout_downstream": "cve_monthly_stats_comparison_fanout_downstream_slide.png",
    "fanout_status": "cve_monthly_stats_comparison_fanout_status_slide.png",
    "fanout_status_timeline": "cve_monthly_stats_comparison_fanout_status_timeline_slide.png",
    "exploitation_vs_volume": "cve_monthly_stats_comparison_exploitation_vs_volume_slide.png",
    "exploitation_share": "cve_monthly_stats_comparison_exploitation_share_slide.png",
    "exploitation_wild": "cve_monthly_stats_comparison_exploitation_wild_vs_volume_slide.png",
    "exploitation_trends": "cve_monthly_stats_comparison_exploitation_trends_slide.png",
    "exploitation_trends_indexed": "cve_monthly_stats_comparison_exploitation_trends_indexed_slide.png",
    "exploitation_trends_24m": "cve_monthly_stats_comparison_exploitation_trends_24m_slide.png",
    "kernel_fixes": "cve_monthly_stats_comparison_kernel_fixes_vs_publishing_slide.png",
    "epss_by_year": "cve_monthly_stats_comparison_epss_recency_by_year_slide.png",
    "epss_cohort_age": "cve_monthly_stats_comparison_epss_recency_cohort_age_slide.png",
    "epss_recall": "cve_monthly_stats_comparison_epss_recall_slide.png",
}

# ── The Chrome fan-in slide's facts ──────────────────────────────────────────
# The two milestones bracketed on the slide — the ones Google's "Chrome:
# Stronger with every update" post (30 Jul 2026) singled out for fixing more
# security bugs than the prior 23 milestones combined. The slide shows only
# this data's own CVE count for them.
CHROME_BLOG_MILESTONES = (149, 150)
# An unlinked CVE joins a release of its Chrome version published within this
# many days of it (an advisory's CVEs can trickle into the following day).
CHROME_ATTACH_DAYS = 7


TEXT_LEFT = 0.045
TEXT_RIGHT = 0.955


def _fit_text(fig, txt, min_size, wrap_first=False):
    """Keep a title-band text inside the slide's margins.

    Shrinks the font down to ``min_size`` until the text fits. A subtitle
    (``wrap_first``) that still overflows after a small shrink is broken into
    two lines instead — two lines at a readable size beat one line at a tiny one.
    """
    renderer = fig.canvas.get_renderer()
    fig_w_px = fig.get_figwidth() * fig.dpi
    max_w = TEXT_RIGHT - TEXT_LEFT

    def width():
        return txt.get_window_extent(renderer).width / fig_w_px

    if wrap_first:
        size = txt.get_fontsize()
        while width() > max_w and size > min_size + 1.0:
            size -= 0.5
            txt.set_fontsize(size)
    if wrap_first and width() > max_w:
        s = txt.get_text()
        fit_chars = int(len(s) * max_w / width()) - 1
        txt.set_text(textwrap.fill(s, width=max(fit_chars, 30)))
    size = txt.get_fontsize()
    while width() > max_w and size > min_size:
        size -= 0.5
        txt.set_fontsize(size)


def _data_stamp():
    """Slides carry the data's own date only, never the build date.

    A deck is read long after it was rendered, where ``m._stamp``'s "Generated
    on <today>" dates the picture rather than the numbers in it. The site is
    rebuilt in place and keeps both.
    """
    return f"Data through {m._DATA_THROUGH}" if m._DATA_THROUGH else ""


def _slide(title, subtitle=None, height=SLIDE_H, stamp=None):
    """A blank slide with the title band and footer already in place.

    ``height`` makes a taller frame for a picture that needs the rows; the
    title band and footer keep their distance in inches from the top and
    bottom edges, so they look the same as on every other slide.
    ``stamp`` replaces the footer's "Data through" for a slide whose data is
    not the archive pass's.
    """
    plt.style.use("dark_background")
    fig = plt.figure(figsize=(SLIDE_W, height), facecolor=BG)
    k = SLIDE_H / height
    t = fig.text(
        TEXT_LEFT, 1 - (1 - TITLE_Y) * k, title,
        ha="left", va="top", fontsize=F_TITLE, fontweight="bold", color=INK,
    )
    _fit_text(fig, t, min_size=18)
    if subtitle:
        s = fig.text(
            TEXT_LEFT, 1 - (1 - SUB_Y) * k, subtitle,
            ha="left", va="top", fontsize=F_SUB, color=INK2, style="italic",
            linespacing=1.25,
        )
        _fit_text(fig, s, min_size=10.5, wrap_first=True)
    stamp = stamp or _data_stamp()
    fig.text(
        0.955, FOOT_Y * k,
        f"{stamp} | Data Source: Vulners CVE Archive" if stamp
        else "Data Source: Vulners CVE Archive",
        ha="right", va="bottom", fontsize=F_FOOT, color=INK3, style="italic",
    )
    return fig


def _save(fig, output_filename, what):
    m._add_logo(fig)
    # No bbox_inches="tight": the whole point is that every slide is the same
    # 16:9 frame, whatever is drawn in it.
    fig.savefig(output_filename, dpi=SLIDE_DPI, facecolor=BG, edgecolor="none")
    plt.close(fig)
    m.saved_files_log.append(f"Saved {what} slide to {os.path.abspath(output_filename)}")


def _style_axes(ax):
    ax.set_facecolor(BG)
    ax.grid(True, color=GRID, linestyle="--", linewidth=0.8, alpha=0.7)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(SPINE)
    ax.tick_params(colors="#CCCCCC", labelsize=F_TICK, length=0)


def _stroke(txt, lw=2.0):
    txt.set_path_effects([
        path_effects.Stroke(linewidth=lw, foreground=BG),
        path_effects.Normal(),
    ])


def _end_labels(ax, items, min_gap=0.088, dx=0.0):
    """Direct labels in the margin right of the axes, one per series.

    ``items`` are dicts with ``y`` (data units — where the label wants to sit
    and where its leader starts), ``color``, ``main`` and ``sub`` (the two text
    lines). Labels are nudged apart with ``_spread_label_ys`` so a crowded
    right edge stays legible, and a leader in the series color points from the
    axis edge back to the value the label belongs to.
    """
    if not items:
        return
    y0, y1 = ax.get_ylim()
    to_frac = lambda y: (y - y0) / (y1 - y0)   # noqa: E731
    if ax.get_yscale() == "log":
        to_frac = lambda y: (np.log(y) - np.log(y0)) / (np.log(y1) - np.log(y0))   # noqa: E731
    items = sorted(items, key=lambda it: it["y"], reverse=True)
    targets = [to_frac(it["y"]) for it in items]
    ys = m._spread_label_ys(targets, min_gap, 0.02, 0.98)
    for it, y_line, y_lab in zip(items, targets, ys):
        ax.plot(
            [1.0 + dx, 1.018 + dx], [y_line, y_lab],
            transform=ax.transAxes, color=it["color"], alpha=0.8,
            linewidth=1.2, clip_on=False, solid_capstyle="round",
        )
        ax.plot(
            [1.0 + dx], [y_line], transform=ax.transAxes, marker="o", markersize=5,
            color=it["color"], clip_on=False,
        )
        ax.text(
            1.026 + dx, y_lab + 0.003, it["main"],
            transform=ax.transAxes, ha="left", va="bottom",
            fontsize=F_LABEL, fontweight="bold", color=INK,
        )
        if it.get("sub"):
            ax.text(
                1.026 + dx, y_lab - 0.003, it["sub"],
                transform=ax.transAxes, ha="left", va="top",
                fontsize=F_SMALL, color=INK2,
            )


def _curve(x1, y1, x2, y2, num_points=100):
    """The Sankey band edge: a cubic Bezier with horizontal tangents."""
    cx1 = x1 + (x2 - x1) * 0.4
    cx2 = x2 - (x2 - x1) * 0.4
    t = np.linspace(0, 1, num_points)
    x = (1 - t) ** 3 * x1 + 3 * (1 - t) ** 2 * t * cx1 + 3 * (1 - t) * t ** 2 * cx2 + t ** 3 * x2
    y = (1 - t) ** 3 * y1 + 3 * (1 - t) ** 2 * t * y1 + 3 * (1 - t) * t ** 2 * y2 + t ** 3 * y2
    return x, y


# ── 1. Cumulative CVEs by year ──────────────────────────────────────────────

def slide_yearly_cumulative(daily_counts, anchor_date_str, output_filename=SLIDE_FILES["yearly_cumulative"]):
    p = m._prep_yearly_cumulative(daily_counts, anchor_date_str)
    ref_dates = p["ref_dates"]
    series, dates = p["cumulative_series"], p["dates_series"]
    totals, avg = p["totals"], p["avg_speeds"]
    years = p["years"]
    cur, prev = years[-1], years[-2]
    cur_year = int(anchor_date_str[:4])
    prev_year = cur_year - 1
    passed = {info["prev_year"]: info for info in p["surpassed_info"]}

    fig = _slide(
        f"Cumulative CVE publications: {cur_year} against the four years before it",
        f"{cur_year} to date: {totals[cur]:,} CVEs, {avg[cur]:.0f} a day  ·  "
        f"{prev_year} full year: {totals[prev]:,}, {avg[prev]:.0f} a day  ·  "
        f"★ marks the day {cur_year} passed an earlier year's full-year total",
    )
    ax = fig.add_axes([0.085, AXES_BOTTOM, 0.715, CONTENT_TOP - AXES_BOTTOM])
    _style_axes(ax)

    for y in years[:-1]:
        ax.plot(dates[y], series[y], color=m.YEAR_COLORS[y], linewidth=2.2, alpha=0.9)
    ax.plot(dates[cur], series[cur], color=m.YEAR_COLORS[cur], linewidth=3.6, zorder=4)

    y_top = p["axis_peak"] * 1.06 if totals else 1
    ax.set_ylim(0, y_top)
    ax.set_xlim(ref_dates[0], ref_dates[-1] + timedelta(days=6))

    for y in p["guide_years"]:
        ax.hlines(
            totals[y], ref_dates[0], p["guide_xmax"],
            color=m.YEAR_COLORS[y], linestyle="--", linewidth=1.2, alpha=0.5, zorder=1,
        )

    # The FIRST mid-year forecast as a dashed finish line; once crossed, move
    # its label just left of the crossing star so the curve never slices through it.
    forecast_total, fi_line = p["forecast_total"], p["forecast_info"]
    ax.hlines(
        forecast_total, ref_dates[0], p["guide_xmax"],
        color=INK, linestyle="--", linewidth=1.2, alpha=0.5, zorder=1,
    )
    t = ax.annotate(
        f"{forecast_total:,}  {p['forecast_label']}",
        xy=(fi_line["cross_x"] if fi_line else p["guide_xmax"], forecast_total),
        xytext=(-14 if fi_line else 0, 5), textcoords="offset points",
        ha="right", va="bottom", fontsize=F_SMALL, fontweight="bold", color=INK, zorder=6,
    )
    _stroke(t, 2.5)
    # Twice the previous year's total, drawn and labelled the same way; when the
    # 100k line sits closely above it, flip the label just below its own line.
    goal_total, goal_color = p["goal_total"], m.CUMULATIVE_MARK_STAR
    round_total, ri = p["round_total"], p["round_info"]
    goal_below = 0 < (round_total - goal_total) < 0.055 * y_top
    ax.hlines(
        goal_total, ref_dates[0], p["guide_xmax"],
        color=INK, linestyle="--", linewidth=1.2, alpha=0.5, zorder=1,
    )
    t = ax.annotate(
        f"{goal_total:,}  {p['goal_label']}",
        # Once crossed, just left of the star: the curve runs on through the
        # label's place at the right end.
        xy=(p["goal_info"]["cross_x"] if p["goal_info"] else p["guide_xmax"], goal_total),
        xytext=((-22 if goal_below else -14) if p["goal_info"] else 0, -6 if goal_below else 5), textcoords="offset points",
        ha="right", va="top" if goal_below else "bottom", fontsize=F_SMALL, fontweight="bold", color=INK, zorder=6,
    )
    _stroke(t, 2.5)
    # The 100,000 tier, the same again; its short label stays at the right
    # end, which the curve has passed by December.
    ax.hlines(
        round_total, ref_dates[0], p["guide_xmax"],
        color=INK, linestyle="--", linewidth=1.2, alpha=0.5, zorder=1,
    )
    t = ax.annotate(
        f"{round_total:,}",
        xy=(p["guide_xmax"], round_total), xytext=(0, 5), textcoords="offset points",
        ha="right", va="bottom", fontsize=F_SMALL, fontweight="bold", color=INK, zorder=6,
    )
    _stroke(t, 2.5)
    # Full 2022 in one month finish line, shown once 2026 YTD is within 95% of it.
    m22_total, m22_info = p["month_2022_total"], p["month_2022_info"]
    if p["month_2022_show"] and m22_total:
        ax.hlines(
            m22_total, ref_dates[0], p["guide_xmax"],
            color=INK, linestyle="--", linewidth=1.2, alpha=0.5, zorder=1,
        )
        t = ax.annotate(
            f"{m22_total:,}  {p['month_2022_label']}",
            xy=(m22_info["cross_x"] if m22_info else p["guide_xmax"], m22_total),
            xytext=(-14 if m22_info else 0, 5), textcoords="offset points",
            ha="right", va="bottom", fontsize=F_SMALL, fontweight="bold", color=INK, zorder=6,
        )
        _stroke(t, 2.5)
    # The forecast passed: a star on its line, the date below and to the right.
    if p["forecast_info"]:
        fi = p["forecast_info"]
        ax.plot(
            fi["cross_x"], fi["cross_y"], marker="*", markersize=17,
            color=goal_color, markeredgecolor=INK, markeredgewidth=0.8, zorder=7,
        )
        t = ax.annotate(
            f"passed {fi['short_date_str']}", xy=(fi["cross_x"], fi["cross_y"]),
            xytext=(10, -8), textcoords="offset points", ha="left", va="top",
            fontsize=F_SMALL, fontweight="bold", color=INK, zorder=7,
        )
        _stroke(t, 2.5)
    if p["goal_info"]:
        gi = p["goal_info"]
        ax.plot(
            gi["cross_x"], gi["cross_y"], marker="*", markersize=20,
            color=goal_color, markeredgecolor=INK, markeredgewidth=0.8, zorder=7,
        )
        t = ax.annotate(
            f"reached {gi['short_date_str']}", xy=(gi["cross_x"], gi["cross_y"]),
            xytext=(12, -8), textcoords="offset points", ha="left", va="top",
            fontsize=F_SMALL, fontweight="bold", color=goal_color, zorder=7,
        )
        _stroke(t, 2.5)
    if ri:
        ax.plot(
            ri["cross_x"], ri["cross_y"], marker="*", markersize=20,
            color=goal_color, markeredgecolor=INK, markeredgewidth=0.8, zorder=7,
        )
        t = ax.annotate(
            # Above-left: below the line is the 2× star and its date.
            f"reached {ri['short_date_str']}", xy=(ri["cross_x"], ri["cross_y"]),
            xytext=(-14, 5), textcoords="offset points", ha="right", va="bottom",
            fontsize=F_SMALL, fontweight="bold", color=goal_color, zorder=7,
        )
        _stroke(t, 2.5)
    if p["month_2022_show"] and m22_info:
        ax.plot(
            m22_info["cross_x"], m22_info["cross_y"], marker="*", markersize=20,
            color=goal_color, markeredgecolor=INK, markeredgewidth=0.8, zorder=7,
        )
        t = ax.annotate(
            f"reached {m22_info['short_date_str']}", xy=(m22_info["cross_x"], m22_info["cross_y"]),
            xytext=(-14, -8), textcoords="offset points", ha="right", va="top",
            fontsize=F_SMALL, fontweight="bold", color=goal_color, zorder=7,
        )
        _stroke(t, 2.5)
    for info in p["surpassed_info"]:
        ax.plot(
            info["cross_x"], info["cross_y"], marker="*", markersize=14,
            color="#FFBB33", markeredgecolor=INK, markeredgewidth=0.8, zorder=6,
        )
        t = ax.annotate(
            info["short_date_str"], xy=(info["cross_x"], info["cross_y"]),
            xytext=(-8, 6), textcoords="offset points", ha="right", va="bottom",
            fontsize=F_SMALL, fontweight="bold", color=INK, zorder=6,
        )
        _stroke(t, 2.5)

    # The current year's line ends mid-chart while the year is young; a dotted
    # leader carries its total across to the label column like the others.
    if dates[cur]:
        ax.hlines(
            totals[cur], dates[cur][-1], ax.get_xlim()[1],
            color=m.YEAR_COLORS[cur], linestyle=":", linewidth=1.2, alpha=0.6, zorder=1,
        )

    labels = []
    for y in years:
        display_year = cur_year - (int(cur) - int(y))
        if y == cur:
            main = f"{display_year} to date  {totals[y]:,}"
            sub = f"{avg[y]:.1f} CVEs/day"
        else:
            main = f"{display_year}  {totals[y]:,}"
            sub = f"{avg[y]:.1f}/day"
            if y in passed:
                sub += f"  ·  passed {passed[y]['short_date_str']}"
        labels.append({"y": totals[y], "color": m.YEAR_COLORS[y], "main": main, "sub": sub})
    _end_labels(ax, labels)

    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{int(v):,}"))
    ax.xaxis.set_major_locator(mdates.MonthLocator())
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b"))
    ax.set_ylabel("Cumulative CVEs", fontsize=F_TICK, color=INK2)
    _save(fig, output_filename, "yearly cumulative")


# ── 2. Publishing speed ─────────────────────────────────────────────────────

def slide_ytd_growth(daily_counts_2025, daily_counts_2026, anchor_date_str, output_filename=SLIDE_FILES["ytd_growth"], daily_counts=None):
    p = m._prep_ytd_growth(daily_counts_2025, daily_counts_2026, anchor_date_str, daily_counts=daily_counts)
    cur, prev = p["current_year"], p["prev_year"]
    dates, ma25, ma26 = p["date_series"], p["ma_2025"], p["ma_2026"]
    f25, f26 = p["final_speed_25"], p["final_speed_26"]

    fig = _slide(
        f"CVE publishing speed: 30-day moving average, {cur} against {prev}",
        f"CVEs published per day, {cur} over the same days of {prev}  ·  "
        f"dashed lines are each year's average to date: {f26:.1f} against {f25:.1f} a day",
    )
    ax = fig.add_axes([0.085, AXES_BOTTOM, 0.715, CONTENT_TOP - AXES_BOTTOM])
    _style_axes(ax)

    ax.plot(dates, ma25, color=m.C_BLUE, linewidth=2.2, alpha=0.9)
    ax.plot(dates, ma26, color=m.C_RED, linewidth=3.0, zorder=4)
    ax.fill_between(dates, ma25, color=m.C_BLUE, alpha=0.08)
    ax.fill_between(dates, ma26, color=m.C_RED, alpha=0.08)
    ax.axhline(f26, color=m.C_RED, linestyle="--", linewidth=1.8, alpha=0.85)
    ax.axhline(f25, color=m.C_BLUE, linestyle=":", linewidth=1.5, alpha=0.7)

    peak = max(ma25 + ma26, default=1)
    ax.set_ylim(0, peak * 1.08)
    if dates:
        ax.set_xlim(dates[0], dates[-1] + timedelta(days=1))

    labels = [
        {"y": f26, "color": m.C_RED, "main": f"{f26:.1f}/day", "sub": f"{cur} average to date"},
        {"y": f25, "color": m.C_BLUE, "main": f"{f25:.1f}/day", "sub": f"{prev} average to date"},
    ]
    if ma26:
        labels.append({"y": ma26[-1], "color": m.C_RED, "main": f"{ma26[-1]:.0f}/day",
                       "sub": f"{cur}, last 30 days"})
    if ma25:
        labels.append({"y": ma25[-1], "color": m.C_BLUE, "main": f"{ma25[-1]:.0f}/day",
                       "sub": f"{prev}, same 30 days"})
    _end_labels(ax, labels)

    ax.xaxis.set_major_locator(mdates.MonthLocator())
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b"))
    ax.set_ylabel("CVEs per day", fontsize=F_TICK, color=INK2)
    _save(fig, output_filename, "publishing speed")


# ── Shared Sankey furniture ─────────────────────────────────────────────────
# Both Sankey slides hang their columns from one baseline at one scale, with
# the vertical axis in CVEs: y = -depth. Lane separation is an inward inset of
# each band, in inches, so it costs no layout.
_BAND_INSET_IN = 0.02
_MIN_BAND_IN = 0.01
_HEADER_IN = 0.58        # above the baseline: month name and total
_HEADER_TEXT_IN = 0.47   # where the month name's cap height ends, within that
_FLOOR_PAD_IN = 0.14     # below the deepest column


def _subtitle_bottom(fig):
    """Figure fraction of the subtitle's lower edge (the title's when there is
    none), measured after ``_fit_text`` has shrunk or wrapped it."""
    txt = fig.texts[1] if len(fig.texts) > 1 and fig.texts[1].get_position()[1] == SUB_Y else fig.texts[0]
    y0 = txt.get_window_extent(fig.canvas.get_renderer()).y0
    return y0 / (fig.get_figheight() * fig.dpi)


def _sankey_axes(fig, max_total, n_columns, gutter_in, values_in, top=CONTENT_TOP, bottom=0.085):
    """An axes spanning the slide's width, scaled so the deepest column fills
    the band between ``top`` and ``bottom`` (figure fractions). Returns
    ``(ax, geom)`` with the conversions the drawing needs: ``cpi`` (CVEs per
    inch), ``x_in`` (data units per inch), ``span``."""
    ax = fig.add_axes([0, bottom, 1, top - bottom])
    ax.set_facecolor(BG)
    ax_h = (top - bottom) * SLIDE_H
    col_h = ax_h - _HEADER_IN - _FLOOR_PAD_IN
    cpi = max(max_total, 1) / col_h
    span = n_columns - 1
    x_range = span / (1.0 - (gutter_in + values_in) / SLIDE_W)
    x_in = x_range / SLIDE_W
    ax.set_xlim(-gutter_in * x_in, span + values_in * x_in)
    ax.set_ylim(-(max_total + _FLOOR_PAD_IN * cpi), _HEADER_IN * cpi)
    ax.axis("off")
    return ax, {"cpi": cpi, "x_in": x_in, "span": span}


def _draw_span(y0, y1, cpi):
    h = y1 - y0
    if h <= 0:
        return y0, y1
    d = min(_BAND_INSET_IN * cpi, max(0.0, (h - _MIN_BAND_IN * cpi) / 2.0))
    return y0 + d, y1 - d


def _stack_positions(volumes_per_stage, all_items):
    """Every column hung from y = 0, stacked downward in lane order."""
    positions = []
    for volumes in volumes_per_stage:
        pos = {}
        cursor = 0.0
        for item in all_items:
            h = volumes[item]
            pos[item] = (cursor - h, cursor)
            cursor -= h
        positions.append(pos)
    return positions


def _draw_bands(ax, positions, all_items, colors, cpi, alpha):
    for s in range(len(positions) - 1):
        pos_s, pos_s1 = positions[s], positions[s + 1]
        for item in all_items:
            a0, a1 = _draw_span(*pos_s[item], cpi)
            b0, b1 = _draw_span(*pos_s1[item], cpi)
            x_top, y_top = _curve(s, a1, s + 1, b1)
            x_bot, y_bot = _curve(s, a0, s + 1, b0)
            ax.fill(
                np.concatenate([x_top, x_bot[::-1]]),
                np.concatenate([y_top, y_bot[::-1]]),
                color=colors.get(item, m.SANKEY_OTHERS_COLOR), alpha=alpha, edgecolor="none",
            )
        # The underside of the last lane is the column total: the growth curve.
        last = all_items[-1]
        cx, cy = _curve(s, pos_s[last][0], s + 1, pos_s1[last][0])
        ax.plot(cx, cy, color=INK, alpha=0.22, linewidth=1.0, zorder=2)


def _draw_ruler(ax, max_total, geom, x_from, x_to, x_ticks):
    """Depth below the baseline, in CVEs — what lets a lane in one column be
    read against a whole column somewhere else."""
    ax.plot([x_from, x_to], [0, 0], color=INK, alpha=0.25, linewidth=1.2, zorder=0.5)
    step = next(
        (s for s in (100, 250, 500, 1000, 2000, 2500, 5000, 10000, 20000) if max_total / s <= 5),
        20000,
    )
    for depth in range(0, int(max_total) + 1, step):
        if depth:
            ax.plot([x_from, x_to], [-depth] * 2, color=INK, alpha=0.09, linewidth=0.8, zorder=0.5)
        tick = f"{depth / 1000:g}k" if step >= 1000 and depth else f"{depth:,}"
        ax.text(x_ticks, -depth, tick, ha="left", va="center", color=INK3, fontsize=F_SMALL)
    ax.text(
        x_ticks, 0.06 * geom["cpi"], "CVEs\ndeep", ha="left", va="bottom",
        color=INK3, fontsize=8.5, style="italic", linespacing=1.1,
    )


def _draw_columns(ax, positions, all_items, volumes_per_stage, colors, geom,
                  label_all=(), label_min_in=0.2, others_counts=None, swatch_columns=()):
    """Node blocks and their values. Columns listed in ``label_all`` print every
    lane's value, nudged apart with a leader; elsewhere a value appears only
    where its own lane has the room, which keeps small lanes honest. Columns in
    ``swatch_columns`` put the lane colour in a square ahead of each value, the
    way ``_draw_names`` does for the names, so a stack of numbers too tightly
    packed to trace back along its leaders can still be read off by colour."""
    cpi, x_in = geom["cpi"], geom["x_in"]
    half_w = 0.055 * x_in
    for s, pos in enumerate(positions):
        volumes = volumes_per_stage[s]
        spread = None
        if s in label_all:
            centers = [sum(pos[item]) / 2.0 for item in all_items]
            floor = min(centers[-1], pos[all_items[-1]][0]) - 0.12 * cpi
            spread = m._spread_label_ys(centers, 0.15 * cpi, floor, 0.0)
        for i, item in enumerate(all_items):
            y0, y1 = pos[item]
            val = volumes[item]
            if val <= 0:
                continue
            d0, d1 = _draw_span(y0, y1, cpi)
            ax.add_patch(plt.Rectangle(
                (s - half_w, d0), 2 * half_w, d1 - d0,
                facecolor=colors.get(item, m.SANKEY_OTHERS_COLOR), edgecolor="none", zorder=3,
            ))
            center = (y0 + y1) / 2.0
            if spread is None and (y1 - y0) < label_min_in * cpi:
                continue
            text = f"{val:,}"
            if item == "Others" and others_counts is not None:
                text = f"{val:,} [{others_counts[s]}]"
            label_y = spread[i] if spread is not None else center
            label_x = s + (0.16 if spread is not None else 0.09) * x_in
            if spread is not None and abs(label_y - center) > 0.03 * cpi:
                ax.plot(
                    [label_x - 0.03 * x_in, s + half_w + 0.01 * x_in], [label_y, center],
                    color=INK, alpha=0.35, linewidth=0.8, zorder=3.5,
                )
            text_x = label_x
            if s in swatch_columns:
                ax.plot(
                    [label_x + 0.04 * x_in], [label_y], marker="s", markersize=6.5,
                    linestyle="none", markerfacecolor=colors.get(item, m.SANKEY_OTHERS_COLOR),
                    markeredgecolor="none", clip_on=False, zorder=4,
                )
                text_x = label_x + 0.115 * x_in
            t = ax.text(
                text_x, label_y, text, ha="left", va="center", color=INK,
                fontsize=F_SMALL if spread is not None else 9, fontweight="bold", zorder=4,
            )
            _stroke(t, 1.8)


def _draw_headers(ax, labels, totals, geom):
    cpi = geom["cpi"]
    for s, (label, total) in enumerate(zip(labels, totals)):
        ax.text(s, 0.30 * cpi, label, ha="center", va="bottom", color=INK, fontsize=12.5, fontweight="bold")
        ax.text(s, 0.07 * cpi, f"({total:,})", ha="center", va="bottom", color=INK2, fontsize=10.5)


def _draw_names(ax, positions, all_items, geom, column=0, colors=None):
    """CNA names beside one column, nudged apart, each with a leader back to
    its lane and, when ``colors`` is given, a swatch of the lane colour, so a
    lane too thin to show its colour can still be matched by name."""
    cpi, x_in = geom["cpi"], geom["x_in"]
    pos = positions[column]
    centers = [sum(pos[item]) / 2.0 for item in all_items]
    floor = min(centers[-1], pos[all_items[-1]][0]) - 0.3 * cpi
    ys = m._spread_label_ys(centers, 0.165 * cpi, floor, 0.0)
    lead_x = column - (0.21 if colors else 0.30) * x_in
    for item, center, y in zip(all_items, centers, ys):
        if abs(y - center) > 0.02 * cpi:
            ax.plot(
                [lead_x, column - 0.16 * x_in, column - 0.07 * x_in],
                [y, y, center],
                color=INK, alpha=0.3, linewidth=0.8, solid_joinstyle="round", zorder=3.5,
            )
        if colors:
            ax.plot(
                [column - 0.25 * x_in], [y], marker="s", markersize=7, linestyle="none",
                markerfacecolor=colors.get(item, m.SANKEY_OTHERS_COLOR), markeredgecolor="none",
                clip_on=False, zorder=4,
            )
        ax.text(
            column - 0.33 * x_in, y, item, ha="right", va="center",
            color=INK, fontsize=10.5, fontweight="bold",
        )


# ── 2b. CVEs per day, one panel per month ───────────────────────────────────

def slide_daily_by_month(daily_counts, anchor_date, anchor_month_complete=False,
                         output_filename=SLIDE_FILES["daily_by_month"]):
    """CVEs published per day, a small panel per month on one shared y axis.
    Same prep as the web chart."""
    p = m._prep_daily_by_month(daily_counts, anchor_date, anchor_month_complete)
    if p is None:
        return
    panels = p["panels"]
    n = len(panels)
    ncols = n if n <= 4 else -(-n // 2)
    nrows = -(-n // ncols)
    a, b, busiest = p["first_whole"], p["last_whole"], p["busiest"]

    title = f"CVEs published per day, {p['year']}"
    if a is not b and a["median"]:
        title = (f"The median day went from {a['median']:,.0f} CVEs in {a['short']} "
                 f"to {b['median']:,.0f} in {b['short']}")
    fig = _slide(
        title,
        "One panel per month, every panel on the same scale  ·  bar = CVEs published that day, "
        "gray = Saturday/Sunday  ·  dashed = the month's median day  ·  "
        f"red = busiest day so far ({busiest['date'].strftime('%b')} {busiest['date'].day}, "
        f"{busiest['count']:,})",
    )
    left, right, bottom, top = 0.065, 0.975, 0.09, CONTENT_TOP - 0.035
    gs = fig.add_gridspec(nrows, ncols, left=left, right=right, bottom=bottom, top=top,
                          wspace=0.12, hspace=0.42)
    y_top = p["y_max"] * 1.18
    first_ax = None
    for i, panel in enumerate(panels):
        r, c = divmod(i, ncols)
        ax = fig.add_subplot(gs[r, c], sharey=first_ax)
        first_ax = first_ax or ax
        _style_axes(ax)
        ax.grid(False, axis="x")
        days = [x for x in panel["days"] if not x["future"]]
        ax.bar([x["day"] for x in days], [x["count"] for x in days], 0.78,
               color=[m.C_RED if x is busiest else INK3 if x["weekend"] else m.C_BLUE for x in days],
               zorder=3)
        future = [x["day"] for x in panel["days"] if x["future"]]
        if future:
            ax.axvspan(future[0] - 0.5, future[-1] + 0.5, color=INK, alpha=0.05, zorder=1)
        ax.plot([0.5, days[-1]["day"] + 0.5], [panel["median"]] * 2, color=m.C_YELLOW,
                linewidth=1.6, linestyle=(0, (5, 3)), zorder=4)
        # Inside the panel, over its first days: the gutter between panels is
        # too narrow for a label hanging off the line's end.
        t = ax.annotate(f"median {panel['median']:,.0f}", xy=(0.6, panel["median"]),
                        xytext=(0, 3), textcoords="offset points", ha="left", va="bottom",
                        fontsize=F_SMALL, fontweight="bold", color=m.C_YELLOW, zorder=6)
        _stroke(t, 2.5)
        pk = panel["peak"]
        t = ax.annotate(f"{pk['count']:,}", xy=(pk["day"], pk["count"]), xytext=(0, 3),
                        textcoords="offset points", ha="center", va="bottom", fontsize=F_SMALL,
                        fontweight="bold", color=m.C_RED if pk is busiest else INK, zorder=6)
        _stroke(t, 2.5)
        span = f" 1–{panel['days_seen']}" if panel["partial"] else ""
        ax.set_title(f"{panel['short']}{span}  ·  {panel['total']:,}", fontsize=F_LABEL,
                     fontweight="bold", color=INK, pad=6)
        ax.set_xlim(0.3, 31.7)
        ax.set_ylim(0, y_top)
        ax.set_xticks([1, 8, 15, 22, 29])
        ax.tick_params(labelsize=F_SMALL)
        ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, pos: f"{int(v):,}"))
        if c:
            ax.tick_params(labelleft=False)
        else:
            ax.set_ylabel("CVEs per day", fontsize=F_SMALL, color=INK2)
    _save(fig, output_filename, "CVEs per day by month")


# ── 3. Monthly flow by CNA ──────────────────────────────────────────────────

def slide_sankey_flow(stats, partial_stats, top_names, anchor_date, anchor_month_complete=False,
                      output_filename=SLIDE_FILES["sankey_flow"]):
    # Ordered by the newest month, like the month-ordered web chart: the slide's
    # one-line takeaway names that month's top N CNAs, and a stack in the year's
    # order puts a different N lanes at the top — nothing the reader adds up on
    # the slide would come to the number in the sentence.
    p = m._prep_sankey_flow(stats, partial_stats, top_names, anchor_date, anchor_month_complete,
                            rank_by="anchor_month")
    stages, labels = p["stages"], p["stage_labels"]
    all_items, top = p["all_items"], p["sorted_top_names"]
    raw, totals, max_total, colors = p["raw_data"], p["totals"], p["max_total"], p["colors"]
    cur, prev = p["current_year"], p["prev_year"]
    ref_idx, ref_total, ref_label = p["ref_idx"], p["ref_total"], p["ref_label"]
    c = p["callout"]

    # The web chart's callout paragraph becomes the slide's one-line takeaway.
    if p["show_ref"] and c and c["n_cnas"] < len(top) and c["cum"] >= m._SANKEY_ALMOST * ref_total:
        subtitle = (
            f"{labels[-1]}: {c['top_phrase']} {c['verb']} all of {ref_label} — "
            f"{c['cum']:,} CVEs from {c['pub_phrase']} against {ref_total:,} from "
            f"{c['ref_publishers']}  ·  every column hangs from one baseline at one scale"
        )
    else:
        subtitle = (
            "Every column hangs from the same baseline at one scale, so equal heights mean "
            f"equal CVE counts  ·  {p['order_note'][0].lower() + p['order_note'][1:-1]}"
        )
    fig = _slide(
        f"CVEs by month and CNA: the top {len(top)} publishers, "
        f"Dec {prev} – {p['months_abbrev'][p['anchor_month_str']]} {cur}",
        subtitle,
    )

    # Ten columns want every inch of height: the headers start a quarter inch
    # under the subtitle (wrapped or not) and the deepest column stops just
    # short of the footer.
    # The last column prints every lane's value with a colour swatch ahead of
    # it, so the value margin has to hold swatch + number + the ruler's ticks.
    ax, geom = _sankey_axes(
        fig, max_total, len(stages), gutter_in=1.5, values_in=1.62,
        top=_subtitle_bottom(fig) - (0.25 - (_HEADER_IN - _HEADER_TEXT_IN)) / SLIDE_H,
        bottom=FOOT_Y + (F_FOOT / 72 + 0.06) / SLIDE_H - _FLOOR_PAD_IN / SLIDE_H,
    )
    cpi, x_in, span = geom["cpi"], geom["x_in"], geom["span"]
    positions = _stack_positions(raw, all_items)

    _draw_ruler(ax, max_total, geom, -0.08 * x_in, span + 1.10 * x_in, span + 1.16 * x_in)
    _draw_bands(ax, positions, all_items, colors, cpi, alpha=0.38)

    if p["show_ref"]:
        ax.plot(
            [-0.08 * x_in, span + 0.55 * x_in], [-ref_total] * 2,
            color=m.C_YELLOW, alpha=0.6, linewidth=1.5, linestyle=(0, (7, 5)), zorder=2.2,
        )
        t = ax.text(
            ref_idx + 0.09 * x_in, -ref_total - 0.03 * cpi, f"all of {ref_label} ({ref_total:,})",
            ha="left", va="top", color=m.C_YELLOW, fontsize=10.5, fontweight="bold", zorder=4,
        )
        _stroke(t, 2.5)

    others_counts = [
        sum(1 for k, v in st["data"].items() if k not in top and v > 0) for st in stages
    ]
    # 0.14in is about as thin a lane as a 9pt value can sit in — at this year's
    # scale roughly 350 CVEs, so the mid-size lanes of the inner months get
    # their numbers too.
    _draw_columns(
        ax, positions, all_items, raw, colors, geom,
        label_all=(len(stages) - 1,), label_min_in=0.14, others_counts=others_counts,
        swatch_columns=(len(stages) - 1,),
    )
    _draw_headers(ax, labels, totals, geom)
    _draw_names(ax, positions, all_items, geom, column=0, colors=colors)
    _save(fig, output_filename, "monthly flow Sankey")


# ── 4. One month, three ways ────────────────────────────────────────────────

def slide_incomplete_month(data_2025_partial, data_2026_partial, prev_data_partial, top_names,
                           range_label, prev_range_label, prev_year_str, anchor_date,
                           center_is_complete=False, rank_colors=None,
                           output_filename=SLIDE_FILES["incomplete_month"]):
    p = m._prep_incomplete_sankey(
        data_2025_partial, data_2026_partial, prev_data_partial, top_names,
        range_label, prev_range_label, prev_year_str, anchor_date,
        center_is_complete=center_is_complete, rank_colors=rank_colors,
    )
    stages, labels = p["stages"], p["stage_labels"]
    all_items, top, colors = p["all_items"], p["sorted_top_names"], p["colors"]
    exact, totals = p["exact_data"], p["display_totals"]
    cur, prev = p["current_year"], p["prev_year"]
    max_total = max(totals) if totals else 1

    mom = (totals[1] - totals[0]) / totals[0] * 100 if totals[0] else 0.0
    yoy = (totals[1] - totals[2]) / totals[2] * 100 if totals[2] else 0.0
    what = "the month just closed" if center_is_complete else "the month so far"
    fig = _slide(
        f"{range_label} {cur}: {what}, month over month and year over year",
        f"{labels[1]}: {totals[1]:,} CVEs — {mom:+.0f}% on {prev_range_label} ({totals[0]:,}), "
        f"{yoy:+.0f}% on {range_label} {prev} ({totals[2]:,})  ·  "
        f"columns hang from one baseline at one scale, lanes sorted by the middle column",
    )

    ax, geom = _sankey_axes(fig, max_total, len(stages), gutter_in=1.55, values_in=1.35)
    cpi, x_in, span = geom["cpi"], geom["x_in"], geom["span"]
    positions = _stack_positions(exact, all_items)

    _draw_ruler(ax, max_total, geom, -0.08 * x_in, span + 0.62 * x_in, span + 0.70 * x_in)
    _draw_bands(ax, positions, all_items, colors, cpi, alpha=0.35)
    others_counts = [
        sum(1 for k, v in st["data"].items() if k not in top and v > 0) for st in stages
    ]
    # With only three stops there is room to print every lane's value in every
    # column, which is what makes the per-CNA comparison readable.
    _draw_columns(
        ax, positions, all_items, exact, colors, geom,
        label_all=tuple(range(len(stages))), others_counts=others_counts,
    )
    _draw_headers(ax, labels, totals, geom)
    _draw_names(ax, positions, all_items, geom, column=0, colors=colors)
    _save(fig, output_filename, "month comparison Sankey")


# ── 5. Year-end projections ─────────────────────────────────────────────────

def slide_projections(stats, completed_month_strs, slope, intercept, partial_stats=None,
                      current_month_str=None, current_month_yoy_growth=None, anchor_date=None,
                      output_filename=SLIDE_FILES["projections"], current_month_is_projected=False):
    p = m._prep_projections(
        stats, completed_month_strs, slope, intercept, partial_stats=partial_stats,
        current_month_str=current_month_str, current_month_yoy_growth=current_month_yoy_growth,
        anchor_date=anchor_date, current_month_is_projected=current_month_is_projected,
    )
    cur, prev = p["current_year"], p["prev_year"]
    names = p["months_names"]
    n_comp, last = p["n_comp"], p["last_comp_idx"]
    cur_idx, start_proj = p["cur_month_idx"], p["start_proj_idx"]
    y25 = p["y_2025_cum"]
    y_act = p["y_2026_actual_cum"]
    y_rr, y_rr_proj = p["y_2026_runrate_cum"], p["y_2026_runrate_proj_cum"]
    y_bsl = p["y_2026_proj_cum"]
    yoy_act, yoy_rr, yoy_bsl = p["yoy_2026"], p["yoy_2026_runrate"], p["yoy_2026_green"]
    all_actual = n_comp >= 12

    fig = _slide(
        f"{cur} cumulative CVEs against {prev}, projected to December",
        f"Solid = actual  ·  dash-dot = {cur} run-rate (fitted year-over-year trend)  ·  "
        f"dashed = fixed 100k baseline  ·  * = projected  ·  boxes = growth on the same month of {prev}",
    )
    ax = fig.add_axes([0.085, AXES_BOTTOM, 0.735, CONTENT_TOP - AXES_BOTTOM])
    _style_axes(ax)

    ax.plot(names, y25, color=m.C_BLUE, marker="o", markersize=4.5, linewidth=2.2, alpha=0.8,
            zorder=2, label=f"{prev} cumulative")
    ax.plot(names[start_proj:], y_bsl[start_proj:], color=m.C_GREEN, marker="o", markersize=5,
            markerfacecolor="none", linestyle="--", linewidth=2.8, zorder=3,
            label=f"{cur} projected, 100k baseline")
    ax.plot(names[last:], y_rr_proj[last:], color=m.C_RED, marker="o", markersize=5,
            markerfacecolor="none", linestyle="-.", linewidth=2.8, zorder=4,
            label=f"{cur} projected, run-rate")
    ax.plot(names[:n_comp], y_act[:n_comp], color=m.C_RED, marker="o", markersize=5.5,
            linewidth=3.2, zorder=5, label=f"{cur} cumulative, actual")

    def pill(x, y, text, color, dx, dy, ha, va, style="solid"):
        ax.annotate(
            text, xy=(x, y), xytext=(dx, dy), textcoords="offset points", ha=ha, va=va,
            fontsize=F_SMALL, fontweight="bold", color=color,
            bbox=dict(boxstyle="round,pad=0.25", fc="#262626", ec=color, alpha=0.9, lw=1.2, linestyle=style),
            zorder=6,
        )

    def value(x, y, text, dx, dy, ha, va, color=INK, size=F_SMALL + 0.5, weight="normal"):
        ax.annotate(
            text, xy=(x, y), xytext=(dx, dy), textcoords="offset points", ha=ha, va=va,
            fontsize=size, color=color, fontweight=weight, zorder=6,
        )

    # Growth boxes go on every month the web chart labels: solid for actuals,
    # dotted for the run-rate forecast, dashed for the 100k baseline. The two
    # projected series ride the same rising segment, so the upper one's labels
    # sit above-left and the lower one's below-right, in the empty wedges.
    def rr_pill_text(i):
        # The running month's rate drops '*' only when it is a measured partial
        # YoY; when upgraded to actual + 30d MA * remaining days, keep '*'.
        if i == cur_idx and not p["cur_month_is_projected"]:
            return f"{yoy_rr[i]:+.1f}%"
        return f"{yoy_rr[i]:+.1f}%*"

    for i in range(12):
        if i <= last:
            v = y_act[i]
            above = v >= y25[i]
            if i < 11:   # December's totals are read off the margin labels
                value(i, v, f"{v:,}", 0, 9 if above else -9, "center", "bottom" if above else "top")
            pill(i, v, f"{yoy_act[i]:+.1f}%", m.C_RED, 0, 27 if above else -27,
                 "center", "bottom" if above else "top")
            # The baseline's own call for a month the calendar has overtaken —
            # kept under the curve so the miss stays visible.
            if i >= m._BASELINE_PROJ_IDX and y_bsl[i] is not None and i < 11:
                value(i, y_bsl[i], f"{y_bsl[i]:,}*", 0, -9, "center", "top", color=INK2)
                pill(i, y_bsl[i], f"{yoy_bsl[i]:+.1f}%*", m.C_GREEN, 0, -27, "center", "top", "dashed")
        else:
            # Upper series' labels above-left, lower series' below-right. December's
            # totals are read off the margin labels, so only its boxes stay, hugging
            # the points: further out they land on the lines arriving from November.
            rr = (y_rr[i], rr_pill_text(i), m.C_RED, "dotted", INK)
            bsl = (y_bsl[i], f"{yoy_bsl[i]:+.1f}%*", m.C_GREEN, "dashed", INK2)
            hi, lo = (rr, bsl) if rr[0] >= bsl[0] else (bsl, rr)
            if i < 11:
                value(i, hi[0], f"{hi[0]:,}*", -9, 9, "right", "bottom", color=hi[4])
                value(i, lo[0], f"{lo[0]:,}*", 9, -9, "left", "top", color=lo[4])
            up, down = (27, -27) if i < 11 else (12, -14)
            pill(i, hi[0], hi[1], hi[2], -9, up, "right", "bottom", hi[3])
            pill(i, lo[0], lo[1], lo[2], 9, down, "left", "top", lo[3])

    peak = max([*p["y_2026_full_cum"], *y_rr] + [v for v in y_bsl if v is not None] + y25)
    ax.set_ylim(0, peak * 1.12)
    ax.set_xlim(-0.3, 11.4)
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{int(v):,}"))
    ax.set_ylabel("Cumulative CVEs", fontsize=F_TICK, color=INK2)
    ax.legend(loc="upper left", facecolor="#262626", edgecolor="#444444", fontsize=10.5)

    star = "" if all_actual else "*"
    labels = [
        {"y": y_rr[11], "color": m.C_RED, "main": f"{y_rr[11]:,}{star}",
         "sub": f"{cur} full year, actual" if all_actual else f"{cur} run-rate projection"},
        {"y": y_bsl[11], "color": m.C_GREEN, "main": f"{y_bsl[11]:,}*", "sub": "100k baseline"},
        {"y": y25[11], "color": m.C_BLUE, "main": f"{y25[11]:,}", "sub": f"{prev} full year"},
    ]
    _end_labels(ax, labels)
    _save(fig, output_filename, "projection")


# ── 6. The reserved backlog ─────────────────────────────────────────────────

def slide_candidate_track(candidate_stats, anchor_date=None, anchor_month_complete=False,
                          output_filename=SLIDE_FILES["candidate_track"]):
    p = m._prep_candidate_track(candidate_stats, anchor_date=anchor_date,
                                anchor_month_complete=anchor_month_complete)
    if p is None:
        return
    months, totals, rows, mat, vmax = p["months"], p["totals"], p["rows"], p["mat"], p["vmax"]
    year = p["year"]
    rank_m = p["ranked_month"] or months[-1]

    fig = _slide(
        f"Hidden volume: who feeds the reserved CVE backlog in {year}",
        f"{p['grand_total']:,} CVE IDs reserved but not yet published in {year}, none of them counted "
        "in the other charts  ·  cell = reserved CVEs a source touched that month  ·  brighter = more"
        + (f"  ·  rows ranked by {datetime.strptime(rank_m, '%Y-%m').strftime('%b')}"
           if p["ranked_by"] == "last_month" else ""),
    )
    ax = fig.add_axes([0.125, 0.09, 0.83, 0.67])
    ax.set_facecolor(BG)
    ax.imshow(mat, aspect="auto", cmap="inferno", vmin=0, vmax=vmax)

    ax.set_xticks(range(len(months)))
    ax.set_xticklabels(
        [
            (f"{datetime.strptime(mo, '%Y-%m').strftime('%b')} 1–{p['partial_day']}\n{totals[mo]:,} CVEs"
             if mo == p["partial_month"]
             else f"{datetime.strptime(mo, '%Y-%m').strftime('%b')}\n{totals[mo]:,} CVEs")
            for mo in months
        ],
        fontsize=9.5, fontweight="bold", color=INK, linespacing=1.15,
    )
    ax.xaxis.set_ticks_position("top")
    ax.tick_params(axis="x", labeltop=True, labelbottom=False, length=0, pad=6)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels(rows, fontsize=10, fontweight="bold", color=INK)
    ax.tick_params(axis="y", length=0, pad=8)

    for i in range(len(rows)):
        for j in range(len(months)):
            v = int(mat[i, j])
            if v > 0:
                ax.text(
                    j, i, f"{v}", ha="center", va="center", fontsize=9.5, fontweight="bold",
                    color="#111111" if mat[i, j] > vmax * 0.5 else "#EAEAEA",
                )
    for s in ("top", "right", "left", "bottom"):
        ax.spines[s].set_visible(False)
    ax.set_xticks(np.arange(-0.5, len(months), 1), minor=True)
    ax.set_yticks(np.arange(-0.5, len(rows), 1), minor=True)
    ax.grid(which="minor", color=BG, linewidth=2)
    ax.tick_params(which="minor", length=0)
    _save(fig, output_filename, "candidate track")


def slide_active_cnas(stats, anchor_date, anchor_month_complete=False,
                      output_filename=SLIDE_FILES["active_cnas"]):
    """The headcount behind the volume: CNAs active per month (bars, split into
    those already seen this year and those arriving) against the running count
    of distinct CNAs since January 1st (line). Same prep as the web chart."""
    p = m._prep_active_cnas(stats, anchor_date, anchor_month_complete)
    if p is None:
        return
    rows = p["rows"]
    first, last = rows[0], rows[-1]

    roster = p["roster_total"]
    roster_prog = p.get("roster_progression", False)
    has_new_pub = p.get("roster_new_total") is not None
    if roster_prog:
        pub_note = "; green fill & n/m = new CNAs that published" if has_new_pub else ""
        roster_subtitle = (
            f"  ·  grey = listed on cve.org (1st \u2192 month-end; dashed = incomplete {last['label']}{pub_note})"
            if last["partial"]
            else f"  ·  grey = listed on cve.org (1st \u2192 month-end{pub_note})"
        )
        line_subtitle = "red = distinct since Jan 1"
    elif roster:
        roster_subtitle = f"  ·  dashed = every CNA cve.org lists ({p['roster_retrieved']})"
        line_subtitle = "line = distinct CNAs since Jan 1"
    else:
        roster_subtitle = ""
        line_subtitle = "line = distinct CNAs since Jan 1"
    fig = _slide(
        f"Active CNAs month by month, {p['year']}",
        "Active = published ≥1 CVE that month  ·  "
        "bar = active (green = first time this year)  ·  "
        + line_subtitle
        + roster_subtitle,
    )
    ax = fig.add_axes([0.085, AXES_BOTTOM, 0.715, CONTENT_TOP - AXES_BOTTOM])
    _style_axes(ax)
    ax.grid(False, axis="x")

    bar_w = 0.6
    x = np.arange(len(rows))
    returning = np.array([r["returning"] for r in rows], dtype=float)
    new = np.array([r["new"] for r in rows], dtype=float)
    cumulative = np.array([r["cumulative"] for r in rows], dtype=float)

    b_ret = ax.bar(x, returning, bar_w, color=m.C_BLUE, edgecolor=BG, linewidth=0.8, alpha=0.95, zorder=3)
    b_new = ax.bar(x, new, bar_w, bottom=returning, color=m.C_GREEN, edgecolor=BG, linewidth=0.8,
                   alpha=0.95, zorder=3)
    for i, r in enumerate(rows):
        if not r["partial"]:
            continue
        for bar, color in ((b_ret[i], m.C_BLUE), (b_new[i], m.C_GREEN)):
            bar.set_alpha(0.35)
            bar.set_edgecolor(color)
            bar.set_linewidth(1.2)
            bar.set_linestyle((0, (3, 2)))

    closed_cum_idx = [i for i, r in enumerate(rows) if not r["partial"]]
    partial_cum_idx = [i for i, r in enumerate(rows) if r["partial"]]
    if closed_cum_idx:
        ax.plot(x[closed_cum_idx], cumulative[closed_cum_idx], color=m.C_RED, linewidth=2.8,
                marker="o", markersize=7, markerfacecolor=m.C_RED, markeredgecolor=BG,
                markeredgewidth=1.2, zorder=5)
        if partial_cum_idx:
            tail_idx = [closed_cum_idx[-1]] + partial_cum_idx
            ax.plot(x[tail_idx], cumulative[tail_idx], color=m.C_RED, linestyle=(0, (5, 3)),
                    linewidth=2.8, zorder=4)
            ax.plot(x[partial_cum_idx], cumulative[partial_cum_idx], linestyle="none",
                    marker="o", markersize=7, markerfacecolor=BG, markeredgecolor=m.C_RED,
                    markeredgewidth=1.8, zorder=6)
    else:
        ax.plot(x, cumulative, color=m.C_RED, linestyle=(0, (5, 3)), linewidth=2.8,
                marker="o", markersize=7, markerfacecolor=BG, markeredgecolor=m.C_RED,
                markeredgewidth=1.8, zorder=5)

    listed_vals = [
        v for r in rows
        for v in (r.get("listed"), r.get("listed_start"))
        if v is not None
    ]
    listed_peak = max(listed_vals, default=roster or 0)
    y_top = max(
        cumulative.max() * 1.14,
        listed_peak * (1.18 if (roster_prog and has_new_pub) else (1.12 if roster_prog else 1.05)),
    )
    if roster_prog:
        listed_idx = [i for i, r in enumerate(rows) if r.get("listed") is not None]
        for i in listed_idx:
            r = rows[i]
            y1 = float(r["listed"])
            y0 = float(r["listed_start"]) if r.get("listed_start") is not None else y1
            lo, hi = min(y0, y1), max(y0, y1)
            h = hi - lo
            new_n = r.get("new_listed")
            pub_n = r.get("new_listed_published")
            pub_frac = min(1.0, max(0.0, pub_n / new_n)) if new_n and pub_n is not None else 0.0
            if h > 0:
                ax.bar(x[i], h, bar_w, bottom=lo, color="#8F9BA8",
                       alpha=0.35 if r["partial"] else 0.80, edgecolor="none", zorder=4)
                if pub_frac > 0:
                    ax.bar(x[i] - bar_w / 2, h, bar_w * pub_frac, bottom=lo, align="edge",
                           color=m.C_GREEN, alpha=0.38 if r["partial"] else 0.78,
                           edgecolor="none", zorder=4.2)
                ax.bar(x[i], h, bar_w, bottom=lo, facecolor="none",
                       edgecolor=INK2 if r["partial"] else "#D5DDE5",
                       linewidth=1.0 if r["partial"] else 0.9,
                       linestyle=(0, (3, 2)) if r["partial"] else "-", zorder=4.5)
            else:
                ax.plot([x[i] - bar_w / 2, x[i] + bar_w / 2], [y1, y1],
                        color=INK2, linewidth=2.0,
                        linestyle=(0, (3, 2)) if r["partial"] else "-", zorder=4)
        for a, b in zip(listed_idx, listed_idx[1:]):
            if b != a + 1:
                continue
            ya = float(rows[a]["listed"])
            yb_start = rows[b].get("listed_start")
            if yb_start is None:
                continue
            ax.plot([x[a] + bar_w / 2, x[b] - bar_w / 2], [ya, float(yb_start)],
                    color=INK2, linestyle=(0, (3, 2)), linewidth=1.1, alpha=0.75, zorder=3)
        for i in listed_idx:
            r = rows[i]
            y1 = float(r["listed"])
            has_start = r.get("listed_start") is not None
            y0 = float(r["listed_start"]) if has_start else y1
            lo, hi = min(y0, y1), max(y0, y1)
            h = hi - lo
            near_red = (hi - r["cumulative"]) < 0.06 * y_top
            top_val = int(y1) if y1 >= y0 else int(y0)
            top_color = "#D5DDE5" if y1 >= y0 else "#8C99A8"
            top_size = F_LABEL if y1 >= y0 else F_SMALL
            top_off = 20 if near_red else 5
            t = ax.annotate(f"{top_val:,}", xy=(x[i], hi),
                            xytext=(0, top_off), textcoords="offset points",
                            ha="center", va="bottom", fontsize=top_size, fontweight="bold",
                            color=top_color, zorder=6)
            _stroke(t, 2.5)
            new_n = r.get("new_listed")
            pub_n = r.get("new_listed_published")
            if new_n and pub_n is not None:
                t_pub = ax.annotate(f"{pub_n}/{new_n}", xy=(x[i], hi),
                                    xytext=(0, top_off + 14), textcoords="offset points",
                                    ha="center", va="bottom", fontsize=F_SMALL, fontweight="bold",
                                    color="#58D68D" if pub_n > 0 else "#7F8C8D", zorder=6)
                _stroke(t_pub, 2.2)
            if has_start and h > 0 and (lo - r["cumulative"]) >= 0.095 * y_top:
                bot_val = int(y0) if y1 >= y0 else int(y1)
                bot_color = "#8C99A8" if y1 >= y0 else "#D5DDE5"
                bot_size = F_SMALL if y1 >= y0 else F_LABEL
                t_lo = ax.annotate(f"{bot_val:,}", xy=(x[i], lo),
                                   xytext=(0, -5), textcoords="offset points",
                                   ha="center", va="top", fontsize=bot_size, fontweight="bold",
                                   color=bot_color, zorder=6)
                _stroke(t_lo, 2.2)
    elif roster:
        ax.axhline(roster, color=INK2, linestyle=(0, (7, 5)), linewidth=1.6, zorder=4)
    for i, r in enumerate(rows):
        t = ax.annotate(f"{r['active']:,}", xy=(x[i], r["active"]), xytext=(0, 5),
                        textcoords="offset points", ha="center", va="bottom",
                        fontsize=F_LABEL, fontweight="bold", color=INK, zorder=6)
        _stroke(t, 2.5)
        if r["new"] >= 12:
            ax.annotate(f"+{r['new']}", xy=(x[i], r["returning"] + r["new"] / 2.0),
                        xytext=(0, 0), textcoords="offset points", ha="center", va="center",
                        fontsize=F_SMALL, fontweight="bold",
                        color=m.C_GREEN if r["partial"] else BG, zorder=6)
        clear = (r["cumulative"] - r["active"]) < 0.06 * y_top
        t = ax.annotate(f"{r['cumulative']:,}", xy=(x[i], r["cumulative"]),
                        xytext=(0, 24 if clear else 9), textcoords="offset points",
                        ha="center", va="bottom", fontsize=F_LABEL, fontweight="bold",
                        color=m.C_RED, zorder=6)
        _stroke(t, 2.5)

    ax.set_xticks(x)
    ax.set_xticklabels(
        [f"{r['label']}\n1–{int(p['anchor_date'][8:10])}" if r["partial"] else r["label"] for r in rows],
        fontsize=F_TICK, fontweight="bold", color=INK,
    )
    ax.set_ylim(0, y_top)
    ax.set_xlim(-0.7, len(rows) - 0.3)
    ax.set_ylabel("CNAs", fontsize=F_TICK, color=INK2)
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, pos: f"{int(v):,}"))

    labels = [
        {"y": last["cumulative"], "color": m.C_RED,
         "main": f"{p['total_cnas']:,} distinct CNAs",
         "sub": f"since Jan 1  ·  January alone: {first['cumulative']:,}"},
        {"y": last["active"], "color": m.C_BLUE,
         "main": f"{last['active']:,} active",
         "sub": f"in {last['label']}" + (f" 1–{int(p['anchor_date'][8:10])}" if last["partial"] else ""),
        },
    ]
    if roster:
        roster_sub = f"{p['roster_share']:.0f}% of them published in {p['year']}"
        if roster_prog and p.get("roster_start") is not None and p.get("roster_delta") is not None:
            since = (
                f"{p['roster_start_label']} 1"
                if p.get("roster_start_is_first")
                else p["roster_start_label"]
            )
            if p.get("roster_new_total") and p.get("roster_new_published") is not None:
                roster_sub = (
                    f"{p['roster_share']:.0f}% published  ·  {p['roster_delta']:+,} since {since}\n"
                    f"new in {p['year']}: {p['roster_new_published']}/{p['roster_new_total']} "
                    f"({p['roster_new_published_share']:.0f}%) published"
                )
            else:
                roster_sub = (
                    f"{p['roster_share']:.0f}% published  ·  "
                    f"{p['roster_delta']:+,} since {since}"
                )
        labels.insert(0, {
            "y": roster, "color": INK2,
            "main": f"{roster:,} listed CNAs",
            "sub": roster_sub,
        })
    _end_labels(ax, labels, min_gap=0.1)

    _save(fig, output_filename, "active CNAs")


# ── 7. NVD status by year ───────────────────────────────────────────────────

def _queue_share(values, statuses, i):
    """Share of bar/column ``i`` still waiting for NVD analysis, in percent."""
    total = sum(values[s][i] for s in statuses)
    queued = sum(values[s][i] for s in statuses if s in m.STATUS_QUEUE)
    return (queued / total * 100.0) if total else 0.0


def slide_status_yearly(status_yearly, anchor_date, output_filename=SLIDE_FILES["status_yearly"]):
    p = m._prep_status_yearly(status_yearly, anchor_date)
    if p is None:
        return
    years, statuses, colors = p["years"], p["statuses"], p["colors"]
    values, totals = p["values"], p["totals"]
    n = len(years)

    subtitle = (
        "Blue = analysed by NVD  ·  gray = Deferred, waved through unanalysed  ·  "
        "warm colors = still in the NVD queue"
    )
    if n >= 2:
        q_now, q_prev = _queue_share(values, statuses, n - 1), _queue_share(values, statuses, n - 2)
        d_now = values["Deferred"][n - 1] / totals[n - 1] * 100 if totals[n - 1] else 0
        subtitle = (
            f"{p['end_label']}: {totals[n - 1]:,} CVEs, {q_now:.0f}% still in the NVD queue "
            f"({q_prev:.0f}% for {years[n - 2]}) and {d_now:.0f}% deferred unanalysed  ·  "
            "blue = analysed, gray = deferred, warm = queued"
        )
    fig = _slide(
        f"CVEs published per year by NVD status, {p['start_year']} – {p['end_label']}",
        subtitle,
    )
    ax = fig.add_axes([0.085, AXES_BOTTOM, 0.715, CONTENT_TOP - AXES_BOTTOM])
    _style_axes(ax)
    ax.grid(False, axis="x")

    x = np.arange(n)
    bottoms = np.zeros(n)
    y_max = max(totals) if totals else 1
    dark_text = {"Modified", "Undergoing Analysis", "Awaiting Analysis"}
    for status, color in zip(statuses, colors):
        vals = np.array(values[status], dtype=float)
        ax.bar(x, vals, 0.7, bottom=bottoms, label=status, color=color, edgecolor=BG, linewidth=1.2, alpha=0.95)
        # A count inside every segment tall enough to hold one.
        for i in range(n):
            if vals[i] >= 0.045 * y_max:
                ax.text(
                    x[i], bottoms[i] + vals[i] / 2.0, f"{int(vals[i]):,}", ha="center", va="center",
                    fontsize=F_SMALL, fontweight="bold",
                    color="#1E1E1E" if status in dark_text else INK,
                )
        bottoms += vals
    for i, total in enumerate(bottoms):
        ax.annotate(
            f"{int(total):,}", xy=(x[i], total), xytext=(0, 6), textcoords="offset points",
            ha="center", va="bottom", fontsize=F_LABEL, fontweight="bold", color=INK,
        )

    ax.set_xticks(x)
    ax.set_xticklabels(
        [f"{y} YTD" if (i == n - 1 and "YTD" in p["end_label"]) else str(y) for i, y in enumerate(years)],
        fontsize=F_TICK, fontweight="bold", color="#E0E0E0",
    )
    ax.set_ylim(0, y_max * 1.08)
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{int(v):,}"))
    ax.set_ylabel("CVEs published", fontsize=F_TICK, color=INK2)
    # Legend in the right margin, top-down in stack order (top of the bar first).
    handles, labels = ax.get_legend_handles_labels()
    ax.legend(
        reversed(handles), reversed(labels), loc="upper left", bbox_to_anchor=(1.02, 1.0),
        facecolor="#262626", edgecolor="#444444", fontsize=F_LABEL, labelspacing=0.9, borderpad=0.8,
    )
    _save(fig, output_filename, "yearly status bar")


# ── 8 & 9. NVD status by week: absolute, then share ─────────────────────────

# Dated events drawn on the share view as quiet vertical rules. Each names the
# status whose weekly series switches on at the event, and the slide checks the
# data for that switch before drawing: the rule is placed on the event date only
# when the series' first sustained non-zero week lies within a week of it,
# otherwise the discrepancy is printed and the rule is skipped.
NVD_STATUS_EVENTS = [
    # NIST, "NVD Updates NVD Operations to Address Record CVE Growth", 15 Apr 2026:
    # CVEs published before 1 Mar 2026 moved to Not Scheduled; enrichment from
    # then on limited to KEV, federal software and EO 14028 critical software.
    {"date": "2026-03-01", "label": "1 Mar 2026 · NVD prioritisation cutoff", "status": "Awaiting Analysis"},
    # The intake queue reappears: "Received" goes from zero to hundreds a week.
    {"date": "2026-07-20", "label": "Jul 2026 · queue returns", "status": "Received"},
]


def _status_switch_on(p, status_weekly, status, sustain=3):
    """First week from which ``status`` is non-zero for ``sustain`` weeks running."""
    keys = [w.isoformat() for w in p["weeks"]]
    vals = [status_weekly.get(k, {}).get(status, 0) for k in keys]
    for i in range(len(vals) - sustain + 1):
        if all(v > 0 for v in vals[i:i + sustain]):
            return p["weeks"][i], vals[i:i + sustain]
    return None, []

def _slide_status_weekly(p, output_filename, normalized, status_weekly=None):
    dates, statuses, colors = p["dates"], p["statuses"], p["colors"]
    series = p["y_normalized"] if normalized else p["y_absolute"]
    last_total = p["week_totals"][-1]
    q_last = sum(
        p["y_absolute"][statuses.index(s)][-1] for s in m.STATUS_QUEUE
    ) / last_total * 100 if last_total else 0.0
    d_last = p["y_absolute"][statuses.index("Deferred")][-1] / last_total * 100 if last_total else 0.0
    week_of = p["weeks"][-1].strftime("%b %d")
    end_of = (p["weeks"][-1] + timedelta(days=6)).strftime("%b %d")

    if normalized:
        title = "Weekly CVE publications by NVD status: the mix"
        subtitle = (
            f"Every week squeezed to the same height, {p['start_str']} to {p['end_str']}  ·  "
            f"week of {week_of}–{end_of}: {q_last:.0f}% in the NVD queue, {d_last:.0f}% deferred"
        )
    else:
        title = "Weekly CVE publications by NVD status"
        subtitle = (
            f"Full weeks, Monday to Sunday, {p['start_str']} to {p['end_str']}  ·  "
            f"week of {week_of}–{end_of}: {last_total:,} CVEs, {q_last:.0f}% still in the NVD queue"
        )
    fig = _slide(title, subtitle)
    ax = fig.add_axes([0.085, AXES_BOTTOM, 0.715, CONTENT_TOP - AXES_BOTTOM])
    _style_axes(ax)

    ax.stackplot(dates, series, labels=statuses, colors=colors, alpha=0.9, edgecolor=BG, linewidth=0.4)
    ax.set_xlim(dates[0], dates[-1])
    if normalized:
        ax.set_ylim(0, 100)
        ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{int(v)}%"))
        ax.set_ylabel("Share of the week's CVEs", fontsize=F_TICK, color=INK2)
    else:
        ax.set_ylim(0, max(p["week_totals"]) * 1.06)
        ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{int(v):,}"))
        ax.set_ylabel("CVEs published per week", fontsize=F_TICK, color=INK2)
    ax.xaxis.set_major_locator(mdates.MonthLocator(bymonth=(1, 4, 7, 10)))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %Y"))
    ax.tick_params(axis="x", labelsize=F_TICK - 1)

    if status_weekly is not None:
        y_top = ax.get_ylim()[1]
        for ev in NVD_STATUS_EVENTS:
            week, head = _status_switch_on(p, status_weekly, ev["status"])
            ev_date = date.fromisoformat(ev["date"])
            print(f"[status_weekly] {ev['status']!r} first sustained non-zero week: {week}, values {head}; "
                  f"event {ev['date']}")
            if week is None or abs((week - ev_date).days) > 7:
                print(f"[status_weekly] event {ev['date']} not confirmed by the data; rule skipped.")
                continue
            x = datetime(ev_date.year, ev_date.month, ev_date.day)
            ax.axvline(x, color=INK2, linestyle=(0, (4, 4)), linewidth=1.1, alpha=0.8, zorder=5)
            # Written along the rule, top down, so two events a few months
            # apart never run into each other or into the band labels.
            t = ax.annotate(ev["label"], xy=(x, 0.97 * y_top), xytext=(-4, 0), textcoords="offset points",
                            rotation=90, rotation_mode="anchor", ha="right", va="bottom",
                            fontsize=F_SMALL, color=INK2, style="italic", zorder=6)
            _stroke(t, 2.5)

    # Each band named at its right-hand end, with last week's value.
    labels = []
    cursor = 0.0
    for s, color, ser in zip(statuses, colors, series):
        v = ser[-1]
        center = cursor + v / 2.0
        cursor += v
        if normalized:
            sub = f"{v:.0f}% of the week" if v >= 0.5 else "under 1%"
        else:
            sub = f"{int(round(v)):,} last week"
        labels.append({"y": center, "color": color, "main": s, "sub": sub})
    _end_labels(ax, labels)
    _save(fig, output_filename, "weekly status (share)" if normalized else "weekly status (absolute)")


def slide_status_weekly_absolute(status_weekly, anchor_date, output_filename=SLIDE_FILES["status_weekly_absolute"]):
    p = m._prep_status_weekly(status_weekly, anchor_date)
    if p is not None:
        _slide_status_weekly(p, output_filename, normalized=False, status_weekly=status_weekly)


def slide_status_weekly_normalized(status_weekly, anchor_date, output_filename=SLIDE_FILES["status_weekly_normalized"]):
    p = m._prep_status_weekly(status_weekly, anchor_date)
    if p is not None:
        _slide_status_weekly(p, output_filename, normalized=True, status_weekly=status_weekly)


# ── 9b. NVD status by CNA: whose CVEs are deferred, analysed, queued ────────

def slide_status_by_cna(status_cna, anchor_date, output_filename=SLIDE_FILES["status_by_cna"]):
    """One stacked horizontal bar per top CNA, in CVEs, under a pooled "Others"
    bar on top: everything each one published since ``STATUS_CNA_START`` by
    NVD status, each segment labelled with its share of the CNA's bar. The
    companion of the weekly status slides, cut by publisher instead of by
    week; same statuses, same colors."""
    p = m._prep_status_by_cna(status_cna, anchor_date)
    if p is None:
        return
    rows, statuses, colors = p["rows"], p["statuses"], p["colors"]
    n = len(rows)
    named = [r for r in rows if not r["pooled"]]

    a_all = p["all_shares"]["Analyzed"] + p["all_shares"]["Modified"]
    q_all = sum(p["all_shares"][s] for s in m.STATUS_QUEUE)
    d_all = p["all_shares"]["Deferred"]
    named_share = p["named_total"] / p["all_total"] * 100.0 if p["all_total"] else 0.0
    most_deferred = max(named, key=lambda r: r["shares"]["Deferred"]) if named else None
    most_queued = max(named, key=lambda r: sum(r["shares"][s] for s in m.STATUS_QUEUE)) if named else None
    start = date.fromisoformat(p["start_str"]).strftime("%-d %b %Y")
    end = date.fromisoformat(p["end_str"]).strftime("%-d %b %Y")

    subtitle = (
        f"{p['all_total']:,} CVEs published {start} – {end}: {a_all:.0f}% analysed by NVD, "
        f"{q_all:.0f}% still in its queue, {d_all:.0f}% deferred unanalysed  ·  "
        f"the {len(named)} named CNAs are {named_share:.0f}% of the volume"
    )
    if most_deferred is not None and most_queued is not None:
        subtitle += (
            f"  ·  most deferred: {most_deferred['name']} ({most_deferred['shares']['Deferred']:.0f}%), "
            f"deepest in the queue: {most_queued['name']} "
            f"({sum(most_queued['shares'][s] for s in m.STATUS_QUEUE):.0f}%)"
        )
    fig = _slide(f"Whose CVEs NVD analyses, defers, or leaves in the queue: top {len(named)} CNAs", subtitle)

    legend_y = 0.075
    axes_bottom = 0.175
    ax = fig.add_axes([0.205, axes_bottom, 0.66, CONTENT_TOP - axes_bottom - 0.01])
    _style_axes(ax)
    ax.grid(False, axis="y")

    y = np.arange(n)[::-1]            # first row (the pooled one) on top
    bar_h = 0.74
    x_max = p["x_max"]
    lefts = np.zeros(n)
    dark_text = {"Modified", "Undergoing Analysis", "Awaiting Analysis"}
    for status, color in zip(statuses, colors):
        vals = np.array([r["counts"][status] for r in rows], dtype=float)
        ax.barh(y, vals, bar_h, left=lefts, label=status, color=color, edgecolor=BG, linewidth=1.0, alpha=0.95)
        # The segment's share of its own bar, where the segment can hold it.
        for i, r in enumerate(rows):
            if vals[i] >= 0.045 * x_max:
                ax.text(
                    lefts[i] + vals[i] / 2.0, y[i], f"{r['shares'][status]:.0f}%", ha="center", va="center",
                    fontsize=F_SMALL, fontweight="bold",
                    color=BG if status in dark_text else INK,
                )
        lefts += vals

    for i, r in enumerate(rows):
        ax.text(
            r["total"] + 0.012 * x_max, y[i], f"{r['total']:,}", ha="left", va="center",
            fontsize=F_SMALL, fontweight="bold", color=INK2 if r["pooled"] else "#E0E0E0",
        )

    ax.set_yticks(y)
    ax.set_yticklabels([r["name"] for r in rows], fontsize=F_TICK, fontweight="bold", color="#E0E0E0")
    if rows[0]["pooled"]:
        ax.get_yticklabels()[0].set_color(INK2)
    ax.tick_params(axis="y", pad=8)
    ax.set_xlim(0, x_max * 1.12)
    ax.set_ylim(-0.6, n - 0.4)
    ax.xaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{int(v):,}"))
    ax.set_xlabel(f"CVEs published {start} – {end} (full weeks)  ·  labels: share of the CNA's bar", fontsize=F_TICK, color=INK2)
    ax.spines["left"].set_visible(False)

    handles, labels = ax.get_legend_handles_labels()
    fig.legend(
        handles, labels, loc="center", bbox_to_anchor=(0.535, legend_y), ncol=6,
        facecolor="#262626", edgecolor="#444444", fontsize=F_SMALL + 0.5,
        handletextpad=0.5, columnspacing=1.4, borderpad=0.6,
    )
    _save(fig, output_filename, "status by CNA")


# ── 9c. CNA & ADP enrichment on NVD-unanalyzed CVEs, by CNA ──────────────────

def slide_unanalyzed_enrichment_by_cna(
    unanalyzed_enrichment_cna,
    anchor_date,
    output_filename=SLIDE_FILES["unanalyzed_enrichment_by_cna"],
):
    """16:9 slide companion to ``slide_status_by_cna``: for CVEs published
    ``STATUS_CNA_START`` through the last full week's Sunday that are not in
    Analyzed or Modified status, shows each top CNA's CVSS, CWE, and CPE
    coverage from either the CNA (solid) or an ADP (hatched extension)."""
    p = m._prep_unanalyzed_enrichment_by_cna(unanalyzed_enrichment_cna, anchor_date)
    if p is None:
        return
    rows = p["rows"]
    metrics_spec = p["metrics_spec"]
    n = len(rows)
    named = [r for r in rows if not r["pooled"]]
    has_pooled = bool(rows and rows[0]["pooled"])

    cvss_all = p["all_metrics"]["cvss"]["pct"]
    cwe_all = p["all_metrics"]["cwe"]["pct"]
    cpe_all = p["all_metrics"]["cpe"]["pct"]
    all3 = p["all_three_pct"]
    start = date.fromisoformat(p["start_str"]).strftime("%-d %b %Y")
    end = date.fromisoformat(p["end_str"]).strftime("%-d %b %Y")

    # Half-up rounding avoids banker's rounding contradicting the 1-decimal header (e.g. 35.5% -> 36%).
    title = (
        f"NVD-unanalyzed CVEs mostly carry CVSS ({int(cvss_all + 0.5)}%) and CWE ({int(cwe_all + 0.5)}%), "
        f"rarely CPE ({int(cpe_all + 0.5)}%)"
    )
    subtitle = (
        f"{p['all_total']:,} unanalyzed CVEs ({start} – {end}, full weeks)  ·  "
        f"only {int(all3 + 0.5)}% carry all three  ·  "
        f"top {len(named)} CNAs + Others"
    )
    fig = _slide(title, subtitle)

    legend_y = 0.075
    axes_bottom = 0.16
    axes_top = CONTENT_TOP - 0.015
    gs = fig.add_gridspec(
        1, 4,
        width_ratios=[0.28, 1.0, 1.0, 1.0],
        wspace=0.09,
        left=0.175, right=0.965, top=axes_top, bottom=axes_bottom,
    )
    ax_cnt = fig.add_subplot(gs[0, 0])
    axes = [fig.add_subplot(gs[0, i + 1], sharey=ax_cnt) for i in range(3)]

    y = np.arange(n)[::-1]
    bar_h = 0.74

    ax_cnt.set_facecolor(BG)
    ax_cnt.set_xlim(0, 1)
    ax_cnt.set_ylim(-0.6, n - 0.4)
    ax_cnt.set_yticks(y)
    ax_cnt.set_yticklabels([r["name"] for r in rows], fontsize=F_TICK, fontweight="bold", color="#E0E0E0")
    if has_pooled:
        ax_cnt.get_yticklabels()[0].set_color(INK2)
    ax_cnt.tick_params(axis="y", length=0, pad=8)
    ax_cnt.set_xticks([])
    for spine in ax_cnt.spines.values():
        spine.set_visible(False)
    for i, r in enumerate(rows):
        ax_cnt.text(
            0.90, y[i], f"{r['total']:,}", ha="right", va="center",
            fontsize=F_SMALL + 0.5, fontweight="bold",
            color=INK2 if r["pooled"] else "#E0E0E0",
        )
    ax_cnt.set_title("Unanalyzed", fontsize=F_SMALL + 1.0, fontweight="bold", color=INK2, loc="right", pad=8)

    for ax, (key, label, cna_color, adp_color) in zip(axes, metrics_spec):
        _style_axes(ax)
        ax.grid(False, axis="y")
        ax.spines["left"].set_visible(False)

        cna_vals = np.array([r["metrics"][key]["cna_pct"] for r in rows], dtype=float)
        adp_vals = np.array([r["metrics"][key]["adp_only_pct"] for r in rows], dtype=float)
        tot_vals = np.array([r["metrics"][key]["pct"] for r in rows], dtype=float)

        ax.barh(y, np.full(n, 100.0), bar_h, color="#2A2A2A", edgecolor="none", zorder=1)
        ax.barh(y, cna_vals, bar_h, color=cna_color, edgecolor=BG, linewidth=1.0, alpha=0.95, zorder=3)
        if np.any(adp_vals > 0):
            ax.barh(
                y, adp_vals, bar_h, left=cna_vals, color=adp_color,
                edgecolor=BG, linewidth=1.0, hatch="////", alpha=0.95, zorder=3,
            )

        all_pct = p["all_metrics"][key]["pct"]
        ax.axvline(all_pct, color="#E0E0E0", linestyle="--", linewidth=1.2, alpha=0.65, zorder=4)

        for i, r in enumerate(rows):
            mt = r["metrics"][key]
            txt = ax.text(
                min(tot_vals[i], 100.0) + 2.5, y[i], mt["label"],
                ha="left", va="center", fontsize=F_SMALL, fontweight="bold",
                color=INK3 if mt["count"] == 0 else "#E8E8E8",
                zorder=6,
            )
            txt.set_path_effects([path_effects.withStroke(linewidth=3.5, foreground=BG)])

        ax.set_xlim(0, 126)
        ax.set_xticks([0, 50, 100])
        ax.set_xticklabels(["0%", "50%", "100%"], fontsize=F_SMALL + 0.5, color=INK2)
        ax.tick_params(axis="y", left=False, labelleft=False)
        ax.set_title(f"{label} ({all_pct:.1f}% overall)", fontsize=F_TICK + 1.0, fontweight="bold", color=cna_color, pad=8)

    legend_handles = [
        matplotlib.patches.Patch(facecolor="#9EA8B3", edgecolor=BG, label="Provided by CNA"),
        matplotlib.patches.Patch(facecolor="#CBD2D9", edgecolor=BG, hatch="////", label="Added by ADP (no CNA value)"),
        matplotlib.lines.Line2D([0], [0], color="#E0E0E0", linestyle="--", linewidth=1.3, alpha=0.8, label="Overall average (all unanalyzed CVEs)"),
    ]
    fig.legend(
        handles=legend_handles, loc="center", bbox_to_anchor=(0.54, legend_y), ncol=3,
        facecolor="#262626", edgecolor="#444444", fontsize=F_SMALL + 0.5,
        handletextpad=0.5, columnspacing=1.6, borderpad=0.6,
    )
    _save(fig, output_filename, "unanalyzed enrichment by CNA")


# ── 10. Chrome fan-in: every release, one restart ───────────────────────────

def _chrome_releases(chrome_cves, anchor_date):
    """Group the year's Chrome CVEs into releases.

    A release is the Chrome release post (``chromereleases.googleblog.com/…``)
    its CVEs link to. That link is the one release fact a record carries on the
    day it is published, which is why it is the key: the ``GCSA-…`` advisory id
    and the Nessus plugin id are enrichments that land a day or more later, and
    a release pinned by those alone is missing from the slide — while every
    other chart already counts its CVEs — until the archive catches up. One
    post can carry two advisories (a desktop and a mobile bulletin for the same
    build), and a CVE backported to Extended Stable can link to both the
    Extended Stable and desktop Stable posts — desktop Stable is preferred and
    secondary-channel posts sharing an advisory or version join that release.
    A record with no post is pinned by its advisory instead — joining a
    release of the same Chrome version within ``CHROME_ATTACH_DAYS`` when one
    exists — and one with neither joins the release of its own Chrome version
    published within ``CHROME_ATTACH_DAYS`` of it. Whatever matches none of the
    three is counted as unattributed.

    Rows flagged ``candidate`` are CVEs still reserved: Google's advisory and
    the Nessus plugin list them before the CVE records are published, so a
    fresh release can consist of nothing else. They are grouped exactly like
    published CVEs and counted apart from them.

    Returns ``(releases, unattributed)``; each release is a dict with ``key``,
    ``version`` (or ``None``), ``major``, ``date``, ``advisories``,
    ``published`` and ``candidates`` counts and ``ids`` (CVE id → still
    reserved), sorted by date.
    """
    rows = [r for r in chrome_cves if r["day"] <= anchor_date[:10]]

    def _new(key):
        return {"key": key, "advisories": set(), "date": None,
                "nessus": collections.Counter(), "fixed": collections.Counter(), "ids": {}}

    releases, by_adv = {}, {}

    def _link(rel, r):
        rel["advisories"].update(r["advisories"])
        rel["date"] = r["day"] if rel["date"] is None else min(rel["date"], r["day"])
        rel["nessus"].update(r["versions"])
        if r.get("fix_version"):
            rel["fixed"][r["fix_version"]] += 1
        rel["ids"][r["id"]] = bool(r.get("candidate"))
        for gid in r["advisories"]:
            by_adv[gid] = rel

    def _nearest_by_version(r):
        # Both versions a record can name are tried — the Nessus plugin's and
        # the one its description gives — because Chrome numbers a release's
        # platforms separately and the two differ by the last component.
        day = date.fromisoformat(r["day"])
        best = None
        for v in list(r["versions"]) + ([r["fix_version"]] if r.get("fix_version") else []):
            for rel in releases.values():
                if rel["date"] is None or (v not in rel["nessus"] and v not in rel["fixed"]):
                    continue
                gap = abs((date.fromisoformat(rel["date"]) - day).days)
                if gap <= CHROME_ATTACH_DAYS and (best is None or gap < best[0]):
                    best = (gap, rel)
        return best[1] if best else None

    # A CVE backported to Extended Stable (or another channel) can link to two
    # release posts in alphabetical order, putting extended-stable before
    # stable-channel. Prefer the desktop Stable post (then the most-referenced
    # post) and seed desktop Stable releases first so a secondary-channel post
    # sharing an advisory or version with a Stable build stays on one bar.
    post_freq = collections.Counter(p for r in rows for p in (r.get("posts") or ()))

    def _primary_post(posts):
        return max(posts, key=lambda p: ("/stable-channel-update-for-desktop" in p,
                                         "/stable-channel-" in p, post_freq[p], p))

    secondary_post_rows = []
    for r in rows:
        posts = r.get("posts") or ()
        if not posts:
            continue
        key = _primary_post(posts)
        if "/stable-channel-update-for-desktop" in key:
            _link(releases.setdefault(key, _new(key)), r)
        else:
            secondary_post_rows.append((key, r))

    for key, r in secondary_post_rows:
        rel = next((by_adv[gid] for gid in r["advisories"] if gid in by_adv), None) or _nearest_by_version(r)
        if rel is None:
            rel = releases.setdefault(key, _new(key))
        _link(rel, r)

    # No post: the advisory pins the release — the same one if another record
    # already tied that advisory to a post, or a post's release of the same
    # Chrome version (a build whose published CVEs carry the post before their
    # advisory while its reserved ones carry only the advisory), otherwise a
    # release of its own, keyed by the Chrome version so two advisories for
    # one build stay together.
    for r in rows:
        if r.get("posts") or not r["advisories"]:
            continue
        rel = next((by_adv[gid] for gid in r["advisories"] if gid in by_adv), None) or _nearest_by_version(r)
        if rel is None:
            key = r["versions"][0] if r["versions"] else r["advisories"][0]
            rel = releases.setdefault(key, _new(key))
        _link(rel, r)

    # Neither: attach by Chrome version to a release published around the same day.
    unattributed = 0
    for r in rows:
        if r.get("posts") or r["advisories"]:
            continue
        rel = _nearest_by_version(r)
        if rel is None:
            unattributed += 1
        else:
            rel["ids"].setdefault(r["id"], bool(r.get("candidate")))

    out = []
    for rel in releases.values():
        # The Nessus plugin's version names the build the slide labels; before
        # that enrichment lands, the version the CVEs' descriptions give.
        vers = rel["nessus"] or rel["fixed"]
        version = sorted(vers, key=lambda v: (-vers[v], v))[0] if vers else None
        candidates = sum(rel["ids"].values())
        out.append({
            "key": rel["key"],
            "version": version,
            "major": int(version.split(".")[0]) if version else None,
            "date": date.fromisoformat(rel["date"]),
            "advisories": sorted(rel["advisories"]),
            "published": len(rel["ids"]) - candidates,
            "candidates": candidates,
            "ids": dict(rel["ids"]),
        })
    out.sort(key=lambda rel: (rel["date"], rel["version"] or ""))
    return out, unattributed


# A release's CVEs still reserved — named by Google's advisory and the scanner
# plugins, CVE record not yet published — sit on top of its published ones in
# the same colour, hollow and hatched, so the two never read as one number.
_CHROME_RESERVED_LABEL = "CVE still reserved (in the advisory, record not yet published)"


def _chrome_reserved_patch():
    from matplotlib.patches import Patch
    return Patch(facecolor="none", edgecolor=INK2, hatch="////", linewidth=1.0, label=_CHROME_RESERVED_LABEL)


def _chrome_release_bars(ax, xs, published, reserved, colors, width=0.72):
    ax.bar(xs, published, width, color=colors, alpha=0.95, edgecolor=BG, linewidth=0.6, zorder=3)
    for x, p, r, c in zip(xs, published, reserved, colors):
        if r:
            ax.bar(x, r, width, bottom=p, color=matplotlib.colors.to_rgba(c, 0.30), edgecolor=c,
                   hatch="////", linewidth=1.2, zorder=3)


def slide_fanin_chrome(chrome_cves, anchor_date, output_filename=SLIDE_FILES["fanin_chrome"]):
    """Every Chrome release of the year with the CVEs it carried, against the
    one thing a user ever has to do about any of them: restart the browser."""
    releases, unattributed = _chrome_releases(chrome_cves, anchor_date)
    if not releases:
        return
    year = anchor_date[:4]
    n = len(releases)
    totals = [rel["published"] + rel["candidates"] for rel in releases]
    reserved = [rel["candidates"] for rel in releases]
    milestone_first = {}
    for rel in releases:
        if rel["major"] is not None and rel["major"] not in milestone_first:
            milestone_first[rel["major"]] = rel

    # The numbers behind the picture, persisted and printed so a figure quoted
    # from the slide can be checked against them.
    csv_path = os.path.splitext(output_filename)[0].replace("_slide", "") + ".csv"
    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["release_date", "version", "kind", "cves", "published", "reserved", "advisories"])
        writer.writeheader()
        for rel, tot in zip(releases, totals):
            writer.writerow({
                "release_date": rel["date"].isoformat(), "version": rel["version"] or "",
                "kind": "milestone" if milestone_first.get(rel["major"]) is rel else "point update",
                "cves": tot, "published": rel["published"], "reserved": rel["candidates"],
                "advisories": ";".join(rel["advisories"]),
            })
    m.saved_files_log.append(f"Saved Chrome release CSV to {os.path.abspath(csv_path)}")
    q1 = [(rel, tot) for rel, tot in zip(releases, totals) if rel["date"].month <= 3]
    q1_cves = sum(tot for _, tot in q1)
    print(f"\n[fanin_chrome] {year}: Q1 (Jan 1 – Mar 31): {len(q1)} releases, {q1_cves} CVEs; "
          + (f"largest Q1 release {max(q1, key=lambda rt: rt[1])[0]['version']} with {max(tot for _, tot in q1)} CVEs; " if q1 else "")
          + f"year to date: {n} releases, {sum(totals):,} CVEs ({sum(reserved):,} still reserved, unattributed {unattributed}); "
          + (f"CVEs per release: Q1 {q1_cves / len(q1):.1f} vs YTD {sum(totals) / n:.1f}" if q1 else ""))
    print("[fanin_chrome] milestone first releases: " + ", ".join(
        f"{mj}: {milestone_first[mj]['published'] + milestone_first[mj]['candidates']}" for mj in sorted(milestone_first)))
    grand = sum(totals)
    big_i = max(range(n), key=totals.__getitem__)
    big = releases[big_i]
    # The first release of each milestone is the milestone itself; the rest are point updates.
    milestone_idx = {i for i, rel in enumerate(releases) if milestone_first.get(rel["major"]) is rel}

    big_ver = f"Chrome {big['version']}" if big["version"] else "an unnumbered release"
    fig = _slide(
        f"Chrome CVEs per release, {year}: every update, one user action",
        f"{n} releases, Jan 1 – {releases[-1]['date'].strftime('%b %-d')}, {grand:,} CVEs"
        + (f" ({sum(reserved):,} still reserved)" if any(reserved) else "") + "  ·  "
        f"biggest: {big_ver} on {big['date'].strftime('%b %-d')}, {totals[big_i]:,} CVEs  ·  "
        f"user action for every one of them: exactly one restart",
    )
    # The axes run down to just above the footer: the rotated date ticks and the
    # month names underneath are all that sits below them.
    ax_bottom = 0.165
    ax = fig.add_axes([0.075, ax_bottom, 0.885, CONTENT_TOP - ax_bottom])
    _style_axes(ax)
    ax.grid(False, axis="x")
    ax_h_in = (CONTENT_TOP - ax_bottom) * SLIDE_H

    xs = np.arange(n)
    colors = [m.C_RED if i in milestone_idx else m.C_BLUE for i in range(n)]
    _chrome_release_bars(ax, xs, [t - c for t, c in zip(totals, reserved)], reserved, colors)

    y_max = max(totals) * 1.30
    ax.set_ylim(0, y_max)
    ax.set_xlim(-0.7, n - 0.3)
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{int(v):,}"))
    ax.set_ylabel("CVEs in the release", fontsize=F_TICK, color=INK2)

    # Every release pinned to its day; month names underneath, month breaks as faint rules.
    ax.set_xticks(xs)
    ax.set_xticklabels([rel["date"].strftime("%b %-d") for rel in releases], rotation=90, fontsize=7.5, color="#CCCCCC")
    ax.tick_params(axis="x", pad=3)
    month_y = -0.58 / ax_h_in     # 0.58in below the axis: under the rotated day labels
    month_start = 0
    for i in range(1, n + 1):
        if i == n or releases[i]["date"].month != releases[month_start]["date"].month:
            fmt = "%b" if i - month_start <= 2 else "%B"
            mx, ha = (month_start - 0.3, "left") if i == n and i - month_start == 1 else ((month_start + i - 1) / 2.0, "center")
            ax.text(mx, month_y, releases[month_start]["date"].strftime(fmt),
                    transform=ax.get_xaxis_transform(), ha=ha, va="top",
                    fontsize=F_SMALL, fontweight="bold", color=INK2)
            if i < n:
                ax.axvline(i - 0.5, color=GRID, linewidth=0.8, alpha=0.8, zorder=1)
            month_start = i

    # Counts above every bar; the milestone's number above its first release,
    # lifted a step when the previous milestone tag sits within two bars.
    prev_tag_i = None
    for i, (rel, tot) in enumerate(zip(releases, totals)):
        ax.annotate(f"{tot:,}", xy=(i, tot), xytext=(0, 3), textcoords="offset points", ha="center", va="bottom",
                    fontsize=7.5, fontweight="bold", color=INK, zorder=5)
        if i in milestone_idx:
            lift = 14 if (prev_tag_i is None or i - prev_tag_i > 2) else 27
            ax.annotate(f"Chrome {rel['major']}", xy=(i, tot), xytext=(0, lift), textcoords="offset points",
                        ha="center", va="bottom", fontsize=F_SMALL, fontweight="bold", color=m.C_RED, zorder=5)
            prev_tag_i = i
        elif rel["version"] is None:
            ax.annotate("version\npending", xy=(i, tot), xytext=(0, 14), textcoords="offset points",
                        ha="center", va="bottom", fontsize=7, color=INK2, zorder=5, linespacing=1.1)

    # The old normal, so the first quarter reads as a baseline rather than as empty.
    if q1 and len(q1) < n:
        il, ir = 0, len(q1) - 1
        top = max(tot for _, tot in q1) + 0.17 * y_max      # clear of the milestone tags
        ax.plot([il - 0.45, il - 0.45, ir + 0.45, ir + 0.45], [top - 0.02 * y_max, top, top, top - 0.02 * y_max],
                color=INK3, linewidth=1.1, zorder=5, solid_joinstyle="miter")
        ax.text((il + ir) / 2.0, top + 0.012 * y_max, f"Jan–Mar: {len(q1)} releases, {q1_cves} CVEs",
                ha="center", va="bottom", fontsize=F_SMALL, color=INK2, style="italic", zorder=5)

    # The persistent counter-weight: one restart, whatever the release brings.
    ax.axhline(1, color=m.C_YELLOW, linestyle=(0, (6, 4)), linewidth=1.6, alpha=0.9, zorder=4)
    ax.text(
        0.012, 0.955, "User action required: 1 restart",
        transform=ax.transAxes, ha="left", va="top", fontsize=F_TITLE - 4, fontweight="bold", color=m.C_YELLOW,
        bbox=dict(boxstyle="round,pad=0.5", fc="#262626", ec=m.C_YELLOW, lw=1.8), zorder=6,
    )
    ax.text(0.02, 0.845, f"one restart per release, {n} releases this year — the dashed line never moves",
            transform=ax.transAxes, ha="left", va="top", fontsize=F_SMALL, color=m.C_YELLOW, style="italic", zorder=6)
    ax.annotate(
        "", xy=(0.006, 1.0 / y_max), xytext=(0.006, 0.80), textcoords="axes fraction", xycoords="axes fraction",
        arrowprops=dict(arrowstyle="-|>", color=m.C_YELLOW, lw=1.4, alpha=0.9, shrinkA=0, shrinkB=2), zorder=6,
    )

    # Which bars are milestones — in the empty air over the small spring releases.
    from matplotlib.patches import Patch
    handles = [
        Patch(facecolor=m.C_RED, alpha=0.95, label="first release of a milestone"),
        Patch(facecolor=m.C_BLUE, alpha=0.95, label="point update"),
    ] + ([_chrome_reserved_patch()] if any(reserved) else [])
    ax.legend(handles=handles, loc="upper left", bbox_to_anchor=(0.06, 0.55), facecolor="#262626",
              edgecolor="#444444", fontsize=F_SMALL, framealpha=0.95)

    # The milestones the blog counts: a bracket over their releases, with the claim.
    ms_idx = [i for i, rel in enumerate(releases) if rel["major"] in CHROME_BLOG_MILESTONES]
    if ms_idx:
        il, ir = min(ms_idx), max(ms_idx)
        top = max(totals[il:ir + 1]) + 0.10 * y_max
        xl, xr = il - 0.45, ir + 0.45
        ax.plot([xl, xl, xr, xr], [top - 0.025 * y_max, top, top, top - 0.025 * y_max],
                color=m.C_RED, linewidth=1.4, zorder=5, solid_joinstyle="miter")
        in_data = sum(totals[i] for i in ms_idx)
        ms_names = " + ".join(f"Chrome {mj}" for mj in CHROME_BLOG_MILESTONES)
        # Bare figures under the restart box; the red bracket over the Chrome
        # 149/150 releases is what they refer to.
        ax.text(0.06, 0.745, f"{ms_names}: {in_data:,} CVEs across {len(ms_idx)} releases",
                transform=ax.transAxes, ha="left", va="top", fontsize=F_LABEL, fontweight="bold", color=INK, zorder=6)

    _save(fig, output_filename, "Chrome fan-in")


# ── 10b. Chrome fan-in at estate scale ──────────────────────────────────────
# The same releases as the fan-in slide, with the axis in the unit a scanner
# console shows: one finding per asset per CVE, before any aggregation, across
# a desktop estate of ESTATE_SEATS. Drawn from the CSV the fan-in slide writes,
# so the two can never disagree. It shows the size of the number and nothing
# else — the one-restart resolution belongs to the slide that follows it.
ESTATE_SEATS = 2500


def slide_fanin_chrome_estate(chrome_cves, anchor_date, output_filename=SLIDE_FILES["fanin_chrome_estate"]):
    csv_path = os.path.splitext(SLIDE_FILES["fanin_chrome"])[0].replace("_slide", "") + ".csv"
    if not os.path.exists(csv_path):
        print(f"{csv_path} missing; estate slide skipped.")
        return
    with open(csv_path, newline="") as f:
        rows = [{"date": date.fromisoformat(r["release_date"]), "version": r["version"],
                 "milestone": r["kind"] == "milestone", "cves": int(r["cves"]),
                 "reserved": int(r.get("reserved") or 0)} for r in csv.DictReader(f)]
    if not rows:
        return
    year = anchor_date[:4]
    n = len(rows)
    findings = [r["cves"] * ESTATE_SEATS for r in rows]
    total_cves = sum(r["cves"] for r in rows)
    total_findings = total_cves * ESTATE_SEATS
    big_i = max(range(n), key=lambda i: rows[i]["cves"])
    big = rows[big_i]
    q1 = [i for i, r in enumerate(rows) if r["date"].month <= 3]
    q1_cves = sum(rows[i]["cves"] for i in q1)
    total_reserved = sum(r["reserved"] for r in rows)

    print(f"\n[fanin_chrome_estate] estate of {ESTATE_SEATS:,} seats, one finding per asset per CVE: "
          f"{n} releases, {total_cves:,} CVEs ({total_reserved:,} still reserved) -> {total_findings:,} findings; largest release Chrome {big['version']} "
          f"on {big['date'].strftime('%b %-d')}: {big['cves']:,} CVEs -> {big['cves'] * ESTATE_SEATS:,} findings"
          + (f"; Jan–Mar: {len(q1)} releases, {q1_cves:,} CVEs -> {q1_cves * ESTATE_SEATS:,} findings" if q1 else ""))

    fig = _slide(
        "One year of Chrome updates, counted the way a console counts",
        f"A {ESTATE_SEATS:,}-seat desktop estate, one finding per asset per CVE, before any aggregation  ·  "
        f"{n} releases in {year} to date: {total_cves:,} CVEs → {total_findings:,} findings"
        + (f" ({total_reserved:,} CVEs still reserved)" if total_reserved else "") + "  ·  "
        f"Chrome {big['version']} on {big['date'].strftime('%b %-d')}: {big['cves']:,} CVEs → {big['cves'] * ESTATE_SEATS:,} findings",
    )
    # Same frame as the fan-in slide; a little more room on the left for a
    # seven-digit axis, and a right-hand axis carrying the CVE count.
    ax_bottom = 0.165
    ax = fig.add_axes([0.10, ax_bottom, 0.80, CONTENT_TOP - ax_bottom])
    _style_axes(ax)
    ax.grid(False, axis="x")
    ax_h_in = (CONTENT_TOP - ax_bottom) * SLIDE_H

    xs = np.arange(n)
    colors = [m.C_RED if r["milestone"] else m.C_BLUE for r in rows]
    _chrome_release_bars(ax, xs, [(r["cves"] - r["reserved"]) * ESTATE_SEATS for r in rows],
                         [r["reserved"] * ESTATE_SEATS for r in rows], colors)
    y_max = max(findings) * 1.30
    ax.set_ylim(0, y_max)
    ax.set_xlim(-0.7, n - 0.3)
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{int(v):,}"))
    ax.set_ylabel(f"findings across {ESTATE_SEATS:,} desktops", fontsize=F_TICK, color=INK2)

    # The CVE count on the right, the same bars read in the vendor's unit.
    ax2 = ax.twinx()
    ax2.set_ylim(0, y_max / ESTATE_SEATS)
    ax2.set_facecolor("none")
    for sp in ("top", "left", "bottom"):
        ax2.spines[sp].set_visible(False)
    ax2.spines["right"].set_color(SPINE)
    ax2.tick_params(axis="y", colors="#CCCCCC", labelsize=F_TICK, length=0)
    ax2.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{int(v):,}"))
    ax2.set_ylabel("CVEs in the release", fontsize=F_TICK, color=INK2, labelpad=10)

    # Release dates and month names, as on the fan-in slide.
    ax.set_xticks(xs)
    ax.set_xticklabels([r["date"].strftime("%b %-d") for r in rows], rotation=90, fontsize=7.5, color="#CCCCCC")
    ax.tick_params(axis="x", pad=3)
    month_y = -0.58 / ax_h_in
    month_start = 0
    for i in range(1, n + 1):
        if i == n or rows[i]["date"].month != rows[month_start]["date"].month:
            fmt = "%b" if i - month_start <= 2 else "%B"
            mx, ha = (month_start - 0.3, "left") if i == n and i - month_start == 1 else ((month_start + i - 1) / 2.0, "center")
            ax.text(mx, month_y, rows[month_start]["date"].strftime(fmt),
                    transform=ax.get_xaxis_transform(), ha=ha, va="top",
                    fontsize=F_SMALL, fontweight="bold", color=INK2)
            if i < n:
                ax.axvline(i - 0.5, color=GRID, linewidth=0.8, alpha=0.8, zorder=1)
            month_start = i
    for i, r in enumerate(rows):
        t = ax.annotate(r["version"].split(".")[0] if r["version"] else "", xy=(i, 0), xytext=(0, 3),
                        textcoords="offset points", ha="center", va="bottom", fontsize=7.5, color=INK,
                        fontweight="bold", zorder=5, rotation=90)
        _stroke(t, 1.8)

    # The biggest release, in both units; the year's total in the right margin.
    ax.annotate(
        f"{big['cves']:,} CVEs  ·  {big['cves'] * ESTATE_SEATS:,} findings",
        xy=(big_i, findings[big_i]), xytext=(-12, 22), textcoords="offset points", ha="right", va="bottom",
        fontsize=F_LABEL, fontweight="bold", color=INK, zorder=6,
        arrowprops=dict(arrowstyle="-", color=INK3, lw=1.0, alpha=0.8, shrinkA=2, shrinkB=3),
    )
    # The old normal, in the same unit.
    if q1 and len(q1) < n:
        il, ir = q1[0], q1[-1]
        top = max(findings[i] for i in q1) + 0.17 * y_max
        ax.plot([il - 0.45, il - 0.45, ir + 0.45, ir + 0.45], [top - 0.02 * y_max, top, top, top - 0.02 * y_max],
                color=INK3, linewidth=1.1, zorder=5, solid_joinstyle="miter")
        ax.text((il + ir) / 2.0, top + 0.012 * y_max,
                f"Jan–Mar: {len(q1)} releases, {q1_cves:,} CVEs · {q1_cves * ESTATE_SEATS:,} findings",
                ha="center", va="bottom", fontsize=F_SMALL, color=INK2, style="italic", zorder=5)
    # The year so far, as the quiet sum in the top-left air.
    ax.text(0.012, 0.955, f"{year} to date: {total_cves:,} CVEs across {n} releases\n"
                          f"= {total_findings:,} findings, one per desktop per CVE",
            transform=ax.transAxes, ha="left", va="top", fontsize=F_LABEL, color=INK2, linespacing=1.4, zorder=6)
    # A scanner flags a reserved CVE as soon as its plugin ships, so those count
    # as findings too — drawn apart, and keyed only when there are any.
    if total_reserved:
        ax.legend(handles=[_chrome_reserved_patch()], loc="upper left", bbox_to_anchor=(0.004, 0.84),
                  facecolor="#262626", edgecolor="#444444", fontsize=F_SMALL, framealpha=0.95)
    _save(fig, output_filename, "Chrome fan-in at estate scale")


# ── 10c. Chrome releases by weakness (CWE) ──────────────────────────────────
# The fan-in slide's releases, each opened up into the CWEs its CVEs carry: one
# column per release, one row per CWE, bubble area ∝ CVEs. Chrome is one
# product, so the MS Patch Tuesday bubble chart's product axis becomes the
# release axis. The CVE count per release runs along the top, the fan-in
# slide's bars in miniature, so volume and mix read off one picture. A release
# made only of reserved CVEs (advisory out, records not yet published) has no
# CWE to show: it keeps its count on top and a hatched, empty column below.
#
# The point is each release's own leading weakness, so the rows are chosen
# for it: first every release's most common CWE (a tie broken by the CWE's
# yearly total), then the CWEs tied with it, then the year's most common, up
# to CHROME_CWE_MAX_ROWS; each release's leader is ringed. The frame grows
# taller than 16:9 when the rows need it rather than shrinking them.
CHROME_CWE_MAX_ROWS = 20
CHROME_CWE_ROW_IN = 0.24     # row pitch, inches
# Short MITRE names for the CWEs Chrome's records carry (the MS bubble chart
# keeps its own list); unknown ids are shown bare.
CHROME_CWE_NAMES = {
    "CWE-20": "Improper Input Validation",
    "CWE-79": "Cross-site Scripting",
    "CWE-94": "Code Injection",
    "CWE-119": "Memory Buffer Bounds",
    "CWE-122": "Heap-based Buffer Overflow",
    "CWE-125": "Out-of-bounds Read",
    "CWE-190": "Integer Overflow",
    "CWE-200": "Information Exposure",
    "CWE-203": "Observable Discrepancy",
    "CWE-269": "Improper Privilege Management",
    "CWE-284": "Improper Access Control",
    "CWE-346": "Origin Validation Error",
    "CWE-352": "Cross-Site Request Forgery",
    "CWE-362": "Race Condition",
    "CWE-367": "TOCTOU Race Condition",
    "CWE-416": "Use After Free",
    "CWE-451": "UI Misrepresentation",
    "CWE-457": "Uninitialized Variable",
    "CWE-472": "Assumed-Immutable Parameter",
    "CWE-602": "Client-Side Enforcement",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-706": "Incorrectly-Resolved Name",
    "CWE-787": "Out-of-bounds Write",
    "CWE-843": "Type Confusion",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    "CWE-908": "Uninitialized Resource",
    "CWE-1300": "Physical Side-Channel",
}


def slide_cwe_chrome(chrome_cves, anchor_date, output_filename=SLIDE_FILES["cwe_chrome"]):
    """Every Chrome release of the year against the CWEs of its CVEs.

    A CVE with several CWEs counts once in each of their rows (about one in
    twenty-five does), so a column can hold more bubbles' worth than its
    count on top; the count on top is always distinct CVEs.
    """
    releases, _ = _chrome_releases(chrome_cves, anchor_date)
    if not releases:
        return
    cwe_of = {r["id"]: r.get("cwe") or [] for r in chrome_cves}
    year = anchor_date[:4]
    n = len(releases)
    totals = [rel["published"] + rel["candidates"] for rel in releases]
    reserved = [rel["candidates"] for rel in releases]
    per_rel = [collections.Counter(w for cid in rel["ids"] for w in cwe_of.get(cid, ())) for rel in releases]
    no_cwe = [sum(1 for cid in rel["ids"] if not cwe_of.get(cid)) for rel in releases]
    cwe_totals = sum(per_rel, collections.Counter())
    by_total = sorted(cwe_totals, key=lambda w: (-cwe_totals[w], w))
    leaders = [{w for w, v in c.items() if v == max(c.values())} if c else set() for c in per_rel]
    picks = [max(ld, key=lambda w: (cwe_totals[w], w)) for ld in leaders if ld]
    chosen = []
    for w in picks + [w for w in by_total if any(w in ld for ld in leaders)] + by_total:
        if w not in chosen and len(chosen) < CHROME_CWE_MAX_ROWS:
            chosen.append(w)
    top = sorted(chosen, key=by_total.index)
    missing = sorted({w for w in picks if w not in chosen})
    if missing:
        print(f"[cwe_chrome] more release leaders than {CHROME_CWE_MAX_ROWS} rows; not drawn: {', '.join(missing)}")
    rows = top + (["Other CWEs"] if len(cwe_totals) > len(top) else [])
    top_set = set(top)
    cell = {}
    for i, rel in enumerate(releases):
        for w in top:
            if per_rel[i][w]:
                cell[(i, w)] = per_rel[i][w]
        # "Other" counts CVEs, not pairs: a CVE with two rare CWEs is one CVE there.
        other = sum(1 for cid in rel["ids"] if any(w not in top_set for w in cwe_of.get(cid, ())))
        if other:
            cell[(i, "Other CWEs")] = other
    row_totals = {w: cwe_totals[w] for w in top}
    row_totals["Other CWEs"] = sum(v for (i, w), v in cell.items() if w == "Other CWEs")
    grand = sum(totals)
    with_cwe = grand - sum(no_cwe)
    no_cwe_pub = sum(no_cwe) - sum(min(nc, rs) for nc, rs in zip(no_cwe, reserved))
    milestone_first = {}
    for rel in releases:
        if rel["major"] is not None and rel["major"] not in milestone_first:
            milestone_first[rel["major"]] = rel
    milestone_idx = {i for i, rel in enumerate(releases) if milestone_first.get(rel["major"]) is rel}
    # Releases made only of reserved CVEs: counted on top, no CWE to draw yet.
    blank = [i for i in range(n) if reserved[i] and not per_rel[i]]

    csv_path = os.path.splitext(output_filename)[0].replace("_slide", "") + ".csv"
    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["release_date", "version", "cwe", "cves"])
        writer.writeheader()
        for i, rel in enumerate(releases):
            base = {"release_date": rel["date"].isoformat(), "version": rel["version"] or ""}
            for w, v in sorted(per_rel[i].items(), key=lambda wv: (-wv[1], wv[0])):
                writer.writerow({**base, "cwe": w, "cves": v})
            if no_cwe[i]:
                writer.writerow({**base, "cwe": "(none)", "cves": no_cwe[i]})
    m.saved_files_log.append(f"Saved Chrome release × CWE CSV to {os.path.abspath(csv_path)}")
    lead = ", ".join(f"{w} {cwe_totals[w]:,} ({cwe_totals[w] / grand:.0%})" for w in top[:3])
    print(f"\n[cwe_chrome] {year}: {n} releases, {grand:,} CVEs, {with_cwe:,} with a CWE; top: {lead}; "
          f"no CWE: {sum(no_cwe)} ({no_cwe_pub} published, the rest reserved)"
          + (f"; reserved-only releases: " + ", ".join(
              f"{releases[i]['date'].strftime('%b %-d')} ({totals[i]} CVEs)" for i in blank) if blank else ""))
    lead_count = collections.Counter(picks)
    print("[cwe_chrome] release leaders: " + ", ".join(f"{w} {c}" for w, c in lead_count.most_common()))

    def name(w):
        return f"{w}  {CHROME_CWE_NAMES[w]}" if w in CHROME_CWE_NAMES else w

    # Laid out in inches from the edges: the title band and the strip on top,
    # the date ticks and month names underneath, the grid as tall as its rows.
    top_in = (1 - CONTENT_TOP) * SLIDE_H
    strip_in, gap_in, bottom_in = 1.35, 0.11, 1.24
    grid_in = (len(rows) + 0.2) * CHROME_CWE_ROW_IN
    fig_h = max(SLIDE_H, top_in + strip_in + gap_in + grid_in + bottom_in)
    lead_w, lead_n = lead_count.most_common(1)[0]
    fig = _slide(
        f"Chrome {year}: what each release fixed, by weakness",
        f"{n} releases, {grand:,} CVEs, {with_cwe:,} with a CWE  ·  "
        f"ringed: each release's most common CWE; {name(lead_w)} leads {lead_n} of {len(picks)}  ·  "
        f"bubble area ∝ CVEs; two CWEs count in both rows",
        height=fig_h,
    )
    left, right = 0.235, 0.925
    content_top = 1 - top_in / fig_h
    strip_bottom = content_top - strip_in / fig_h
    grid_top = strip_bottom - gap_in / fig_h
    ax_bottom = bottom_in / fig_h

    # Top strip: CVEs per release, the fan-in slide's bars in miniature.
    axc = fig.add_axes([left, strip_bottom, right - left, content_top - strip_bottom])
    _style_axes(axc)
    axc.grid(False)
    axc.spines["left"].set_visible(False)
    axc.set_yticks([])
    xs = np.arange(n)
    colors = [m.C_RED if i in milestone_idx else m.C_BLUE for i in range(n)]
    _chrome_release_bars(axc, xs, [t - r for t, r in zip(totals, reserved)], reserved, colors)
    axc.set_ylim(0, max(totals) * 1.65)
    axc.set_xlim(-0.7, n - 0.3)
    axc.set_xticks([])
    # Rotate bar counts 90° so 60+ tightly packed releases (including adjacent
    # 3-digit bars) never collide horizontally.
    count_anns = []
    for i, tot in enumerate(totals):
        ann = axc.annotate(
            f"{tot:,}", xy=(i, tot), xytext=(0, 3), textcoords="offset points",
            ha="center", va="bottom", rotation=90, fontsize=6.0, fontweight="bold",
            color=INK, zorder=5,
        )
        count_anns.append(ann)

    # Place milestone tags ("Chrome N") using actual rendered bounding boxes so
    # they never collide with any bar, rotated count, or neighboring tag. When
    # lifted above its own count, a thin vertical leader ties the tag to its bar.
    px_per_pt = fig.dpi / 72.0

    def _place_milestone_tags():
        fig.canvas.draw()
        renderer = fig.canvas.get_renderer()
        axc_box = axc.get_window_extent(renderer)
        pad_x = 3.0 * px_per_pt
        pad_y = 2.5 * px_per_pt
        # Every bar + its count label is an obstacle.
        obstacles = []
        count_tops = []
        for i, ann in enumerate(count_anns):
            cb = ann.get_window_extent(renderer)
            count_tops.append(cb.y1)
            bx0 = axc.transData.transform((i - 0.42, 0))[0]
            bx1 = axc.transData.transform((i + 0.42, totals[i]))[0]
            by0 = axc.transData.transform((i, 0))[1]
            by1 = max(cb.y1, axc.transData.transform((i, totals[i]))[1])
            obstacles.append((min(bx0, cb.x0) - pad_x, by0, max(bx1, cb.x1) + pad_x, by1 + pad_y))

        tag_artists = []
        max_tag_y1 = axc_box.y0
        for i in sorted(milestone_idx):
            label = f"Chrome {releases[i]['major']}" if totals[i] >= 50 else str(releases[i]["major"])
            bar_top_y = axc.transData.transform((i, totals[i]))[1]
            start_y_px = count_tops[i] + 3.5 * px_per_pt
            y_off_pt = (start_y_px - bar_top_y) / px_per_pt
            x_off_pt = 0.0
            ann = axc.annotate(
                label, xy=(i, totals[i]), xytext=(x_off_pt, y_off_pt),
                textcoords="offset points", ha="center", va="bottom",
                fontsize=7.5, fontweight="bold", color=m.C_RED, zorder=6,
            )
            tag_artists.append(ann)
            # Keep the rightmost tag from overflowing past the right margin.
            bb = ann.get_window_extent(renderer)
            right_limit = axc_box.x1 + 6.0 * px_per_pt
            if bb.x1 > right_limit:
                x_off_pt -= (bb.x1 - right_limit) / px_per_pt
                ann.xyann = (x_off_pt, y_off_pt)
                bb = ann.get_window_extent(renderer)

            # Lift clear of every obstacle (bars, counts, and earlier tags).
            for _ in range(30):
                hit_top = None
                for ox0, oy0, ox1, oy1 in obstacles:
                    if bb.x0 < ox1 and bb.x1 > ox0 and bb.y0 < oy1 and bb.y1 > oy0:
                        hit_top = oy1 if hit_top is None else max(hit_top, oy1)
                if hit_top is None:
                    break
                y_off_pt += (hit_top - bb.y0) / px_per_pt + 0.8
                ann.xyann = (x_off_pt, y_off_pt)
                bb = ann.get_window_extent(renderer)

            obstacles.append((bb.x0 - pad_x, bb.y0 - pad_y, bb.x1 + pad_x, bb.y1 + pad_y))
            max_tag_y1 = max(max_tag_y1, bb.y1)
            # Draw a subtle vertical leader when the tag had to lift noticeably.
            if bb.y0 - count_tops[i] > 8.0 * px_per_pt:
                y0_data = axc.transData.inverted().transform((0, count_tops[i] + 2.0 * px_per_pt))[1]
                y1_data = axc.transData.inverted().transform((0, bb.y0 - 2.0 * px_per_pt))[1]
                ln, = axc.plot([i, i], [y0_data, y1_data], color=m.C_RED, alpha=0.45,
                               linewidth=0.7, zorder=4, clip_on=False)
                tag_artists.append(ln)
        return tag_artists, max_tag_y1, axc_box.y1

    tag_artists, max_tag_y1, axc_top_y = _place_milestone_tags()
    if max_tag_y1 > axc_top_y:
        # Expand ylim once if a stacked tag reached past the top of the strip.
        axc_h_px = axc.get_window_extent(fig.canvas.get_renderer()).height
        extra = (max_tag_y1 - axc_top_y) / max(axc_h_px, 1.0)
        for art in tag_artists:
            art.remove()
        axc.set_ylim(0, axc.get_ylim()[1] * (1.0 + extra + 0.08))
        _place_milestone_tags()

    fig.text(left - 0.012, strip_bottom + 0.09 / fig_h, "CVEs per release", ha="right", va="bottom",
             fontsize=F_SMALL, fontweight="bold", color=INK2)

    # The grid: releases across, CWEs down, the most common on top.
    ax = fig.add_axes([left, ax_bottom, right - left, grid_top - ax_bottom])
    _style_axes(ax)
    ax.grid(False)
    ax_h_in = grid_in
    ax.set_xlim(-0.7, n - 0.3)
    ax.set_ylim(len(rows) - 0.4, -0.6)
    for y in range(len(rows)):
        ax.axhline(y, color=GRID, linewidth=0.5, alpha=0.6, zorder=1)
    col_in = (right - left) * SLIDE_W / (n + 0.4)
    row_in = ax_h_in / (len(rows) + 0.2)
    d_max_pt = min(1.35 * col_in, 0.98 * row_in) * 72     # the biggest bubble's diameter
    v_max = max(cell.values())
    bx, by, bs, bc = [], [], [], []
    for (i, w), v in cell.items():
        bx.append(i)
        by.append(rows.index(w))
        bs.append((d_max_pt * np.sqrt(v / v_max)) ** 2)
        bc.append(m.C_RED if i in milestone_idx else m.C_BLUE)
    ax.scatter(bx, by, s=bs, c=bc, alpha=0.85, edgecolors=INK, linewidths=0.35, zorder=3)
    # Each release's leader (every one, when tied), ringed a little outside its bubble.
    ring = [(x, y, (np.sqrt(s_) + 4.5) ** 2) for x, y, s_ in zip(bx, by, bs) if rows[y] in leaders[x]]
    if ring:
        rx, ry, rs = zip(*ring)
        ax.scatter(rx, ry, s=rs, facecolors="none", edgecolors=m.C_YELLOW, linewidths=1.3, zorder=4)
    for x, y, s_, v in zip(bx, by, bs, (cell[(i, rows[y])] for i, y in zip(bx, by))):
        if np.sqrt(s_) >= 10.5:
            t = ax.text(x, y, f"{v}", ha="center", va="center", fontsize=5.8 if v < 100 else 4.9,
                        fontweight="bold", color=INK, zorder=4)
            _stroke(t, 1.2)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([name(w) for w in rows], fontsize=8.5, color="#CCCCCC")
    for y, w in enumerate(rows):
        ax.text(n - 0.3, y, f" {row_totals[w]:,}", ha="left", va="center", fontsize=8, fontweight="bold",
                color=INK2, clip_on=False)
    ax.text(n - 0.3, -0.95, " total", ha="left", va="bottom", fontsize=7.5, color=INK3, clip_on=False,
            style="italic")

    # A release with CVEs but no CWE among them — reserved records carry none —
    # keeps an empty, hatched column: counted on top, absent from the mix.
    for i in blank:
        ax.axvspan(i - 0.42, i + 0.42, facecolor=matplotlib.colors.to_rgba(colors[i], 0.10), edgecolor=colors[i],
                   hatch="////", linewidth=0.8, zorder=2)
        t = ax.text(i, (len(rows) - 1) / 2.0, f"{totals[i]} CVEs still reserved · advisory only · no CWE yet", rotation=90,
                    ha="center", va="center", fontsize=7.5, fontweight="bold", color=INK, zorder=4)
        _stroke(t, 2.2)

    # Release dates and month names, as on the fan-in slide.
    ax.set_xticks(xs)
    ax.set_xticklabels([rel["date"].strftime("%b %-d") for rel in releases], rotation=90, fontsize=7)
    for i, lbl in enumerate(ax.get_xticklabels()):
        lbl.set_color(m.C_RED if i in milestone_idx else "#CCCCCC")
    ax.tick_params(axis="x", pad=3)
    month_y = -0.52 / ax_h_in
    month_spans = []
    month_start = 0
    for i in range(1, n + 1):
        if i == n or releases[i]["date"].month != releases[month_start]["date"].month:
            mx, ha = (month_start - 0.3, "left") if i == n and i - month_start == 1 else ((month_start + i - 1) / 2.0, "center")
            dt0 = releases[month_start]["date"]
            txt = ax.text(mx, month_y, dt0.strftime("%B"),
                          transform=ax.get_xaxis_transform(), ha=ha, va="top",
                          fontsize=F_SMALL, fontweight="bold", color=INK2)
            month_spans.append((txt, dt0, i - month_start))
            if i < n:
                for a in (ax, axc):
                    a.axvline(i - 0.5, color=GRID, linewidth=0.8, alpha=0.8, zorder=1)
            month_start = i
    # Abbreviate any month name wider than its column span (or colliding with a
    # neighbor) to its 3-letter form so labels like January/February and
    # November/December never overlap.
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    min_gap_px = 5.0 * px_per_pt
    for txt, dt0, span_cols in month_spans:
        span_px = span_cols * col_in * fig.dpi
        if txt.get_window_extent(renderer).width > span_px - min_gap_px:
            txt.set_text(dt0.strftime("%b"))
    for (t1, d1, _), (t2, d2, _) in zip(month_spans, month_spans[1:]):
        if t1.get_window_extent(renderer).x1 + min_gap_px > t2.get_window_extent(renderer).x0:
            t1.set_text(d1.strftime("%b"))
            t2.set_text(d2.strftime("%b"))

    from matplotlib.patches import Patch
    handles = [
        Patch(facecolor=m.C_RED, alpha=0.9, label="first release of a milestone"),
        Patch(facecolor=m.C_BLUE, alpha=0.9, label="point update"),
        matplotlib.lines.Line2D([], [], linestyle="none", marker="o", markersize=8, markerfacecolor="none",
                                markeredgecolor=m.C_YELLOW, markeredgewidth=1.3,
                                label="the release's most common CWE"),
    ]
    if any(reserved):
        reserved_key = _chrome_reserved_patch()
        reserved_key.set_label("CVE still reserved (advisory only)")
        handles.append(reserved_key)
    # In the empty corner left of the strip, over its label.
    fig.legend(handles=handles, loc="upper right", bbox_to_anchor=(left - 0.008, content_top + 0.075 / fig_h),
               facecolor="#262626", edgecolor="#444444", fontsize=7.5, framealpha=0.95)
    _save(fig, output_filename, "Chrome releases by CWE")


# ── 10b. Android bulletins by CWE ───────────────────────────────────────────
# The Chrome CWE slide's picture for the Android CNA: one column per security
# bulletin instead of per release, the rows picked the same way (each
# bulletin's leading CWE first, ringed). Every Android record links its own
# bulletin on the day it is published, so there is no reserved/enrichment
# chase as with Chrome. What does lag is the CWE itself — a fresh bulletin's
# records mostly arrive without one and gain it from enrichment days later —
# so CVEs without a CWE get a row of their own at the bottom instead of
# silently shrinking the newest column. Columns are coloured by the product
# the bulletin covers.
ANDROID_CWE_NAMES = {
    **CHROME_CWE_NAMES,
    "CWE-22": "Path Traversal",
    "CWE-89": "SQL Injection",
    "CWE-120": "Classic Buffer Overflow",
    "CWE-285": "Improper Authorization",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-441": "Confused Deputy",
    "CWE-601": "Open Redirect",
    "CWE-704": "Incorrect Type Conversion",
    "CWE-303": "Incorrect Auth Algorithm",
    "CWE-1021": "Tapjacking (UI Layers)",
}
# Bulletin product (the path's first segment) → label, colour, order in a month.
_ANDROID_PRODUCTS = {
    "android": ("Android", m.C_BLUE),
    "release": ("Android release", m.C_RED),
    "aaos": ("Automotive", m.C_GREEN),
    "wear": ("Wear OS", m.C_YELLOW),
    "xr": ("XR", "#A55EEA"),
    "pixel": ("Pixel", "#FF9F43"),
    "other": ("other", m.C_GRAY),
}
_ANDROID_NO_CWE = "No CWE assigned"


def _android_bulletins(android_cves, anchor_date):
    """Group the year's Android-CNA CVEs by the bulletin they link.

    A dated bulletin (``2026/2026-11-01``, ``aaos/2026/2026-11-01``) is dated
    by its own month; a platform release bulletin (``android-17``) by its
    CVEs' earliest publication day; a CVE linking none forms a group of its
    publication day. Returns bulletins sorted by date, then product.
    """
    groups = {}
    for r in android_cves:
        if r["day"] > anchor_date[:10]:
            continue
        key = r.get("bulletin") or f"published {r['day']}"
        g = groups.setdefault(key, {"key": key, "ids": [], "first_day": r["day"]})
        g["ids"].append(r["id"])
        g["first_day"] = min(g["first_day"], r["day"])
    order = list(_ANDROID_PRODUCTS)
    out = []
    for key, g in groups.items():
        md = re.search(r"(\d{4})-(\d{2})-01$", key)
        first = key.split("/")[0]
        if md:
            when = date(int(md.group(1)), int(md.group(2)), 1)
            product = "android" if first.isdigit() else first
        else:
            when = date.fromisoformat(g["first_day"])
            product = "release" if re.fullmatch(r"android-\d+", key) else "other"
        product = product if product in _ANDROID_PRODUCTS else "other"
        label = key.replace("android-", "Android ") if product == "release" else _ANDROID_PRODUCTS[product][0]
        out.append({"key": key, "date": when, "product": product, "label": label, "ids": g["ids"]})
    out.sort(key=lambda b: (b["date"].year, b["date"].month, order.index(b["product"]), b["key"]))
    return out


def slide_cwe_android(android_cves, anchor_date, output_filename=SLIDE_FILES["cwe_android"]):
    """Every Android security bulletin of the year against the CWEs of its CVEs.

    A CVE with several CWEs counts once in each of their rows, so the count on
    top (distinct CVEs) is the only per-bulletin total.
    """
    bulletins = _android_bulletins(android_cves, anchor_date)
    if not bulletins:
        return
    cwe_of = {r["id"]: r.get("cwe") or [] for r in android_cves}
    year = anchor_date[:4]
    n = len(bulletins)
    totals = [len(b["ids"]) for b in bulletins]
    per_b = [collections.Counter(w for cid in b["ids"] for w in cwe_of.get(cid, ())) for b in bulletins]
    no_cwe = [sum(1 for cid in b["ids"] if not cwe_of.get(cid)) for b in bulletins]
    cwe_totals = sum(per_b, collections.Counter())
    by_total = sorted(cwe_totals, key=lambda w: (-cwe_totals[w], w))
    leaders = [{w for w, v in c.items() if v == max(c.values())} if c else set() for c in per_b]
    picks = [max(ld, key=lambda w: (cwe_totals[w], w)) for ld in leaders if ld]
    chosen = []
    for w in picks + [w for w in by_total if any(w in ld for ld in leaders)] + by_total:
        if w not in chosen and len(chosen) < CHROME_CWE_MAX_ROWS:
            chosen.append(w)
    top = sorted(chosen, key=by_total.index)
    missing = sorted({w for w in picks if w not in chosen})
    if missing:
        print(f"[cwe_android] more bulletin leaders than {CHROME_CWE_MAX_ROWS} rows; not drawn: {', '.join(missing)}")
    rows = top + (["Other CWEs"] if len(cwe_totals) > len(top) else []) + ([_ANDROID_NO_CWE] if any(no_cwe) else [])
    top_set = set(top)
    cell = {}
    for i, b in enumerate(bulletins):
        for w in top:
            if per_b[i][w]:
                cell[(i, w)] = per_b[i][w]
        # "Other" counts CVEs, not pairs: a CVE with two rare CWEs is one CVE there.
        other = sum(1 for cid in b["ids"] if any(w not in top_set for w in cwe_of.get(cid, ())))
        if other:
            cell[(i, "Other CWEs")] = other
        if no_cwe[i]:
            cell[(i, _ANDROID_NO_CWE)] = no_cwe[i]
    row_totals = {w: cwe_totals[w] for w in top}
    for w in ("Other CWEs", _ANDROID_NO_CWE):
        row_totals[w] = sum(v for (i, r), v in cell.items() if r == w)
    grand = sum(totals)
    with_cwe = grand - sum(no_cwe)
    colors = [_ANDROID_PRODUCTS[b["product"]][1] for b in bulletins]

    csv_path = os.path.splitext(output_filename)[0].replace("_slide", "") + ".csv"
    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["bulletin", "bulletin_date", "product", "cwe", "cves"])
        writer.writeheader()
        for i, b in enumerate(bulletins):
            base = {"bulletin": b["key"], "bulletin_date": b["date"].isoformat(), "product": b["label"]}
            for w, v in sorted(per_b[i].items(), key=lambda wv: (-wv[1], wv[0])):
                writer.writerow({**base, "cwe": w, "cves": v})
            if no_cwe[i]:
                writer.writerow({**base, "cwe": "(none)", "cves": no_cwe[i]})
    m.saved_files_log.append(f"Saved Android bulletin × CWE CSV to {os.path.abspath(csv_path)}")
    lead = ", ".join(f"{w} {cwe_totals[w]:,} ({cwe_totals[w] / grand:.0%})" for w in top[:3])
    print(f"\n[cwe_android] {year}: {n} bulletins, {grand:,} CVEs, {with_cwe:,} with a CWE; top: {lead}; "
          f"no CWE: {sum(no_cwe)}")
    lead_count = collections.Counter(picks)
    print("[cwe_android] bulletin leaders: " + ", ".join(f"{w} {c}" for w, c in lead_count.most_common()))

    def name(w):
        return f"{w}  {ANDROID_CWE_NAMES[w]}" if w in ANDROID_CWE_NAMES else w

    top_in = (1 - CONTENT_TOP) * SLIDE_H
    strip_in, gap_in, bottom_in = 1.05, 0.11, 1.55
    grid_in = (len(rows) + 0.2) * CHROME_CWE_ROW_IN
    fig_h = max(SLIDE_H, top_in + strip_in + gap_in + grid_in + bottom_in)
    lead_txt = ""
    if lead_count:
        lead_w, lead_n = lead_count.most_common(1)[0]
        lead_txt = f"ringed: each bulletin's most common CWE; {name(lead_w)} leads {lead_n} of {len(picks)}  ·  "
    fig = _slide(
        f"Android {year}: what each security bulletin fixed, by weakness",
        f"{n} bulletins, {grand:,} CVEs from the Android CNA, {with_cwe:,} with a CWE  ·  {lead_txt}"
        f"bubble area ∝ CVEs; two CWEs count in both rows",
        height=fig_h,
    )
    left, right = 0.235, 0.925
    content_top = 1 - top_in / fig_h
    strip_bottom = content_top - strip_in / fig_h
    grid_top = strip_bottom - gap_in / fig_h
    ax_bottom = bottom_in / fig_h

    # Top strip: CVEs per bulletin.
    axc = fig.add_axes([left, strip_bottom, right - left, content_top - strip_bottom])
    _style_axes(axc)
    axc.grid(False)
    axc.spines["left"].set_visible(False)
    axc.set_yticks([])
    xs = np.arange(n)
    axc.bar(xs, totals, 0.72, color=colors, alpha=0.95, edgecolor=BG, linewidth=0.6, zorder=3)
    axc.set_ylim(0, max(totals) * 1.3)
    axc.set_xlim(-0.7, n - 0.3)
    axc.set_xticks([])
    for i, tot in enumerate(totals):
        axc.annotate(f"{tot:,}", xy=(i, tot), xytext=(0, 2), textcoords="offset points", ha="center", va="bottom",
                     fontsize=8, fontweight="bold", color=INK, zorder=5)
    fig.text(left - 0.012, strip_bottom + 0.09 / fig_h, "CVEs per bulletin", ha="right", va="bottom",
             fontsize=F_SMALL, fontweight="bold", color=INK2)

    # The grid: bulletins across, CWEs down, the most common on top; CVEs
    # without a CWE in the last row, drawn hollow — a count, not a weakness.
    ax = fig.add_axes([left, ax_bottom, right - left, grid_top - ax_bottom])
    _style_axes(ax)
    ax.grid(False)
    ax.set_xlim(-0.7, n - 0.3)
    ax.set_ylim(len(rows) - 0.4, -0.6)
    for y in range(len(rows)):
        ax.axhline(y, color=GRID, linewidth=0.5, alpha=0.6, zorder=1)
    if _ANDROID_NO_CWE in rows:
        ax.axhline(rows.index(_ANDROID_NO_CWE) - 0.5, color=SPINE, linewidth=0.9, zorder=1)
    col_in = (right - left) * SLIDE_W / (n + 0.4)
    row_in = grid_in / (len(rows) + 0.2)
    d_max_pt = min(1.35 * col_in, 0.98 * row_in) * 72
    # Scaled by the CWE cells: the no-CWE count (a whole fresh bulletin) would
    # otherwise shrink every weakness to a dot; its bubble is capped at full size.
    v_max = max([v for (i, w), v in cell.items() if w != _ANDROID_NO_CWE] or [1])
    for hollow in (False, True):
        pts = [(i, rows.index(w), v) for (i, w), v in cell.items() if (w == _ANDROID_NO_CWE) == hollow]
        if not pts:
            continue
        bx, by, bv = zip(*pts)
        bs = [(d_max_pt * np.sqrt(min(v, v_max) / v_max)) ** 2 for v in bv]
        bc = [colors[i] for i in bx]
        if hollow:
            ax.scatter(bx, by, s=bs, facecolors=[matplotlib.colors.to_rgba(c, 0.18) for c in bc], edgecolors=bc,
                       linewidths=1.0, linestyle=(0, (2, 1.5)), zorder=3)
        else:
            ax.scatter(bx, by, s=bs, c=bc, alpha=0.85, edgecolors=INK, linewidths=0.35, zorder=3)
            ring = [(x, y, (np.sqrt(s_) + 4.5) ** 2) for x, y, s_ in zip(bx, by, bs) if rows[y] in leaders[x]]
            if ring:
                rx, ry, rs = zip(*ring)
                ax.scatter(rx, ry, s=rs, facecolors="none", edgecolors=m.C_YELLOW, linewidths=1.3, zorder=4)
        for x, y, s_, v in zip(bx, by, bs, bv):
            if np.sqrt(s_) >= 10.5:
                t = ax.text(x, y, f"{v}", ha="center", va="center", fontsize=6 if v < 100 else 5.3,
                            fontweight="bold", color=INK, zorder=4)
                _stroke(t, 1.2)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([name(w) for w in rows], fontsize=8.5, color="#CCCCCC")
    if _ANDROID_NO_CWE in rows:
        ax.get_yticklabels()[rows.index(_ANDROID_NO_CWE)].set_style("italic")
    for y, w in enumerate(rows):
        ax.text(n - 0.3, y, f" {row_totals[w]:,}", ha="left", va="center", fontsize=8, fontweight="bold",
                color=INK2, clip_on=False)
    ax.text(n - 0.3, -0.95, " total", ha="left", va="bottom", fontsize=7.5, color=INK3, clip_on=False,
            style="italic")

    # Product under each column, the bulletin's month under those.
    ax.set_xticks(xs)
    ax.set_xticklabels([b["label"] for b in bulletins], rotation=90, fontsize=8)
    for i, lbl in enumerate(ax.get_xticklabels()):
        lbl.set_color(colors[i])
    ax.tick_params(axis="x", pad=3)
    month_y = -0.95 / grid_in
    month_start = 0
    for i in range(1, n + 1):
        if i == n or bulletins[i]["date"].month != bulletins[month_start]["date"].month:
            ax.text((month_start + i - 1) / 2.0, month_y, bulletins[month_start]["date"].strftime("%B"),
                    transform=ax.get_xaxis_transform(), ha="center", va="top",
                    fontsize=F_SMALL, fontweight="bold", color=INK2)
            if i < n:
                for a in (ax, axc):
                    a.axvline(i - 0.5, color=GRID, linewidth=0.8, alpha=0.8, zorder=1)
            month_start = i

    from matplotlib.patches import Patch
    present = [p for p in _ANDROID_PRODUCTS if any(b["product"] == p for b in bulletins)]
    handles = [Patch(facecolor=_ANDROID_PRODUCTS[p][1], alpha=0.9,
                     label=_ANDROID_PRODUCTS[p][0])
               for p in present]
    handles.append(matplotlib.lines.Line2D([], [], linestyle="none", marker="o", markersize=8,
                                           markerfacecolor="none", markeredgecolor=m.C_YELLOW,
                                           markeredgewidth=1.3, label="most common CWE"))
    fig.legend(handles=handles, loc="upper right", bbox_to_anchor=(left - 0.008, content_top + 0.075 / fig_h),
               facecolor="#262626", edgecolor="#444444", fontsize=7.5, framealpha=0.95, ncol=2,
               columnspacing=1.0, handlelength=1.4)
    _save(fig, output_filename, "Android bulletins by CWE")


# ── 11. Fan-out: one CVE, N downstream package updates ─────────────────────

_FANOUT_MAX_BARS = 15   # products drawn individually; the rest pool into one bar
# Readable names for the affected-software strings the archive carries.
_FANOUT_SOFTWARE_LABELS = {"linux linux_kernel": "Linux kernel", "openssl": "OpenSSL", "haxx curl": "curl", "php": "PHP"}


def _fanout_pkg_family(name):
    """Coarse package family stem so bar notes show distinct components
    (e.g. ``brotli``, ``dotnet10``) rather than three subpackages of one
    build (``brotli``, ``libbrotli1``, ``python3-brotli``)."""
    s = name.lower()
    if ":" in s:
        return s.split(":", 1)[0]
    s = re.sub(r"^(?:python[\d.]*-|perl-|ruby-|php[\d.]*-|mingw\d*-|lib)", "", s)
    s = re.split(r"[-_.]", s, maxsplit=1)[0]
    s = re.sub(r"\d+$", "", s)
    return s or name.lower()


def _fanout_pick_examples(packages, limit=3, single_release=False):
    """Pick up to ``limit`` representative example package names for a bar note:
    prefer one package per distinct family among the top-ranked entries, then
    fill any remaining slots with the shortest entries from the top 8. On a
    single-release product (where every package has frequency 1), rank families
    by how many packages belong to them so dominant families (e.g. Maven's
    ``brotli4j`` or Wolfi's ``dotnet``/``clickhouse``) lead over one-off short
    names."""
    if single_release and packages:
        fam_first, fam_count = {}, collections.Counter()
        for p in packages:
            fam = _fanout_pkg_family(p)
            fam_count[fam] += 1
            fam_first.setdefault(fam, p)
        ranked = [fam_first[f] for f, _ in sorted(fam_count.items(), key=lambda kv: (-kv[1], packages.index(fam_first[kv[0]])))]
        candidates = ranked[:16]
    else:
        candidates = packages[:16]
    picked, seen_fams = [], []
    for p in candidates:
        fam = _fanout_pkg_family(p)
        if any(fam == f or (len(f) >= 4 and fam.startswith(f)) or (len(fam) >= 4 and f.startswith(fam))
               for f in seen_fams):
            continue
        picked.append(p)
        seen_fams.append(fam)
        if len(picked) == limit:
            return picked
    for p in sorted(packages[:8], key=len):
        if p not in picked:
            picked.append(p)
            if len(picked) == limit:
                return picked
    return picked


def _fanout_rows(record, audit=None):
    """The bars: from ``audit/cve`` (package updates per product) when it can be
    reached, else from the archive references (records per issuer)."""
    if audit is None:
        audit = m.fetch_audit_cve(record["id"])
    audit_rows, totals = m.fanout_packages(audit)
    if audit_rows:
        rows = []
        for r in audit_rows:
            examples = _fanout_pick_examples(r["packages"], single_release=(r["kind"] != "vendor" and r["releases"] == 1))
            rows.append({
                "label": r["product"], "value": r["updates"], "vendor": r["kind"] == "vendor",
                "note": (f"vendor advisory · {r['releases']} product line{'s' if r['releases'] != 1 else ''} · "
                         if r["kind"] == "vendor" else
                         f"{r['releases']} release{'s' if r['releases'] != 1 else ''} · ")
                        + ", ".join(examples),
                "packages": examples,
            })
        return rows, totals, "audit"
    groups = m.fanout_breakdown(record["references"])
    rows = sorted(({"label": g, "value": len(ids), "note": ""} for g, ids in groups.items()),
                  key=lambda r: (-r["value"], r["label"]))
    totals = {"updates": sum(r["value"] for r in rows), "products": len(rows), "releases": None, "advisories": None}
    return rows, totals, "references"


def _fit_fanout_note(fig, ax, note, row, inside, right):
    """Keep one bar's note in its lane: inside the bar it must not run past the
    axis' left edge (over the product name), outside it must stop short of the
    right margin (``right``, figure fraction). Package names are dropped from
    the end, then the last one is shortened, each time marked with "…"."""
    pkgs = row.get("packages") or []
    if not pkgs:
        return
    head = row["note"][:row["note"].index(pkgs[0])] if pkgs[0] in row["note"] else None
    if head is None:
        return
    tail = row["note"][row["note"].index(", ".join(pkgs)) + len(", ".join(pkgs)):]
    renderer = fig.canvas.get_renderer()
    fig_w = fig.get_figwidth() * fig.dpi
    ax_x0 = ax.get_window_extent(renderer).x0 / fig_w

    def fits():
        bb = note.get_window_extent(renderer)
        return bb.x0 / fig_w >= ax_x0 + 0.004 if inside else bb.x1 / fig_w <= right - 0.012

    if fits():
        return
    for n in range(len(pkgs) - 1, 0, -1):
        note.set_text(head + ", ".join(pkgs[:n]) + ", …" + tail)
        if fits():
            return
    name = pkgs[0]
    while len(name) > 8:
        name = name[:-2]
        note.set_text(head + name + "…" + tail)
        if fits():
            return


def slide_fanout_downstream(record, output_filename=SLIDE_FILES["fanout_downstream"], nvd=None, stamp=None,
                            libdeps=None, audit=None):
    """One CVE, and how far its fix travels: every downstream package rebuilt for
    it, grouped by the product that ships it. The matched pair of the Chrome
    fan-in slide — same frame, opposite direction of travel.

    The slide describes the ecosystem, never the viewer: the ladder in the right
    margin (one fix → products → releases → rebuilt packages) is an ecosystem
    fact, and the slide says in print that the count is the ecosystem's rebuilds,
    not any one organisation's queue. Nothing on it is an instruction.

    No time axis, on purpose: ``audit/cve``'s ``affectedPackages`` carry
    ``id``/``name``/``range``/``registry``/``distro`` and no date, and the archive
    references carry only ids, so the propagation delay per product is not in
    this data. (The cache holds 4,261 entries for FANOUT_CVE with no date-bearing
    field, checked 2026-09-03.) Do not estimate it; add it only from real
    per-advisory dates.

    ``nvd`` (``monthly.fanout_cpe_mismatch``) adds a panel under the bars: NVD's
    CPE ranges next to the fixed builds those ranges still call vulnerable. The
    frame grows by ``_FANOUT_NVD_PANEL_H`` for it; everything above keeps its
    place in inches from the top.

    ``libdeps`` (``monthly.library_dependents``' rows and totals, plus
    ``monthly.library_dependents_status``' rows or None) adds the second
    layer below that: the library packages that depend on an affected version,
    from Vulners' ``vulnersosv`` records. It grows the frame by
    ``_FANOUT_LIBDEPS_PANEL_H`` and sits at the bottom, under the NVD panel."""
    if not record:
        return
    rows, totals, source = _fanout_rows(record, audit=audit)
    if not rows:
        return
    total = totals["updates"]
    n_products = len(rows)
    # Each registry bar the second layer grows from (Maven, PyPI, npm for
    # brotli) takes that registry's colour, the same one its libraries wear in
    # the panel below, and its note carries that registry's own dependents —
    # not the panel's total, which is the sum over the registries.
    if libdeps:
        by_label = {m.FANOUT_REGISTRIES.get(reg, reg): (reg, n)
                    for reg, n in (libdeps[1].get("registries") or {}).items()}
        for r in rows:
            if r["label"] in by_label:
                reg, n = by_label[r["label"]]
                r["link"] = _fanout_registry_color(reg)
                r["note"] += f"  ·  {n:,} dependents in the second layer ↓"
    if len(rows) > _FANOUT_MAX_BARS:
        # Vendor-advisory bars and the second layer's own bar are never
        # pooled: the x label and the panel below each name them.
        keep = lambda r: r.get("vendor") or r.get("link")  # noqa: E731
        cut = _FANOUT_MAX_BARS - 1
        cut -= sum(1 for r in rows[cut:] if keep(r))
        head = rows[:cut] + [r for r in rows[cut:] if keep(r)]
        tail = [r for r in rows[cut:] if not keep(r)]
        rows = head + [{"label": f"{len(tail)} more products", "value": sum(r["value"] for r in tail),
                        "note": ", ".join(r["label"] for r in tail[:4]) + ("…" if len(tail) > 4 else "")}]
    rows = rows[::-1]                                  # biggest at the top
    pooled_idx = 0 if len(rows) < n_products else None

    cve = record["id"]
    software = (record["software"][0] if record["software"]
                else (record.get("cpe_products") or [None])[0] or record["reporter"] or "")
    software = _FANOUT_SOFTWARE_LABELS.get(software, software.replace("_", " "))
    # The assigning CNA, when the software's name does not already carry it.
    reporter = record["reporter"] or ""
    cna_txt = f"assigned by {reporter}  ·  " if reporter and reporter.lower() not in software.lower() else ""
    # The record's ``kev`` flag is its vulncheck_kev reference; CISA is named only
    # when the CVE is in CISA's own catalog.
    if cve.upper() in m.load_cisa_kev_cves():
        kev_txt = "  ·  CISA KEV"
    else:
        kev_txt = "  ·  VulnCheck KEV" if record["kev"] else ""
    published = datetime.strptime(record["published"], "%Y-%m-%d").strftime("%b %-d, %Y") if record["published"] else ""
    vendor_n = totals.get("vendor_updates") or 0
    # Vendor advisories fix product versions, not packages: with any on the
    # slide the count is of fixed builds, and the subtitle says how many.
    unit = ("fixed builds" if vendor_n else "rebuilt packages") if source == "audit" else "downstream records"
    if source == "audit":
        scope = (f"{n_products} products, {totals['releases']} releases, {total:,} {unit}"
                 + (f" ({total - vendor_n:,} packages, {vendor_n} in vendor advisories)" if vendor_n else "")
                 + "  ·  Vulners audit/cve")
    else:
        scope = f"{n_products} issuers, {total:,} {unit}  ·  archive references (audit/cve unavailable)"
    print(f"Fan-out ladder for {cve}: one upstream fix → {n_products} "
          f"{'products' if source == 'audit' else 'issuers'}"
          + (f" → {totals['releases']} product releases" if source == "audit" else "")
          + f" → {total:,} {unit}")

    lib_h = _FANOUT_LIBDEPS_PANEL_H if libdeps else 0
    height = SLIDE_H + (_FANOUT_NVD_PANEL_H if nvd else 0) + lib_h
    k = SLIDE_H / height
    # Positions below are in the 16:9 frame; Y maps them into a taller one.
    Y = (lambda y: 1 - (1 - y) * k) if height != SLIDE_H else (lambda y: y)
    fig = _slide(
        f"{cve}: one {software} fix, and how far it travels before everyone has it",
        f"{cna_txt}published {published}{kev_txt}  ·  {scope}",
        height=height, stamp=stamp,
    )
    ax = fig.add_axes([0.225, Y(0.115), 0.51, Y(CONTENT_TOP) - Y(0.115)])
    _style_axes(ax)
    ax.grid(False, axis="y")
    ax.grid(True, axis="x", color=GRID, linestyle="--", linewidth=0.8, alpha=0.7)

    values = [r["value"] for r in rows]
    ys = np.arange(len(rows))
    colors = [m.C_GRAY if i == pooled_idx else r["link"] if r.get("link") else m.C_BLUE if r.get("vendor")
              else m.C_RED
              for i, r in zip(ys, rows)]
    ax.barh(ys, values, 0.72, color=colors, alpha=0.95, edgecolor=BG, linewidth=0.6, zorder=3)
    ax.set_yticks(ys)
    ax.set_yticklabels([r["label"] for r in rows], fontsize=F_LABEL - 0.5, fontweight="bold", color="#E0E0E0")
    for tick, r in zip(ax.get_yticklabels(), rows):
        if r.get("link"):
            tick.set_color(r["link"])
    ax.tick_params(axis="y", pad=8)
    x_max = max(values) * 1.02
    ax.set_xlim(0, x_max)
    ax.set_ylim(-0.6, len(rows) - 0.4)
    ax.set_xlabel(
        ("fixed builds: package × product release (red), product line × fixed version in a vendor advisory (blue)"
         if vendor_n else "rebuilt packages: distinct package × product release") if source == "audit"
        else "distinct downstream records referencing the CVE",
        fontsize=F_TICK, color=INK2,
    )
    x_rule_fig = 0.772          # the ladder's rule in the right margin; notes stop short of it
    # Count at the bar's end; what it consists of just after — or inside the bar
    # when it already reaches the margin. Both in white over a dark stroke, so
    # the note reads the same on the red bar and on the black background.
    for y, r in zip(ys, rows):
        ax.annotate(f"{r['value']:,}", xy=(r["value"], y), xytext=(5, 0), textcoords="offset points",
                    ha="left", va="center", fontsize=F_SMALL, fontweight="bold", color=INK, zorder=5)
        if not r["note"]:
            continue
        inside = r["value"] > 0.55 * x_max
        if inside:
            note = ax.annotate(r["note"], xy=(r["value"], y), xytext=(-8, 0), textcoords="offset points",
                               ha="right", va="center", fontsize=8.5, color=INK, fontweight="bold", zorder=5)
        else:
            note = ax.annotate(r["note"], xy=(r["value"], y), xytext=(5 + 7.5 * len(f"{r['value']:,}") + 8, 0),
                               textcoords="offset points", ha="left", va="center", fontsize=8.5, color=INK, zorder=5)
        _stroke(note, lw=2.5)
        _fit_fanout_note(fig, ax, note, r, inside, right=x_rule_fig)

    # The right margin is the ladder: how far the one fix travels. Each rung is a
    # count in the title ink with what it counts underneath, on one vertical
    # rule from the fix down to the rebuilt packages.
    if source == "audit":
        rungs = [("1", "upstream fix"), (f"{n_products}", "products"),
                 (f"{totals['releases']}", "product releases"), (f"{total:,}", unit)]
    else:
        rungs = [("1", "upstream fix"), (f"{n_products}", "issuers"), (f"{total:,}", unit)]
    x_rule, x_txt = 0.772, 0.787
    y_top, step = Y(0.775), 0.105 * k
    y_last = y_top - step * (len(rungs) - 1)
    fig.add_artist(plt.Line2D([x_rule, x_rule], [y_last - 0.012, y_top + 0.012], transform=fig.transFigure,
                              color=INK3, linewidth=1.4, solid_capstyle="round", zorder=1))
    for i, (count, what) in enumerate(rungs):
        y = y_top - step * i
        last = i == len(rungs) - 1
        fig.add_artist(plt.Line2D([x_rule], [y], transform=fig.transFigure, marker="o",
                                  markersize=9 if last else 6, color=m.C_RED if last else INK3, zorder=2))
        fig.text(x_txt, y + 0.004, count, ha="left", va="bottom", fontsize=20 if last else 17,
                 fontweight="bold", color=INK)
        fig.text(x_txt, y - 0.006, what, ha="left", va="top", fontsize=F_LABEL, color=INK2)
    # What the number is not, in print, so the rest is credible; then the reading.
    y_note = y_last - 0.085 * k
    fig.text(x_txt, y_note, textwrap.fill(
        f"The {total:,} {unit} are the ecosystem's rebuilds, not any one organisation's queue.", 36),
        ha="left", va="top", fontsize=F_SMALL, color=INK, style="italic", linespacing=1.35)
    who = f"{n_products} vendors" if source == "audit" else f"{n_products} issuers"
    fig.text(x_txt, y_note - 0.085 * k, textwrap.fill(
        f"{who} rebuilding on {n_products} uncoordinated schedules: the CVE ID says nothing about "
        "when the fix arrives downstream.", 36),
        ha="left", va="top", fontsize=F_SMALL, color=INK2, linespacing=1.35)
    if nvd:
        _fanout_nvd_panel(fig, height, nvd, [r["label"] for r in rows[::-1]], base=lib_h)
    if libdeps:
        _fanout_libdeps_panel(fig, height, *libdeps, link=any(r.get("link") for r in rows))
    _save(fig, output_filename, "fan-out")


_FANOUT_NVD_PANEL_H = 3.8   # inches added under the fan-out bars for the NVD panel
# Short product names for the panel's release labels ("RHEL 9", "Ubuntu Pro 20.04").
_FANOUT_RELEASE_SHORT = {"rhel": "RHEL", "rocky": "Rocky", "ol": "Oracle Linux", "oracle": "Oracle Linux",
                         "ubuntu-pro": "Ubuntu Pro", "wolfi": "Wolfi", "sles": "SLES",
                         "sles-sap": "SLES for SAP", "slem": "SL Micro", "almalinux": "AlmaLinux"}


def _fanout_nvd_panel(fig, height, nvd, product_order, base=0):
    """NVD's CPE ranges (left) against the fixed builds they still match (right).
    Positions are in inches from the bottom of the added band, which sits
    ``base`` inches above the frame's bottom edge."""
    def yin(inches):
        return (inches + base) / height

    mono = "DejaVu Sans Mono"
    x_left, x_right, x_pkg = 0.07, 0.40, 0.60
    fig.add_artist(plt.Line2D([x_left, 0.955], [yin(3.92)] * 2, transform=fig.transFigure,
                              color=GRID, linewidth=1.0))
    fig.text(x_left, yin(3.72), "NVD's CPEs say which upstream versions are affected, not which build carries the fix",
             ha="left", va="top", fontsize=F_LABEL + 3, fontweight="bold", color=INK)

    # Left: the configuration as NVD publishes it.
    fig.text(x_left, yin(3.18), "NVD CPE configuration", ha="left", va="top", fontsize=F_SMALL, color=INK2)
    fig.text(x_left, yin(2.88), f"cpe:2.3:a:{nvd['product']}:{nvd['product']}", ha="left", va="top",
             fontsize=F_LABEL, color=INK, family=mono)
    y = 2.58
    for start, end in nvd["ranges"]:
        fig.text(x_left + 0.015, yin(y), f"{start} ≤ v < {end}" if start else f"v < {end}", ha="left", va="top",
                 fontsize=F_LABEL - 1, color=INK, family=mono)
        y -= 0.24
    n_ranges = len(nvd["ranges"])
    fig.text(x_left, yin(y - 0.08), textwrap.fill(
        f"One product, {n_ranges} upstream version range{'s' if n_ranges != 1 else ''}. "
        "No distribution, release, package name or fixed build.", 48),
        ha="left", va="top", fontsize=F_SMALL, color=INK2, linespacing=1.35)

    # Right: the fixed builds those ranges still match. A backported fix keeps
    # the old upstream version, so a range match reads the patched build as
    # vulnerable. One line per (package, fixed version); releases sharing a
    # build share the line, and a release with several such builds lists them.
    matched, builds = nvd["matched"], nvd["builds"]
    fig.text(x_right, yin(3.22), f"{len(matched)} of {builds}", ha="left", va="top",
             fontsize=20, fontweight="bold", color=m.C_RED)
    fig.text(x_right, yin(2.84), textwrap.fill(
        f"fixed {nvd['product']} builds ship an upstream version these ranges still call vulnerable: "
        "the fix was backported, the version number kept.", 100),
        ha="left", va="top", fontsize=F_SMALL, color=INK2, linespacing=1.3)

    def release_label(b):
        short = _FANOUT_RELEASE_SHORT.get(b["family"], m.FANOUT_PRODUCTS.get(b["family"], b["family"]))
        rel = b["release"]
        num = rel[len(b["family"]) + 1:] if rel.startswith(b["family"] + "-") else ("" if rel == b["family"] else rel)
        return f"{short} {num}".strip()

    def rank(b):
        name = m.FANOUT_PRODUCTS.get(b["family"], b["family"])
        return product_order.index(name) if name in product_order else len(product_order)

    by_build = collections.defaultdict(list)
    for b in matched:
        shown = re.sub(r"\+\d+\+[0-9a-f]+$", "", b["fixed"])   # drop the RPM module build hash
        by_build[(b["package"], shown)].append(b)
    by_releases = collections.defaultdict(list)
    for (pkg, shown), bs in by_build.items():
        bs = sorted({release_label(b): b for b in bs}.values(), key=lambda b: (rank(b), release_label(b)))
        by_releases[tuple(release_label(b) for b in bs)].append(f"{pkg} {shown}")
    y = 2.3
    for releases, pkgs in sorted(by_releases.items(), key=lambda kv: kv[0]):
        fig.text(x_right, yin(y), ", ".join(releases), ha="left", va="top",
                 fontsize=F_SMALL + 0.5, fontweight="bold", color=INK)
        lines = textwrap.wrap(", ".join(sorted(pkgs)), 58)
        fig.text(x_pkg, yin(y), "\n".join(lines), ha="left", va="top",
                 fontsize=F_SMALL, color=INK2, family=mono, linespacing=1.3)
        y -= 0.235 * len(lines)


_FANOUT_LIBDEPS_PANEL_H = 3.4   # inches added at the bottom for the library-dependents layer
_FANOUT_LIBDEPS_MAX_BARS = 6


_FANOUT_LINK = "#A55EEA"   # the registry bar and the second layer that grows from it
# One colour per registry, worn by its bar in the fan-out chart and by its
# libraries in the second-layer panel, so the two can be matched by eye. Kept
# clear of the chart's red (packages), blue (vendor advisories) and gray.
_FANOUT_REGISTRY_COLORS = {"maven": _FANOUT_LINK, "pypi": "#1ABC9C", "npm": "#F39C12", "cargo": "#E056FD"}


def _fanout_registry_color(registry):
    return _FANOUT_REGISTRY_COLORS.get(registry, _FANOUT_LINK)


def _fanout_libdeps_panel(fig, height, rows, totals, status=None, link=False):
    """The second layer: library packages whose dependency ranges admit an
    affected version. With ``status`` (``monthly.library_dependents_status``
    rows) it is the library-dependents slide's state bar across the full
    width — what each dependent's current release does about the fix; without
    it (a registry PyPI metadata does not cover) one bar per affected library
    under one headline count. Positions are in inches from the frame's bottom
    edge.

    Exposure as the dependency graph states it, not confirmed use, and the
    panel says so in print; like the rest of the slide it addresses no one."""
    def yin(inches):
        return inches / height

    x_left, x_right = 0.07, 0.40
    deps = totals["dependents"]
    regs = sorted(totals["registries"].items(), key=lambda kv: -kv[1])
    reg_txt = " and ".join(m.VULNERSOSV_REGISTRIES.get(r, r) for r, _ in regs[:2]) + (" …" if len(regs) > 2 else "")
    names = sorted({r["name"] for r in rows}, key=lambda n: -max(r["dependents"] for r in rows if r["name"] == n))
    lib_txt = (" or ".join([", ".join(names[:-1]), names[-1]]) if len(names) > 1 else names[0]) \
        if len(names) <= 3 else f"{len(names)} libraries"
    fig.add_artist(plt.Line2D([x_left, 0.955], [yin(3.52)] * 2, transform=fig.transFigure,
                              color=GRID, linewidth=1.0))
    # With the link the registries are already named in the lead; naming them
    # twice ran the headline off the frame (brotli: Maven, PyPI and npm).
    # Every registry is named here, since each has its own coloured bar above.
    if link:
        names_all = [m.VULNERSOSV_REGISTRIES.get(r, r) for r, _ in regs]
        all_txt = names_all[0] if len(names_all) == 1 else ", ".join(names_all[:-1]) + " and " + names_all[-1]
        lead = f"Second layer, from the {all_txt} bar{'s' if len(regs) > 1 else ''} above"
    else:
        lead = "Second layer"
    pkgs = "packages" if link else f"{reg_txt} packages"
    fig.text(x_left, yin(3.32), f"{lead}: {deps:,} {pkgs} depend on an affected {lib_txt}"
             if len(names) <= 3 else f"{lead}: {deps:,} {pkgs} depend on one of {lib_txt}",
             ha="left", va="top", fontsize=F_LABEL + 3, fontweight="bold", color=INK)
    if link:
        # The accent stripe down the panel's left edge, one segment per
        # registry in its bar's colour, each as long as its share of the
        # dependents (the biggest on top, as in the chart above).
        lo, hi = yin(0.72), yin(3.36)
        n_all = sum(n for _, n in regs) or 1
        y = hi
        for reg, n in regs:
            seg = (hi - lo) * n / n_all
            fig.add_artist(plt.Line2D([x_left - 0.014] * 2, [y, y - seg], transform=fig.transFigure,
                                      color=_fanout_registry_color(reg), linewidth=4, solid_capstyle="butt"))
            y -= seg
    snap = (datetime.strptime(totals["snapshot"], "%Y-%m-%d").strftime("%b %-d, %Y")
            if totals.get("snapshot") else "undated")
    source = (f"Vulners vulnersosv  ·  dependency snapshot {snap}"
              + ("  ·  first 2,000 records" if totals.get("truncated") else ""))

    if status:
        counts = collections.Counter(r["state"] for r in status)
        _libdeps_state_bar(fig, x_left, 0.955, yin(1.92), yin(2.52) - yin(1.92), counts)
        basis = ("Each package's current PyPI release, read against the fix: \"admit a fixed build\" means a fresh "
                 "resolve picks one, while installs locked or built earlier keep the old version. Exposure the "
                 "dependency metadata declares, not confirmed use; counted apart from the fixed builds above.")
        fig.text(x_left, yin(1.40), textwrap.fill(basis, 150), ha="left", va="top", fontsize=F_SMALL,
                 color=INK2, linespacing=1.35)
        fig.text(x_left, yin(0.80), source + "  ·  PyPI package metadata", ha="left", va="top",
                 fontsize=F_SMALL - 0.5, color=INK3, style="italic")
        return

    # Left: the count, and what it is and is not.
    big = fig.text(x_left, yin(2.78), f"{deps:,}", ha="left", va="top", fontsize=26, fontweight="bold",
                   color=INK)   # neutral: not one of the bar colours
    fig.text(x_left, yin(2.18), "library packages", ha="left", va="top", fontsize=F_LABEL, color=INK2)
    if link and len(regs) > 1:
        # The count split by registry beside it, each part in its bar's
        # colour, each piece anchored to the right edge of the one before.
        prev = fig.add_artist(matplotlib.text.Annotation(
            "  =  ", xy=(1, 0.08), xycoords=big, ha="left", va="bottom", fontsize=F_LABEL - 1, color=INK2))
        for i, (reg, n) in enumerate(regs):
            if i:
                prev = fig.add_artist(matplotlib.text.Annotation(
                    " + ", xy=(1, 0), xycoords=prev, ha="left", va="bottom", fontsize=F_LABEL - 1, color=INK2))
            prev = fig.add_artist(matplotlib.text.Annotation(
                f"{n:,} {m.VULNERSOSV_REGISTRIES.get(reg, reg)}", xy=(1, 0), xycoords=prev,
                ha="left", va="bottom", fontsize=F_LABEL - 1, fontweight="bold", color=_fanout_registry_color(reg)))
    basis = ("Packages whose published dependency ranges admit an affected version, directly or transitively: "
             "exposure the dependency graph states, not confirmed use. Counted apart from the rebuilt "
             "packages above.")
    fig.text(x_left, yin(1.82), textwrap.fill(basis, 52), ha="left", va="top", fontsize=F_SMALL,
             color=INK2, linespacing=1.35)
    fig.text(x_left, yin(0.95), source, ha="left", va="top", fontsize=F_SMALL - 0.5, color=INK3, style="italic")

    # Right: one bar per affected library, its affected versions underneath.
    # Every registry keeps its biggest library on the chart (npm's one
    # library would otherwise rank below a row of Maven native builds); the
    # remaining places go by size, and the bars stay sorted by size.
    leaders = {}
    for r in rows:
        leaders.setdefault(r["registry"], r)
    picked = list(leaders.values())[:_FANOUT_LIBDEPS_MAX_BARS]
    picked += [r for r in rows if r not in picked][:_FANOUT_LIBDEPS_MAX_BARS - len(picked)]
    shown = [r for r in rows if r in picked]
    rest = [r for r in rows if r not in picked]
    # Pushed right so long library names (Maven coordinates) clear the text on
    # the left; the x range leaves room for the value labels inside the frame.
    ax = fig.add_axes([0.70, yin(0.95), 0.17, yin(2.85) - yin(0.95)])
    _style_axes(ax)
    ax.grid(False, axis="y")
    ax.grid(True, axis="x", color=GRID, linestyle="--", linewidth=0.8, alpha=0.7)
    ys = np.arange(len(shown))[::-1]
    vals = [r["dependents"] for r in shown]
    ax.barh(ys, vals, 0.62, color=[_fanout_registry_color(r["registry"]) if link else m.C_RED for r in shown],
            alpha=0.95, edgecolor=BG, linewidth=0.6, zorder=3)
    ax.set_yticks(ys)
    ax.set_yticklabels([f"{r['name']} ({m.VULNERSOSV_REGISTRIES.get(r['registry'], r['registry'])})" for r in shown],
                       fontsize=F_SMALL + 0.5, fontweight="bold", color="#E0E0E0")
    if link:
        for tick, r in zip(ax.get_yticklabels(), shown):
            tick.set_color(_fanout_registry_color(r["registry"]))
    ax.set_ylim(-0.6, len(shown) - 0.4)
    ax.set_xlim(0, max(vals) * 1.6)
    ax.xaxis.set_major_locator(matplotlib.ticker.MaxNLocator(4))
    ax.tick_params(axis="x", labelsize=F_SMALL)
    ax.set_xlabel("dependent packages, distinct by name" + (f"  ·  {len(rest)} more libraries not drawn" if rest else ""),
                  fontsize=F_SMALL, color=INK2)
    for y, r in zip(ys, shown):
        t = ax.annotate(f"{r['dependents']:,}   affected {r['span']}", xy=(r["dependents"], y), xytext=(5, 0),
                        textcoords="offset points", ha="left", va="center", fontsize=8.5, color=INK, zorder=5)
        _stroke(t, lw=2.5)


_LIBDEPS_COLORS = {"pinned": m.C_RED, "held": "#A8323E", "admits": m.C_YELLOW, "left_after": m.C_GREEN,
                   "left_before": "#4B525C", "unknown": m.C_GRAY}
_LIBDEPS_SHORT = {"pinned": "pin an affected version themselves", "held": "held by another package's pin",
                  "admits": "admit a fixed build", "left_after": "left the range after the fix",
                  "left_before": "left the range before the fix", "unknown": "route not in the metadata"}
_LIBDEPS_MIN_GROUP = 3   # holding packages drawn as their own bar; smaller groups pool
# (at 3 a pooled group is one package alone or one holding one dependent; the note says so)


def _libdeps_state_bar(fig, x0, x1, y_bar, h_bar, counts):
    """Every dependent as one bar by state (``monthly.LIBDEPS_STATES``), a
    bracket over the locked-in part and a legend row under it with each
    state's count. ``y_bar``/``h_bar`` are figure fractions; the gaps around
    the bar keep their size in inches in a taller frame."""
    k = SLIDE_H / fig.get_figheight()
    n = sum(counts.values())
    order = [s for s in m.LIBDEPS_STATES if counts[s]]
    ax = fig.add_axes([x0, y_bar, x1 - x0, h_bar])
    ax.set_axis_off()
    ax.set_xlim(0, n)
    ax.set_ylim(0, 1)
    left = 0
    for s in order:
        ax.barh(0.5, counts[s], 1.0, left=left, color=_LIBDEPS_COLORS[s], edgecolor=BG, linewidth=1.2)
        if counts[s] / n > 0.06:
            t = ax.text(left + counts[s] / 2, 0.5, f"{counts[s]}", ha="center", va="center",
                        fontsize=F_LABEL + 2, fontweight="bold", color=INK)
            _stroke(t, lw=2.5)
        left += counts[s]
    # Bracket over the locked-in part.
    locked = counts["pinned"] + counts["held"]
    lock_w = locked / n * (x1 - x0)
    top = y_bar + h_bar
    fig.add_artist(plt.Line2D([x0, x0, x0 + lock_w, x0 + lock_w], [top + 0.008 * k, top + 0.02 * k,
                              top + 0.02 * k, top + 0.008 * k], transform=fig.transFigure,
                              color=INK2, linewidth=1.2))
    fig.text(x0 + lock_w / 2, top + 0.026 * k, f"{locked} locked in: a new release of the package "
             "or of what holds it is the only way out", ha="center", va="bottom", fontsize=F_SMALL, color=INK2)
    # Legend row: every state with its count, in bar order.
    lx = x0
    for s in order:
        fig.add_artist(plt.Rectangle((lx, y_bar - 0.042 * k), 0.011, 0.02 * k, transform=fig.transFigure,
                                     color=_LIBDEPS_COLORS[s]))
        t = fig.text(lx + 0.015, y_bar - 0.032 * k, f"{counts[s]} {_LIBDEPS_SHORT[s]}", ha="left", va="center",
                     fontsize=F_SMALL, color=INK)
        lx += t.get_window_extent(fig.canvas.get_renderer()).width / (fig.get_figwidth() * fig.dpi) + 0.03


def slide_fanout_libdeps(cve, rows, info, software, output_filename, stamp=None):
    """The fan-out slides' second layer on its own: every package the
    vulnersosv graph lists as depending on an affected version, by what its
    current PyPI release does about it (``monthly.library_dependents_status``).

    Top, the whole set as one bar by state. Bottom left, the packages still
    locked in, grouped by the package whose pin holds them: a hub that pins the
    library itself (its dependents inherit the pin), a hub that has since
    shipped the fix while its dependents pin its older releases, or a package
    that pins it alone. Bottom right, when the locked-in packages last
    released: a pin only moves with a new release. Like the fan-out slide it
    describes the ecosystem and addresses no one."""
    if not rows:
        return
    by_name = {r["name"]: r for r in rows}
    n = len(rows)
    counts = collections.Counter(r["state"] for r in rows)
    locked = [r for r in rows if r["state"] in ("pinned", "held")]
    base = info["base"]
    fixes = [f"{b} {i['fixed']}" for b, i in sorted(base.items(), key=lambda kv: kv[0] != software) if i["fixed"]]
    fix_day = datetime.strptime(info["fix_day"], "%Y-%m-%d") if info.get("fix_day") else None
    fix_txt = fix_day.strftime("%b %-d, %Y") if fix_day else "no fixed release yet"

    def day(s):
        return datetime.strptime(s, "%Y-%m-%d").strftime("%b %-d, %Y") if s else "undated"

    print(f"Library dependents for {cve}: " + ", ".join(f"{counts[s]} {s}" for s in m.LIBDEPS_STATES if counts[s]))
    fig = _slide(
        f"{len(locked)} of {n} PyPI packages built on {software} still lock in an affected version",
        f"{cve}  ·  fixed in {' / '.join(fixes) or software} ({fix_txt})  ·  each package's current PyPI release"
        f"  ·  graph: Vulners vulnersosv, {day(info.get('snapshot'))[:-6]}",
        stamp=stamp,
    )

    # ── Top: the whole set, one bar ──────────────────────────────────────────
    x0, x1 = 0.07, 0.955
    _libdeps_state_bar(fig, x0, x1, 0.70, 0.065, counts)

    # ── Bottom left: what holds them ─────────────────────────────────────────
    groups = collections.Counter(r["root"] for r in locked)
    big = [(g, c) for g, c in groups.most_common() if c >= _LIBDEPS_MIN_GROUP]
    small = [(g, c) for g, c in groups.items() if c < _LIBDEPS_MIN_GROUP]
    bars = [{"label": g, "value": c, "hub": by_name.get(g)} for g, c in big]
    if small:
        alone = sum(c for _, c in small)
        ones = sum(1 for _, c in small if c == 1)
        bars.append({"label": "on their own", "value": alone, "hub": None,
                     "note": f"{ones} with no dependents in the graph"
                             + (f", {len(small) - ones} with one" if len(small) > ones
                                else "")})
    bars.sort(key=lambda b: -b["value"])
    bars = bars[::-1]
    fig.text(x0, 0.585, "What holds them: the package whose pin they inherit", ha="left", va="bottom",
             fontsize=F_LABEL + 1, fontweight="bold", color=INK)
    ax = fig.add_axes([0.205, 0.185, 0.355, 0.38])
    _style_axes(ax)
    ax.grid(False, axis="y")
    ax.grid(True, axis="x", color=GRID, linestyle="--", linewidth=0.8, alpha=0.7)
    ys = np.arange(len(bars))
    vals = [b["value"] for b in bars]
    colors = []
    for b in bars:
        hub = b["hub"]
        colors.append(m.C_GRAY if hub is None else _LIBDEPS_COLORS["held"] if hub["state"] != "pinned"
                      else _LIBDEPS_COLORS["pinned"])
    ax.barh(ys, vals, 0.68, color=colors, edgecolor=BG, linewidth=0.6, zorder=3)
    ax.set_yticks(ys)
    ax.set_yticklabels([b["label"] for b in bars], fontsize=F_SMALL + 1, fontweight="bold", color="#E0E0E0")
    ax.set_ylim(-0.6, len(bars) - 0.4)
    ax.set_xlim(0, max(vals) * 1.1)
    ax.tick_params(axis="x", labelsize=F_SMALL)
    ax.set_xlabel("packages locked in, the holding package included", fontsize=F_SMALL, color=INK2)
    for y, b in zip(ys, bars):
        hub = b["hub"]
        if hub is None:
            note = b.get("note", "")
        elif hub["state"] == "pinned":
            note = f"{hub['latest']} pins {hub['spec'].replace(' ', '')}, released {day(hub['uploaded'])}"
        else:
            note = f"fixed in {hub['latest']} ({day(hub['left_on'])}); these pin older releases"
        inside = b["value"] > 0.5 * max(vals)
        # The count always sits just past the bar's end; the note goes inside
        # a long bar and after the count on a short one.
        t = ax.annotate(f"{b['value']}", xy=(b["value"], y), xytext=(5, 0),
                        textcoords="offset points", ha="left", va="center",
                        fontsize=F_SMALL, fontweight="bold", color=INK, zorder=5)
        _stroke(t, lw=2.5)
        t = ax.annotate(note, xy=(0 if inside else b["value"], y),
                        xytext=(6 if inside else 5 + 7 * (len(str(b["value"])) + 2), 0),
                        textcoords="offset points", ha="left", va="center", fontsize=8.5, color=INK, zorder=5)
        _stroke(t, lw=2.5)

    # ── Bottom right: when they last released ────────────────────────────────
    def bucket(r):
        up = r["uploaded"] or ""
        if fix_day and up >= info["fix_day"]:
            return "since fix"
        return up[:4]
    years = sorted({bucket(r)[:4] for r in locked if bucket(r) != "since fix" and bucket(r)})
    cats = years + (["since fix"] if any(bucket(r) == "since fix" for r in locked) else [])
    rx0 = 0.70
    fig.text(rx0 - 0.04, 0.585, "Their current release came out in", ha="left", va="bottom",
             fontsize=F_LABEL + 1, fontweight="bold", color=INK)
    ax = fig.add_axes([rx0, 0.225, 0.255, 0.34])
    _style_axes(ax)
    ax.grid(False, axis="x")
    xs = np.arange(len(cats))
    bottom = np.zeros(len(cats))
    for s in ("pinned", "held"):
        v = np.array([sum(1 for r in locked if r["state"] == s and bucket(r) == c) for c in cats])
        ax.bar(xs, v, 0.72, bottom=bottom, color=_LIBDEPS_COLORS[s], edgecolor=BG, linewidth=0.6, zorder=3)
        bottom += v
    for x, tot in zip(xs, bottom):
        ax.text(x, tot, f"{int(tot)}", ha="center", va="bottom", fontsize=F_SMALL, fontweight="bold", color=INK)
    ax.set_xticks(xs)
    labels = [c if c != "since fix" else f"since\n{fix_day.strftime('%b %-d')}" for c in cats]
    ax.set_xticklabels([("’" + c[2:]) if len(c) == 4 and c.isdigit() and len(cats) > 6 else c for c in labels],
                       fontsize=F_SMALL)
    ax.set_ylim(0, bottom.max() * 1.15)
    ax.tick_params(axis="y", labelsize=F_SMALL)
    old = sum(1 for r in locked if (r["uploaded"] or "9999")[:4] < (fix_day.strftime("%Y") if fix_day else "0000"))
    after = sum(1 for r in locked if bucket(r) == "since fix")
    txt = f"{old} of {len(locked)} last released before {fix_day.year}" if fix_day else ""
    if after:
        txt += f"; {after} released since the fix and still lock it in"
    fig.text(rx0 - 0.04, 0.135, textwrap.fill(txt + ".", 56), ha="left", va="top", fontsize=F_SMALL,
             color=INK2, linespacing=1.3)

    fig.text(x0, 0.085, textwrap.fill(
        "Requirements as each package's current PyPI release states them: \"admit a fixed build\" means a fresh "
        "resolve picks one, while installs locked or built earlier keep the old version. Exposure the "
        "metadata declares, not confirmed use.", 92),
        ha="left", va="top", fontsize=F_SMALL - 0.5, color=INK3, style="italic", linespacing=1.3)
    _save(fig, output_filename, "library dependents")

    if m._WRITE_CSV:
        path = output_filename.replace("_slide.png", ".csv")
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["package", "current_release", "released", "state", "requirement", "held_via", "root",
                        "left_range_on"])
            for r in sorted(rows, key=lambda r: (list(m.LIBDEPS_STATES).index(r["state"]), r["root"] or "", r["name"])):
                w.writerow([r["name"], r["latest"], r["uploaded"], r["state"], r["spec"], r["via"] or "",
                            r["root"] or "", r["left_on"] or ""])
        m.saved_files_log.append(f"Saved library dependents CSV to {os.path.abspath(path)}")


def slide_fanout_downstream_extra(records):
    """The fan-out slide again for each of ``FANOUT_EXTRA_CVES``, one file per CVE.

    Nothing here is bound to the archive's anchor day: ``audit/cve`` and the CVE
    document are asked live (``max_age_h=0``, the day's cache only as the
    fallback), the record is rebuilt from the live document, and the footer
    dates the slide by those fetches instead of "Data through"."""
    import concurrent.futures
    for record in records:
        if not record:
            continue
        cve = record["id"]
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            f_audit = ex.submit(m.fetch_audit_cve, cve, 0)
            f_doc = ex.submit(m.fetch_cve_document, cve, 0)
            f_osv = ex.submit(m.fetch_vulnersosv, cve, 0)
            audit = f_audit.result()
            doc = f_doc.result()
            osv = f_osv.result()
        if doc:
            record = m.fanout_record(doc)
        nvd = m.fanout_cpe_mismatch(audit, m.nvd_cpe_matches(doc))
        lib_rows, lib_totals = m.library_dependents(osv)
        if lib_rows:
            print(f"Library layer for {cve}: {lib_totals['dependents']:,} dependent packages on "
                  f"{lib_totals['libraries']} affected libraries (snapshot {lib_totals['snapshot']})")
        else:
            # None for a registry vulnersosv does not cover (Composer, OS packages), or a
            # CVE newer than its dependency snapshot.
            print(f"Library layer for {cve}: " + ("no vulnersosv records" if osv is not None
                                                   else "vulnersosv search unavailable"))
        times = [t for t in (m.cache_fetched_at(m.AUDIT_CACHE_BASENAME, cve) if audit else None,
                             m.cache_fetched_at(m.SEARCH_ID_CACHE_BASENAME, cve) if doc else None,
                             m.cache_fetched_at(m.VULNERSOSV_CACHE_BASENAME, cve) if lib_rows else None) if t]
        # The second layer read against PyPI: the fan-out slide's panel draws its
        # state bar, and it gets a slide of its own (both skipped for the
        # registries PyPI metadata does not cover).
        dep_rows, dep_info = m.library_dependents_status(osv) if lib_rows else ([], None)
        tz = f" {time.strftime('%Z')}" if time.strftime("%Z") else ""
        stamp = f"Vulners API as of {min(times).strftime('%b %-d, %Y %H:%M')}{tz}" if times else None
        dep_stamp = None
        if dep_rows:
            dep_stamp = (f"Vulners API and PyPI as of "
                         f"{min(t for t in (dep_info['fetched'], *times) if t).strftime('%b %-d, %Y %H:%M')}{tz}")
        slide_fanout_downstream(record, output_filename=(
            f"cve_monthly_stats_comparison_fanout_downstream_{cve.lower()}_slide.png"),
            nvd=nvd if nvd and nvd["matched"] else None, stamp=dep_stamp or stamp,
            libdeps=(lib_rows, lib_totals, dep_rows or None) if lib_rows else None,
            audit=audit)
        if dep_rows:
            slide_fanout_libdeps(cve, dep_rows, dep_info, lib_rows[0]["name"], output_filename=(
                f"cve_monthly_stats_comparison_fanout_libdeps_{cve.lower()}_slide.png"), stamp=dep_stamp)


def slide_fanout_status(record=None, output_filename=SLIDE_FILES["fanout_status"]):
    """One CVE, and which of the releases its vendors list as affected have
    shipped the fix: one bar per vendor, fixed releases in green and the ones
    still waiting in red, each named under its bar.

    The companion of the fan-out slide in the same frame. The table is the
    hand-assembled ``m.FIXSTATUS_RELEASES`` snapshot (dated on the slide), not
    live data: ``audit/cve`` lists fixed packages and says nothing of releases
    still open. Like the fan-out slide it describes the ecosystem, never the
    viewer — nothing on it is an instruction."""
    cve = m.FIXSTATUS_CVE
    vendors = {}
    for vendor, release, state, detail in m.FIXSTATUS_RELEASES:
        v = vendors.setdefault(vendor, {"fixed": [], "vulnerable": []})
        v[state].append((release, detail))
    rows = sorted(vendors.items(), key=lambda kv: (-len(kv[1]["vulnerable"]), -len(kv[1]["fixed"]), kv[0]))
    n_fixed = sum(len(v["fixed"]) for _, v in rows)
    n_open = sum(len(v["vulnerable"]) for _, v in rows)
    n_all = n_fixed + n_open
    checked = datetime.strptime(m.FIXSTATUS_CHECKED, "%Y-%m-%d")
    events = [(datetime.strptime(d, "%Y-%m-%d"), what) for d, what in m.FIXSTATUS_EVENTS]
    upstream = next((d for d, what in events if what == "fixed upstream"), None)
    days_up = (checked - upstream).days if upstream else None
    print(f"Fix status for {cve} ({m.FIXSTATUS_CHECKED}): {n_fixed} of {n_all} affected releases fixed, "
          f"{n_open} still vulnerable, across {len(rows)} vendors")

    timeline = "  ·  ".join(f"{what} {d.strftime('%b %-d')}" for d, what in events)
    fig = _slide(
        f"{days_up} days after the upstream fix, {n_fixed} of {n_all} affected releases have it"
        if days_up is not None else f"{n_fixed} of {n_all} affected releases have the fix",
        f"{cve}  ·  Linux kernel af_unix GC use-after-free  ·  {timeline}  ·  "
        f"vendor trackers as of {checked.strftime('%b %-d, %Y')}",
    )
    ax = fig.add_axes([0.175, 0.115, 0.56, CONTENT_TOP - 0.115])
    _style_axes(ax)
    ax.grid(False, axis="y")
    ax.grid(True, axis="x", color=GRID, linestyle="--", linewidth=0.8, alpha=0.7)

    rows = rows[::-1]                                   # most still open at the top
    ys = np.arange(len(rows))
    fixed = np.array([len(v["fixed"]) for _, v in rows])
    open_ = np.array([len(v["vulnerable"]) for _, v in rows])
    h = 0.46
    ax.barh(ys + 0.14, fixed, h, color=m.C_GREEN, alpha=0.95, edgecolor=BG, linewidth=0.6, zorder=3,
            label="fix published")
    ax.barh(ys + 0.14, open_, h, left=fixed, color=m.C_RED, alpha=0.95, edgecolor=BG, linewidth=0.6, zorder=3,
            label="affected, no fix published")
    ax.set_yticks(ys + 0.14)
    ax.set_yticklabels([vendor for vendor, _ in rows], fontsize=F_LABEL, fontweight="bold", color="#E0E0E0")
    ax.tick_params(axis="y", pad=8)
    x_max = max(fixed + open_)
    ax.set_xlim(0, x_max + 0.4)
    ax.set_ylim(-0.6, len(rows) - 0.35)
    ax.xaxis.set_major_locator(plt.MultipleLocator(1))
    ax.set_xlabel("affected releases, as each vendor's tracker lists them", fontsize=F_TICK, color=INK2)

    def names(items):
        return ", ".join(f"{r} ({d})" if d else r for r, d in items)

    for y, (vendor, v), f, o in zip(ys, rows, fixed, open_):
        ax.annotate(f"{f}/{f + o}", xy=(f + o, y + 0.14), xytext=(6, 0), textcoords="offset points",
                    ha="left", va="center", fontsize=F_SMALL, fontweight="bold", color=INK, zorder=5)
        parts = []
        if v["fixed"]:
            parts.append(("fixed: " + names(v["fixed"]), m.C_GREEN))
        if v["vulnerable"]:
            # SUSE's eight products are one short list; say it once.
            items = v["vulnerable"]
            txt = names(items) if len(items) <= 4 else ", ".join(r for r, _ in items)
            parts.append(("open: " + txt, "#FF8A95"))
        x_px = 0
        renderer = fig.canvas.get_renderer()
        for txt, color in parts:
            t = ax.annotate(textwrap.shorten(txt, 125, placeholder="…"), xy=(0, y - 0.25),
                            xytext=(x_px, 0), textcoords="offset points",
                            ha="left", va="center", fontsize=8.5, color=color, zorder=5)
            x_px += t.get_window_extent(renderer=renderer).width * 72 / fig.dpi + 14
    ax.legend(loc="lower right", facecolor="#262626", edgecolor="#444444", fontsize=F_SMALL, framealpha=0.95)

    # Right margin: the ladder again, ending in the split.
    rungs = [("1", "upstream fix"), (f"{len(rows)}", "vendors listing it"),
             (f"{n_all}", "affected releases"), (f"{n_fixed}", "fixed"), (f"{n_open}", "still vulnerable")]
    x_rule, x_txt = 0.772, 0.787
    y_top, step = 0.775, 0.092
    y_last = y_top - step * (len(rungs) - 1)
    fig.add_artist(plt.Line2D([x_rule, x_rule], [y_last - 0.012, y_top + 0.012], transform=fig.transFigure,
                              color=INK3, linewidth=1.4, solid_capstyle="round", zorder=1))
    for i, (count, what) in enumerate(rungs):
        y = y_top - step * i
        color = {3: m.C_GREEN, 4: m.C_RED}.get(i, INK3)
        fig.add_artist(plt.Line2D([x_rule], [y], transform=fig.transFigure, marker="o",
                                  markersize=9 if i >= 3 else 6, color=color, zorder=2))
        fig.text(x_txt, y + 0.004, count, ha="left", va="bottom", fontsize=19 if i >= 3 else 16,
                 fontweight="bold", color=INK)
        fig.text(x_txt, y - 0.006, what, ha="left", va="top", fontsize=F_LABEL, color=INK2)
    y_note = y_last - 0.075
    fig.text(x_txt, y_note, textwrap.fill(
        f"Upstream stable has no fix yet for {' or '.join(m.FIXSTATUS_UPSTREAM_OPEN)}; "
        f"fixed in {', '.join(m.FIXSTATUS_UPSTREAM_FIXED)}.", 38),
        ha="left", va="top", fontsize=F_SMALL, color=INK, style="italic", linespacing=1.35)
    fig.text(x_txt, y_note - 0.1, textwrap.fill(f"Not affected: {m.FIXSTATUS_NOT_AFFECTED}.", 38),
             ha="left", va="top", fontsize=F_SMALL - 0.5, color=INK2, linespacing=1.35)
    fig.text(0.075, FOOT_Y, "Status: Debian, Ubuntu, Red Hat, SUSE, Microsoft (Azure Linux) and BellSoft "
             "security trackers, via Vulners and OSV", ha="left", va="bottom", fontsize=F_FOOT, color=INK3,
             style="italic")
    _save(fig, output_filename, "fix status")


def _fixstatus_default_spec():
    """``m.FIXSTATUS_*`` as the spec ``slide_fanout_status_timeline`` draws."""
    return dict(
        cve=m.FIXSTATUS_CVE,
        what="Linux kernel af_unix GC use-after-free",
        checked=m.FIXSTATUS_CHECKED,
        events=m.FIXSTATUS_EVENTS,
        releases=m.FIXSTATUS_RELEASES,
        fixed_on=m.FIXSTATUS_FIXED_ON,
        fix_labels={},
        open_names={"SUSE": ["SLES / SAP / HA 16.0 & 16.1", "SL Micro 6.2", "Leap 16.0"]},
        note=f"No upstream stable fix yet for {' or '.join(m.FIXSTATUS_UPSTREAM_OPEN)}.",
        sources="Status: vendor security trackers via Vulners and OSV · fix dates: Debian package "
                "tracker, Alpaquita APKINDEX build times",
    )


def slide_fanout_status_timeline(record=None, output_filename=SLIDE_FILES["fanout_status_timeline"], spec=None):
    """The fix-status slide on a calendar: from the upstream fix (0 releases
    fixed, every affected release vulnerable) to the snapshot day, the fixed
    count steps up on the day each release got its fix
    (``m.FIXSTATUS_FIXED_ON``) and the vulnerable count steps down with it;
    whatever is still open is named at the snapshot day.

    The affected set is the one the trackers list on FIXSTATUS_CHECKED, applied
    back to the upstream fix — vendors listed it later — and the slide says so.

    ``spec`` (an ``m.FIXSTATUS_EXTRA`` entry) draws another CVE the same way;
    without it the slide is FIXSTATUS_CVE's. Releases one vendor fixed on one
    day share a single label (``fix_labels`` shortens it)."""
    spec = spec or _fixstatus_default_spec()
    cve = spec["cve"]
    checked = datetime.strptime(spec["checked"], "%Y-%m-%d")
    events = [(datetime.strptime(d, "%Y-%m-%d"), what) for d, what in spec["events"]]
    start = next((d for d, what in events if what == "fixed upstream"), events[0][0])
    releases = spec["releases"]
    fixes = sorted((datetime.strptime(spec["fixed_on"][(v, r)], "%Y-%m-%d"), v, r)
                   for v, r, state, _ in releases if state == "fixed")
    open_rel = [(v, r) for v, r, state, _ in releases if state != "fixed"]
    n_all = len(releases)
    n_fixed, n_open = len(fixes), len(open_rel)
    days = (checked - start).days
    first_fix = (fixes[0][0] - start).days if fixes else None
    print(f"Fix timeline for {cve}: first release fixed after {first_fix} days; "
          f"{n_fixed} fixed / {n_open} vulnerable after {days} days")

    headline = f"{days} days after the upstream fix: {n_fixed} releases fixed, {n_open} still vulnerable"
    scope = (f"affected releases as vendor trackers list them on {checked.strftime('%b %-d, %Y')}, "
             f"counted from the upstream fix on {start.strftime('%b %-d')}")
    content_top = CONTENT_TOP
    if spec.get("cve_in_title"):
        # CVE and bug on the title's first line, the finding on its second;
        # the subtitle keeps only the scope, under the title's real bottom.
        fig = _slide(f"{cve}  ·  {spec['what']}\n{headline}")
        title = fig.texts[0]
        title.set_linespacing(1.25)
        fig_h = fig.get_figheight() * fig.dpi
        bottom = title.get_window_extent(fig.canvas.get_renderer()).y0 / fig_h
        sub = fig.text(TEXT_LEFT, bottom - 0.018, scope, ha="left", va="top", fontsize=F_SUB, color=INK2,
                       style="italic")
        _fit_text(fig, sub, min_size=10.5)
        content_top = sub.get_window_extent(fig.canvas.get_renderer()).y0 / fig_h - 0.075
    else:
        fig = _slide(headline, f"{cve}  ·  {spec['what']}  ·  {scope}")
    ax = fig.add_axes([0.075, 0.13, 0.66, content_top - 0.13])
    _style_axes(ax)

    # Step series: one point at the start, one per fix day, one at the snapshot.
    xs, fixed_y = [start], [0]
    for i, (d, _, _) in enumerate(fixes, 1):
        xs.append(d)
        fixed_y.append(i)
    xs.append(checked)
    fixed_y.append(n_fixed)
    vuln_y = [n_all - f for f in fixed_y]
    ax.step(xs, vuln_y, where="post", color=m.C_RED, linewidth=3, zorder=4, label="vulnerable releases")
    ax.step(xs, fixed_y, where="post", color=m.C_GREEN, linewidth=3, zorder=4, label="fixed releases")
    ax.fill_between(xs, vuln_y, step="post", color=m.C_RED, alpha=0.10, zorder=2)
    ax.fill_between(xs, fixed_y, step="post", color=m.C_GREEN, alpha=0.12, zorder=2)

    # The start: CVE fixed upstream, nothing shipped.
    ax.plot([start, start], [0, n_all], "o", color=INK, markersize=7, zorder=5)
    # Each fix on its day, named — one label per vendor and day, at the top of
    # that day's step; stacked labels climb so same-week fixes stay apart.
    groups = []
    for i, (d, v, r) in enumerate(fixes, 1):
        if groups and groups[-1][0] == d and groups[-1][1] == v:
            groups[-1][2].append(r)
            groups[-1][3] = i
        else:
            groups.append([d, v, [r], i])
    label_y = 0
    for k, (d, v, rels, i) in enumerate(groups, 1):
        ax.plot(d, i, "o", color=m.C_GREEN, markersize=8, markeredgecolor=BG, zorder=6)
        vendor = "Alpaquita" if v.startswith("BellSoft") else v
        names = spec["fix_labels"].get((v, d.strftime("%Y-%m-%d"))) or ", ".join(rels)
        if names.startswith(vendor):
            vendor = ""
        text = f"{vendor} {names}".strip() + f"  ·  {d.strftime('%b %-d')}"
        style = dict(ha="right", va="bottom", fontsize=F_SMALL, color=m.C_GREEN, fontweight="bold", zorder=6,
                     arrowprops=dict(arrowstyle="-", color=m.C_GREEN, lw=0.8, alpha=0.7))
        if "label_gap" in spec:
            # Many fixes: each label just above-left of its own point, at
            # least ``label_gap`` above the previous one (``label_at`` pins a
            # label at (day, y) where that would cross the red line).
            pinned = spec.get("label_at", {}).get((v, d.strftime("%Y-%m-%d")))
            if pinned:
                xy_text = (datetime.strptime(pinned[0], "%Y-%m-%d") + timedelta(hours=12), pinned[1])
            else:
                label_y = max(i + 0.9, label_y + spec["label_gap"]) if k > 1 else i + 0.9
                xy_text = (d - timedelta(hours=12), label_y)
            style["arrowprops"]["relpos"] = (1, 0)     # leader from the label's bottom-right corner
            t = ax.annotate(text, xy=(d, i), xytext=xy_text, textcoords="data", **style)
        else:
            t = ax.annotate(text, xy=(d, i), xytext=(-10, 16 + 16 * (k - 1) if k > 1 else 14),
                            textcoords="offset points", **style)
        _stroke(t, lw=3)
    # The snapshot day: every open release sits here.
    ax.plot(checked, n_open, "o", color=m.C_RED, markersize=10, markeredgecolor=BG, zorder=6)
    ax.plot(checked, n_fixed, "o", color=m.C_GREEN, markersize=10, markeredgecolor=BG, zorder=6)
    ax.annotate(f"{n_open}", xy=(checked, n_open), xytext=(9, 0), textcoords="offset points",
                ha="left", va="center", fontsize=17, fontweight="bold", color=m.C_RED)
    ax.annotate(f"{n_fixed}", xy=(checked, n_fixed), xytext=(9, 0), textcoords="offset points",
                ha="left", va="center", fontsize=17, fontweight="bold", color=m.C_GREEN)

    # Dated events other than the start as labelled rules.
    for d, what in events:
        if d == start:
            continue
        ax.plot([d, d], [0, n_all + 0.9], color=INK3, linestyle=(0, (5, 4)), linewidth=1.1, zorder=1)
        ax.text(d, n_all + 1.1, f"{what}\n{d.strftime('%b %-d')}", ha="center", va="bottom",
                fontsize=F_SMALL, color=INK2, linespacing=1.2)
    ax.text(start, n_all + 1.1, f"fixed upstream\n{start.strftime('%b %-d')}", ha="left", va="bottom",
            fontsize=F_SMALL, color=INK, fontweight="bold", linespacing=1.2)

    ax.set_xlim(start - timedelta(days=1.5), checked + timedelta(days=3.5))
    ax.set_ylim(0, n_all + 3.2)
    ax.yaxis.set_major_locator(plt.MultipleLocator(5))
    ax.xaxis.set_major_locator(mdates.WeekdayLocator(byweekday=mdates.MO))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %-d"))
    ax.tick_params(axis="x", labelsize=F_TICK - 1)
    ax.set_ylabel("affected releases", fontsize=F_TICK, color=INK2)
    ax.legend(loc="center left", facecolor="#262626", edgecolor="#444444", fontsize=F_SMALL, framealpha=0.95)

    # Right margin: what is still open on the snapshot day, by vendor.
    by_vendor = {}
    for v, r in open_rel:
        by_vendor.setdefault(v, []).append(r)
    x_txt = 0.772
    y = 0.79
    fig.text(x_txt, y, f"Still vulnerable on {checked.strftime('%b %-d')}", ha="left", va="top",
             fontsize=F_LABEL + 1, fontweight="bold", color=m.C_RED)
    y -= 0.05
    for v, rels in sorted(by_vendor.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        rels = spec["open_names"].get(v, rels)
        body = textwrap.fill(", ".join(rels), 34)
        fig.text(x_txt, y, f"{v} ({len(by_vendor[v])})", ha="left", va="top", fontsize=F_SMALL + 0.5,
                 fontweight="bold", color=INK)
        fig.text(x_txt, y - 0.027, body, ha="left", va="top", fontsize=F_SMALL - 0.5, color=INK2, linespacing=1.3)
        y -= 0.027 + 0.026 * (body.count("\n") + 1) + 0.022
    fig.text(x_txt, y - 0.01, textwrap.fill(spec["note"], 38),
             ha="left", va="top", fontsize=F_SMALL - 0.5, color=INK, style="italic", linespacing=1.3)
    if "sources_wrap" in spec:
        fig.text(0.075, FOOT_Y, textwrap.fill(spec["sources"], spec["sources_wrap"]), ha="left",
                 va="bottom", fontsize=F_FOOT, color=INK3, style="italic", linespacing=1.3)
    else:
        fig.text(0.075, FOOT_Y, spec["sources"], ha="left", va="bottom", fontsize=F_FOOT, color=INK3,
                 style="italic")
    _save(fig, output_filename, "fix status timeline")


def slide_fanout_status_timeline_extra(record=None):
    """``slide_fanout_status_timeline`` for each ``m.FIXSTATUS_EXTRA`` CVE,
    one file each (``…_fanout_status_timeline_<cve-id lower>_slide.png``)."""
    base = SLIDE_FILES["fanout_status_timeline"].replace("_slide.png", "")
    for spec in m.FIXSTATUS_EXTRA:
        slide_fanout_status_timeline(output_filename=f"{base}_{spec['cve'].lower()}_slide.png", spec=spec)


# ── 12. Exploitation signals vs publication volume ──────────────────────────

def _exploitation_xaxis(ax, d, with_partial=False):
    if with_partial and d["partial"]:
        pm = d["partial"]["month"]
        # Through the running month's last day, so no tick for the month after it.
        x_end = datetime(pm.year, pm.month, 1) + timedelta(days=32)
        x_end = x_end.replace(day=1) - timedelta(days=1)
    else:
        x_end = datetime(d["last"].year, d["last"].month, 1) + timedelta(days=31)
    ax.set_xlim(datetime(d["months"][0].year, d["months"][0].month, 1), x_end)
    # Months are plotted on their 15th, so the ticks (and gridlines) go there too.
    ax.xaxis.set_major_locator(mdates.MonthLocator(bymonth=(1, 4, 7, 10), bymonthday=15))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %Y"))
    ax.tick_params(axis="x", labelsize=F_TICK - 1)


# The words that name the exploitation series, so one drawing serves KEV and
# Vulners' wildExploited flag alike.
_KEV_LABELS = {
    "title": "CISA KEV additions",          # the title, while it fits
    "title_short": "KEV additions",         # the title, once the corridor broke
    "sub": "KEV additions",                 # the subtitle's series figure
    "unit": "KEV additions",                # the corridor's band label
    "axis": "CISA KEV additions per month",
    "end": "CISA KEV additions",            # the right-margin label
    "note": "KEV",                          # the running month's note
    "basis": "",                            # appended to the subtitle
    "margin": "",                           # small print under the right-margin labels
}
_WILD_LABELS = {
    "title": "Vulners wildExploited",
    "title_short": "wildExploited",
    "sub": "CVEs first flagged exploited",
    "unit": "CVEs first flagged",
    "axis": "CVEs first flagged exploited per month",
    "end": "First flagged exploited",
    "note": "flagged",
    # The corridor's floor sits near the axis here, so the note under it
    # would run into the tick labels.
    "basis": "  ·  dated by earliest firstSeen",
    # Its line hugs the corridor floor and its newest month is an outlier, so
    # the corridor label and the running-month note are placed clear of both
    # lines rather than at the KEV slide's fixed spots.
    "avoid_lines": True,
}


def slide_exploitation_vs_volume(stats, anchor_date, anchor_month_complete=False,
                                 output_filename=SLIDE_FILES["exploitation_vs_volume"]):
    """CVE publications per month on the left axis; CISA KEV additions on a
    right-hand raw axis with their whole range shaded as a corridor. The right
    axis is scaled so both series meet at the first month — the two lines start
    together, and then one climbs while the band just sits there."""
    d = m._prep_exploitation(stats, anchor_date, anchor_month_complete)
    if d is None:
        return
    _draw_exploitation_vs_volume(d, output_filename, _KEV_LABELS, "exploitation vs volume")


def slide_exploitation_wild(stats, anchor_date, anchor_month_complete=False, wild_first_seen=None,
                            wild_sources=None, output_filename=SLIDE_FILES["exploitation_wild"]):
    """The exploitation-vs-volume slide with every CVE Vulners flags
    ``wildExploited`` in place of CISA KEV. A CVE is dated by the earliest
    ``firstSeen`` across its ``wildExploitedSources`` — the day the first source
    reported it exploited, the flag's analogue of KEV's ``dateAdded``."""
    exploited = m.wild_exploited_by_month(wild_first_seen, anchor_date)
    d = m._prep_exploitation(stats, anchor_date, anchor_month_complete, exploited=exploited)
    if d is None:
        return
    names = {"vulncheck_kev": "VulnCheck KEV", "cisa_kev": "CISA KEV", "attackerkb": "AttackerKB",
             "circl": "CIRCL", "cisa": "CISA advisories", "chrome": "Chrome releases"}
    top = [names.get(t, t) for t, _ in collections.Counter(wild_sources or {}).most_common()]
    labels = dict(_WILD_LABELS, margin=(
        "Each CVE flagged wildExploited,\ndated by the earliest firstSeen\namong its sources:\n"
        + textwrap.fill(", ".join(top), 30) if top else ""
    ))
    _draw_exploitation_vs_volume(d, output_filename, labels, "exploitation (wildExploited) vs volume")
    print(f"wildExploited first seen per month, {d['first_lbl']} → {d['last_lbl']}: "
          f"{d['kev'][0]} → {d['kev'][-1]}, range {min(d['kev'])}–{max(d['kev'])}, "
          f"average {sum(d['kev']) / len(d['kev']):.0f}"
          + (f"; {d['partial']['lbl']}: {d['partial']['kev']}" if d["partial"] else ""))


def _pct(multiple):
    """A yearly growth multiple as a signed percentage: 1.19 -> "+19%"."""
    return f"{(multiple - 1) * 100:+.0f}%"


def slide_exploitation_trends(stats, anchor_date, anchor_month_complete=False, wild_cve_first_seen=None,
                              output_filename=SLIDE_FILES["exploitation_trends"], months_back=None):
    """Publications, wildExploited (which includes every KEV CVE) and CISA KEV,
    one panel each on a shared time axis, real monthly counts on log axes that
    all span the same ratio: a doubling is the same height in every panel, so
    the slopes compare directly without the lines tangling. The two exploited
    panels carry a robust growth trend (``monthly.robust_log_trend``) and its
    ±2σ band; months outside the band are ringed and labelled. ``months_back``
    overrides the window (default ``monthly.EXPLOIT_TRENDS_MONTHS``)."""
    p = m._prep_exploitation_trends(stats, anchor_date, anchor_month_complete, wild_cve_first_seen,
                                    months_back or m.EXPLOIT_TRENDS_MONTHS)
    if p is None:
        return
    x, pubs, wild, kev = p["x"], p["pubs"], p["wild"], p["kev"]
    if not all(s_["trend"] for s_ in (pubs, wild, kev)):
        return
    p_pct, w_pct, k_pct = (_pct(s_["trend"]["annual"]) for s_ in (pubs, wild, kev))
    above_notes = [
        f"{lbl} above band since {s_['above_since'].strftime('%b %Y')}"
        for lbl, s_ in (("publications", pubs), ("KEV", kev), ("exploited", wild))
        if s_.get("above_since")
    ]
    fig = _slide(
        f"Trend a year: CVE publications {p_pct}, CISA KEV {k_pct}, exploited {w_pct}",
        f"{p['first_lbl']} → {p['last_lbl']}, complete months"
        + (f" + {p['partial']['lbl']} so far (hollow, not fitted)" if p["partial"] else "")
        + (f"  ·  {'; '.join(above_notes)}" if above_notes else "")
        + "  ·  log axes, same ratio in every panel  ·  dashed: robust trend (Theil–Sen on log counts), "
        f"shaded ±2σ, ringed: outside it  ·  exploited = wildExploited ∪ KEV",
    )
    part = p["partial"]
    # Each series is dated by its own event, never by the CVE's publication:
    # KEV by dateAdded, the flag by its first source's firstSeen.
    panels = [
        ("CVE publications", pubs, m.C_RED, p_pct, "by publication date"),
        ("CISA KEV additions", kev, m.C_BLUE, k_pct, "by date added to KEV"),
        ("Exploited (wildExploited)", wild, m.C_YELLOW, w_pct, "by first seen exploited (KEV: date added)"),
    ]

    limits = m._trend_panel_ylim([srs for _, srs, _c, _p, _b in panels], with_partial=True)
    top, bottom, gap = CONTENT_TOP, AXES_BOTTOM, 0.022
    h = (top - bottom - 2 * gap) / 3
    last = p["last_lbl"]
    axes = []
    for k, (name, srs, color, pct, basis) in enumerate(panels):
        ax = fig.add_axes([0.085, top - (k + 1) * h - k * gap, 0.665, h], sharex=axes[0] if axes else None)
        axes.append(ax)
        _style_axes(ax)
        if k == 0:
            # The shared x axis is final before any outlier label is placed:
            # placement measures the labels against it.
            _exploitation_xaxis(ax, p, with_partial=True)
            # Thirty-odd months: full "Jan 2024" ticks run into each other.
            ax.xaxis.set_major_formatter(mdates.DateFormatter("%b '%y"))
        ax.set_yscale("log")
        ax.set_ylim(*limits[k])
        ax.yaxis.set_major_locator(matplotlib.ticker.LogLocator(base=10, subs=(1, 2, 5)))
        ax.yaxis.set_minor_locator(matplotlib.ticker.NullLocator())
        ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:,.0f}"))
        ax.tick_params(axis="y", labelsize=F_SMALL)

        if srs["trend"]:
            t = srs["trend"]
            ax.fill_between(x, t["lo"], t["hi"], color=color, alpha=0.13, linewidth=0, zorder=1)
            ax.plot(x, t["fit"], color=color, linewidth=1.8, linestyle=(0, (6, 4)), zorder=2)
        ax.plot(x, srs["values"], color=color, linewidth=2.0, marker="o", markersize=3.5, zorder=3)

        tail = []
        if part and srs["partial"]:
            # The running month as a dashed tail to a hollow marker, as on the
            # web chart; kept out of the trend, its count in the margin label.
            ax.plot([x[-1], part["x"]], [srs["values"][-1], srs["partial"]], color=color, linewidth=2.0,
                    linestyle=(0, (4, 3)), marker="o", markersize=6, markevery=[1],
                    markerfacecolor=BG, markeredgewidth=1.6, zorder=3)
            tail = [(ax, [x[-1], part["x"]], [srs["values"][-1], srs["partial"]])]

        if srs["trend"]:
            m._label_trend_outliers(ax, p, srs, color, F_SMALL, lambda t: _stroke(t, 2.5), extra_lines=tail)

        sub = f"trend {pct} a year  ·  {srs['values'][-1]:,} in {last}"
        n_out = len(srs["trend"]["outliers"])
        sub2 = f"{n_out} month{'s' if n_out != 1 else ''} outside the band" if n_out else "no month outside the band"
        if part and srs["partial"]:
            sub2 += f"\n{part['lbl']} so far: {srs['partial']:,}"
        y_lab = srs["trend"]["fit"][-1]
        _end_labels(ax, [{"y": y_lab, "color": color, "main": name, "sub": f"{basis}\n{sub}\n{sub2}"}],
                    min_gap=0.3)
        if k < 2:
            ax.tick_params(axis="x", labelbottom=False)
        else:
            ax.tick_params(axis="x", labelsize=F_TICK - 1)
    axes[1].set_ylabel("per month (log scale)", fontsize=F_TICK, color=INK2)
    _save(fig, output_filename, "exploitation trends")
    for name, srs in (("wildExploited", wild), ("CISA KEV", kev)):
        t = srs["trend"]
        print(f"{name}: trend ×{t['annual']:.2f} a year, σ {t['sigma']:.2f}, outliers "
              + (", ".join(f"{p['months'][i].strftime('%b %Y')} ({srs['values'][i]})" for i in t["outliers"])
                 or "none"))


def slide_exploitation_trends_24m(stats, anchor_date, anchor_month_complete=False, wild_cve_first_seen=None):
    """The trends slide over the last ``monthly.EXPLOIT_TRENDS_MONTHS_SHORT``
    (24) months instead of 36: same panels, trends fitted on the shorter window."""
    slide_exploitation_trends(stats, anchor_date, anchor_month_complete, wild_cve_first_seen,
                              output_filename=SLIDE_FILES["exploitation_trends_24m"],
                              months_back=m.EXPLOIT_TRENDS_MONTHS_SHORT)


def slide_exploitation_trends_indexed(stats, anchor_date, anchor_month_complete=False, wild_cve_first_seen=None,
                                      output_filename=SLIDE_FILES["exploitation_trends_indexed"]):
    """The trends slide's three series from one start, the way the original
    exploitation slide lines its lines up: each month as a percentage of the
    series' own trend level in the first month (100%), on one log axis. Bold:
    the robust growth trends, straight lines whose slopes are the yearly rates;
    thin: the months themselves."""
    p = m._prep_exploitation_trends(stats, anchor_date, anchor_month_complete, wild_cve_first_seen)
    if p is None or not all(p[k]["trend"] for k, _, _ in m._TREND_SERIES):
        return
    x, pubs, part = p["x"], p["pubs"], p["partial"]
    rate = {k: _pct(p[k]["trend"]["annual"]) for k, _, _ in m._TREND_SERIES}
    since = pubs["above_since"]
    fig = _slide(
        f"From one start: publications {rate['pubs']} a year, CISA KEV {rate['kev']}, exploited {rate['wild']}",
        f"{p['first_lbl']} → {p['last_lbl']}, complete months"
        + (f" + {part['lbl']} so far (dashed, hollow, not fitted)" if part else "")
        + f"  ·  100% = each series' own trend level in "
        f"{p['first_lbl']}, log scale  ·  bold: growth trend fitted robustly (Theil–Sen on log counts), "
        f"thin: the months themselves"
        + (f"  ·  publications above their trend band since {since.strftime('%b %Y')}" if since else ""),
    )
    ax = fig.add_axes([0.085, AXES_BOTTOM, 0.665, CONTENT_TOP - AXES_BOTTOM])
    _style_axes(ax)
    allv = []
    for key, color, _ in m._TREND_SERIES:
        srs = p[key]
        allv += srs["pct"] + srs["trend_pct"]["fit"]
        ax.plot(x, srs["pct"], color=color, linewidth=1.3, marker="o", markersize=3, alpha=0.45, zorder=2)
        ax.plot(x, srs["trend_pct"]["fit"], color=color, linewidth=3.2, zorder=3)
        if part and srs["pct_partial"]:
            # The running month so far, as a dashed tail to a hollow marker.
            allv.append(srs["pct_partial"])
            ax.plot([x[-1], part["x"]], [srs["pct"][-1], srs["pct_partial"]], color=color, linewidth=1.5,
                    linestyle=(0, (4, 3)), alpha=0.8, marker="o", markersize=5.5, markevery=[1],
                    markerfacecolor=BG, markeredgewidth=1.5, zorder=4)
    ax.axhline(100, color=INK2, linewidth=1.0, linestyle=(0, (2, 3)), zorder=1)
    m._percent_axis(ax, allv)
    ax.set_ylabel(f"% of the {p['first_lbl']} trend level (log)", fontsize=F_TICK, color=INK2)
    _exploitation_xaxis(ax, p, with_partial=True)
    t = ax.annotate(f"{p['last_lbl']}: {pubs['pct'][-1]:.0f}%", xy=(x[-1], pubs["pct"][-1]), xytext=(-9, 3),
                    textcoords="offset points", ha="right", va="bottom", fontsize=F_SMALL, fontweight="bold",
                    color=m.C_RED, zorder=6)
    _stroke(t, 2.5)
    last = p["last_lbl"]
    names = {"pubs": "CVE publications", "wild": "Exploited (wildExploited)", "kev": "CISA KEV additions"}
    _end_labels(ax, [
        {"y": p[k]["trend_pct"]["fit"][-1], "color": color, "main": names[k],
         "sub": f"trend {rate[k]} a year → {p[k]['trend_pct']['fit'][-1]:.0f}%\n"
                f"{p[k]['values'][-1]:,} in {last} = {p[k]['pct'][-1]:.0f}%"
                + ((f"\n{part['lbl']} so far: {p[k]['partial']:,} = {p[k]['pct_partial']:.0f}%"
                    if p[k]["pct_partial"] else f"\n{part['lbl']} so far: 0 (off the log axis)") if part else "")}
        for k, color, _ in m._TREND_SERIES
    ], min_gap=0.13 if not part else 0.175)
    _save(fig, output_filename, "exploitation trends, indexed")


# Shared with the web charts; lives in monthly.
_place_clear = m._place_clear


def _draw_exploitation_vs_volume(d, output_filename, lb, what):
    x, pubs, kev = d["x"], d["pubs"], d["kev"]
    k_lo, k_hi = d["band"]
    ratio_p = pubs[-1] / pubs[0] if pubs[0] else float("nan")
    ratio_k = kev[-1] / kev[0] if kev[0] else float("nan")

    part = d["partial"]
    title_clause, band_lbl = m._exploitation_corridor_text(d, lb["unit"], name_outliers=False)
    broken = bool(d["outliers"]) or bool(part and not k_lo <= part["kev"] <= k_hi)
    fig = _slide(
        # "CISA" goes once anything has left the corridor: the longer clause
        # does not fit the title band otherwise (the axis still names it).
        f"CVE publications ×{ratio_p:.1f}, {lb['title_short'] if broken else lb['title']} "
        f"×{ratio_k:.1f} — {title_clause}",
        f"{d['first_lbl']} → {d['last_lbl']}  ·  publications {pubs[0]:,} → {pubs[-1]:,} a month (left axis)  ·  "
        f"{lb['sub']} {kev[0]} → {kev[-1]} a month, average {sum(kev) / len(kev):.0f} (right axis, scaled to meet "
        f"publications in {d['first_lbl']})"
        + (f"  ·  dashed: {part['lbl']}, an incomplete month, not in the figures above" if part else "")
        + lb["basis"],
    )
    ax = fig.add_axes([0.085, AXES_BOTTOM, 0.665, CONTENT_TOP - AXES_BOTTOM])
    _style_axes(ax)
    ax2 = ax.twinx()
    ax2.set_facecolor("none")
    for sp in ("top", "left", "bottom"):
        ax2.spines[sp].set_visible(False)
    ax2.spines["right"].set_color(m.C_YELLOW)
    ax2.tick_params(axis="y", colors=m.C_YELLOW, labelsize=F_TICK, length=0)

    p_top = max(pubs) * 1.12
    ax.set_ylim(0, p_top)
    # Right axis: the same height means the same multiple of the first month.
    ax2.set_ylim(0, p_top * kev[0] / pubs[0] if pubs[0] and kev[0] else max(kev) * 1.12)

    # The corridor first, so the lines sit on it.
    ax2.axhspan(k_lo, k_hi, color=m.C_YELLOW, alpha=0.12, zorder=1)
    for y in (k_lo, k_hi):
        ax2.axhline(y, color=m.C_YELLOW, linestyle=(0, (6, 4)), linewidth=1.0, alpha=0.6, zorder=1.5)
    t = ax2.text(x[-1], k_lo + 0.04 * (k_hi - k_lo), band_lbl,
                 ha="right", va="bottom", fontsize=F_SMALL, color=m.C_YELLOW, style="italic", zorder=5)
    _stroke(t, 2.5)
    band_txt = t

    ax.plot(x, pubs, color=m.C_RED, linewidth=3.2, marker="o", markersize=3.5, zorder=4)
    ax2.plot(x, kev, color=m.C_YELLOW, linewidth=2.2, marker="o", markersize=3.5, zorder=4)
    m._exploitation_outlier_notes(ax2, d, x, F_SMALL, m.C_YELLOW, lambda t: _stroke(t, 2.5))

    if part:
        # The running month: a dashed tail from the last complete month to the
        # count so far, hollow markers, and a note saying how many days it holds.
        dash = (0, (4, 3))
        ax.plot([x[-1], part["x"]], [pubs[-1], part["pub"]], color=m.C_RED, linewidth=3.2,
                linestyle=dash, marker="o", markersize=5, markevery=[1], markerfacecolor=BG,
                markeredgewidth=1.6, zorder=4)
        ax2.plot([x[-1], part["x"]], [kev[-1], part["kev"]], color=m.C_YELLOW, linewidth=2.2,
                 linestyle=dash, marker="o", markersize=5, markevery=[1], markerfacecolor=BG,
                 markeredgewidth=1.6, zorder=4)
        # The note sits under the corridor, beside the hollow KEV marker: the
        # only strip the steep dashed tails never cross.
        t = ax2.annotate(f"{part['lbl']} (incomplete)\n{part['pub']:,} CVEs · {part['kev']} {lb['note']}",
                         xy=(part["x"], k_lo), xytext=(4, -6), textcoords="offset points",
                         ha="right", va="top", fontsize=F_SMALL, color=INK2, style="italic",
                         linespacing=1.3, zorder=5)
        _stroke(t, 2.5)
        part_txt = t

    _exploitation_xaxis(ax, d, with_partial=True)
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{int(v):,}"))
    ax.set_ylabel("CVE publications per month", fontsize=F_TICK, color=INK2)
    ax2.set_ylabel(lb["axis"], fontsize=F_TICK, color=m.C_YELLOW, labelpad=10)

    # Labels beyond the right axis, each on its own scale.
    _end_labels(ax, [{"y": pubs[-1], "color": m.C_RED, "main": "CVE publications",
                      "sub": f"{pubs[0]:,} → {pubs[-1]:,} a month"}], dx=0.085)
    _end_labels(ax2, [{"y": kev[-1], "color": m.C_YELLOW, "main": lb["end"],
                       "sub": f"{kev[0]} → {kev[-1]} a month, avg {sum(kev) / len(kev):.0f}"}], dx=0.085)
    if lb.get("margin"):
        # Hung under the series' own end label, wherever that lands.
        ax2.annotate(lb["margin"], xy=(0.824, kev[-1]), xytext=(0, -30), textcoords="offset points",
                     xycoords=matplotlib.transforms.blended_transform_factory(fig.transFigure, ax2.transData),
                     ha="left", va="top", fontsize=F_SMALL, color=INK3, style="italic",
                     linespacing=1.3, annotation_clip=False)
    if lb.get("avoid_lines"):
        _place_exploitation_labels(ax, ax2, d, band_txt, part_txt if part else None, band_lbl)
    _save(fig, output_filename, what)


def _place_exploitation_labels(ax, ax2, d, band_txt, part_txt, band_lbl):
    """Keep the corridor label and the running month's note off both lines and
    off the outlier notes, wherever this month's data puts them.

    Used by the wildExploited slide, whose series sits low in its corridor and
    whose newest complete month is itself an outlier: the fixed spots the KEV
    slide uses (corridor label at its floor, running-month note beside the last
    marker) land on the line and on the outlier's label there.
    """
    x, pubs, kev = d["x"], d["pubs"], d["kev"]
    k_lo, k_hi = d["band"]
    part = d["partial"]
    to_ax2 = ax2.transData.inverted().transform
    from_ax = ax.transData.transform
    pubs_on_ax2 = [to_ax2(from_ax((mdates.date2num(xi), p)))[1] for xi, p in zip(x, pubs)]
    lines = [(ax2, list(x), list(kev)), (ax2, list(x), pubs_on_ax2)]
    if part:
        lines.append((ax2, [x[-1], part["x"]], [kev[-1], part["kev"]]))
        p_part = to_ax2(from_ax((mdates.date2num(part["x"]), part["pub"])))[1]
        lines.append((ax2, [x[-1], part["x"]], [pubs_on_ax2[-1], p_part]))
    # The outlier notes are fixed; treat each one's box as an obstacle too.
    renderer = ax2.figure.canvas.get_renderer()
    inv = ax2.transData.inverted()
    for t in ax2.texts:
        if t is band_txt or t is part_txt or "outside the band" not in t.get_text():
            continue
        bb = t.get_window_extent(renderer)
        (x0, y0), (x1, y1) = inv.transform([(bb.x0, bb.y0), (bb.x1, bb.y1)])
        xs = [mdates.num2date(v).replace(tzinfo=None) for v in (x0, x1, x1, x0, x0, x1)]
        lines.append((ax2, xs, [y0, y0, y1, y1, y0, y1]))

    # The running month's note: beside the hollow publications marker if the
    # gap between the two lines is wide enough, else on one line in the strip
    # under the corridor's floor, which neither line enters (a complete month
    # below the floor would be an outlier, and publications run far above it).
    if part_txt is not None:
        p_xy = (part["x"], p_part)
        one = part_txt.get_text().replace("\n", ": ", 1)
        _place_clear(part_txt, [
            (p_xy, (-12, 0), "right", "center", None),
            (p_xy, (-12, -14), "right", "top", None),
            (p_xy, (-12, 14), "right", "bottom", None),
            ((part["x"], k_lo), (4, -2), "right", "top", one),
        ], lines, inside=ax2)
        bb = part_txt.get_window_extent(renderer)
        (x0, y0), (x1, y1) = inv.transform([(bb.x0, bb.y0), (bb.x1, bb.y1)])
        xs = [mdates.num2date(v).replace(tzinfo=None) for v in (x0, x1, x1, x0, x0, x1)]
        lines.append((ax2, xs, [y0, y0, y1, y1, y0, y1]))

    # The corridor label: under the corridor's floor first — no complete month
    # can sit there without being an outlier, and the publications line runs
    # far above it — then anywhere inside the band, on one line or two.
    head, _, tail = band_lbl.partition(": ")
    two = f"{head}:\n{tail}" if tail else band_lbl
    pad = 0.04 * (k_hi - k_lo)
    lbl = ax2.annotate(band_lbl, xy=(x[-1], k_lo + pad), xytext=(0, 0), textcoords="offset points",
                       ha="right", va="bottom", fontsize=band_txt.get_fontsize(), color=m.C_YELLOW,
                       style="italic", linespacing=1.25, zorder=5)
    _stroke(lbl, 2.5)
    band_txt.remove()
    cands = [((x[-1], k_lo + pad), (0, 0), "right", "bottom", band_lbl)]
    cands += [((xi, k_lo), (0, -2), "left", "top", band_lbl) for xi in x]
    for text in (band_lbl, two):
        for y, va in ((k_hi - pad, "top"), (k_lo + pad, "bottom")):
            cands += [((xi, y), (0, 0), "left", va, text) for xi in x]
    _place_clear(lbl, cands, lines, inside=ax2)


def slide_exploitation_share(stats, anchor_date, anchor_month_complete=False,
                             output_filename=SLIDE_FILES["exploitation_share"]):
    """The one-number version: CISA KEV additions as a share of the month's CVE
    publications. No indexing, no second axis."""
    d = m._prep_exploitation(stats, anchor_date, anchor_month_complete)
    if d is None:
        return
    x, pubs, kev = d["x"], d["pubs"], d["kev"]
    share = [k / p * 100.0 if p else float("nan") for k, p in zip(kev, pubs)]
    avg = sum(v for v in share if v == v) / max(1, sum(1 for v in share if v == v))

    fig = _slide(
        f"CISA KEV additions as a share of monthly CVE publications: {share[0]:.2f}% → {share[-1]:.2f}%",
        f"{d['first_lbl']} → {d['last_lbl']}  ·  {kev[0]} of {pubs[0]:,} → {kev[-1]} of {pubs[-1]:,}  ·  "
        f"average {avg:.2f}% a month, {min(share):.2f}%–{max(share):.2f}%",
    )
    ax = fig.add_axes([0.085, AXES_BOTTOM, 0.715, CONTENT_TOP - AXES_BOTTOM])
    _style_axes(ax)
    ax.plot(x, share, color=m.C_YELLOW, linewidth=2.8, marker="o", markersize=4, zorder=4)
    ax.fill_between(x, share, color=m.C_YELLOW, alpha=0.10)
    ax.axhline(avg, color=INK3, linestyle=(0, (6, 4)), linewidth=1.1, alpha=0.8, zorder=2)
    ax.set_ylim(0, max(share) * 1.15)
    _exploitation_xaxis(ax, d)
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:.1f}%"))
    ax.set_ylabel("KEV additions ÷ CVE publications, per month", fontsize=F_TICK, color=INK2)
    _end_labels(ax, [
        {"y": share[-1], "color": m.C_YELLOW, "main": f"{share[-1]:.2f}%", "sub": f"{d['last_lbl']}: {kev[-1]} of {pubs[-1]:,}"},
        {"y": avg, "color": INK3, "main": f"{avg:.2f}%", "sub": "average month"},
    ])
    ax.annotate(f"{share[0]:.2f}%  ({kev[0]} of {pubs[0]:,})", xy=(x[0], share[0]), xytext=(8, 8),
                textcoords="offset points", ha="left", va="bottom", fontsize=F_SMALL, fontweight="bold", color=INK)
    _save(fig, output_filename, "exploitation share")


# ── 13. Kernel bug-fix discovery vs CVE publishing ──────────────────────────

def slide_kernel_fixes(daily_counts_kernel, anchor_date, output_filename=SLIDE_FILES["kernel_fixes"]):
    """Two bar panels on one shared calendar axis, Jan 2024 to the anchor.

    Top: Fixes:-tagged kernel commits per mainline release (hand-transcribed
    from LWN, see ``monthly.LWN_FIXES_SERIES``), each release drawn as a bar
    spanning its development window — width is duration, and those commits did
    land across that window. Bottom: the CVEs the kernel's own CNA published,
    per calendar month.

    The two are deliberately *not* binned the same way. Kernel CVEs come from
    stable-tree backports and are published continuously in batches of
    hundreds; binning that stream into release-shaped buckets manufactured
    swings (7.0 read 431 and 7.1 1,387 only because one ~1,200-CVE batch fell
    on one side of a release day) and needed an invented "open cycle" bucket
    for the tail. Calendar months have none of that.
    """
    anchor_day = date.fromisoformat(anchor_date[:10])
    axis_start = date.fromisoformat(m.KERNEL_CALENDAR_START)
    dates, counts = m.daily_publication_series(daily_counts_kernel, m.KERNEL_CALENDAR_START, anchor_date)
    if len(dates) < 60:
        return
    per_day = {d.date(): c for d, c in zip(dates, counts)}

    # ── the bottom panel: one bar per calendar month, the last one partial ──
    months = []
    cur = axis_start
    while cur <= anchor_day:
        nxt = date(cur.year + (cur.month == 12), cur.month % 12 + 1, 1)
        end = min(nxt - timedelta(days=1), anchor_day)
        months.append({
            "start": cur, "end": end, "days": (end - cur).days + 1,
            "full_days": (nxt - cur).days,
            "cves": sum(per_day.get(cur + timedelta(days=k), 0) for k in range((end - cur).days + 1)),
            "partial": nxt > anchor_day,
        })
        cur = nxt
    complete = [mo for mo in months if not mo["partial"]]
    partial = next((mo for mo in months if mo["partial"]), None)
    if len(complete) < 12:
        return
    # Baseline: the last full calendar year the CNA was active for all of.
    cna_start = date.fromisoformat(m.KERNEL_CNA_START)
    base_year = anchor_day.year - 1
    base_months = [mo for mo in complete if mo["start"].year == base_year]
    if base_year <= cna_start.year or len(base_months) < 12:
        base_months = [mo for mo in complete if mo["start"] >= date(cna_start.year, cna_start.month, 1)]
    base_avg = sum(mo["cves"] for mo in base_months) / len(base_months)
    base_label = str(base_year) if len(base_months) == 12 else "since the CNA began"
    peak = max(complete, key=lambda mo: mo["cves"])
    recent = complete[-3:]
    recent_avg = sum(mo["cves"] for mo in recent) / len(recent)

    # ── the top panel: one bar per release, spanning its development window ──
    releases = list(zip(m.LWN_FIXES_RELEASES, m.LWN_FIXES_SERIES[m.KERNEL_FIXES_SERIES]))
    rel = []
    for i in range(1, len(releases)):
        v, fixes = releases[i]
        start = date.fromisoformat(m.LWN_FIXES_RELEASE_DATES[releases[i - 1][0]]) + timedelta(days=1)
        end = date.fromisoformat(m.LWN_FIXES_RELEASE_DATES[v])
        if end > anchor_day:
            continue
        rel.append({"v": v, "fixes": fixes, "start": start, "end": end, "days": (end - start).days + 1})
    if len(rel) < 6:
        return
    drawn = [r for r in rel if r["end"] >= axis_start]
    last = rel[-1]
    # The plateau is measured over the same releases it always was — from
    # KERNEL_FIXES_WINDOW_START to the last release before the break-out — even
    # though this axis starts later. Its bars are off-chart, so the reference
    # line carries its full basis instead of being read off the picture.
    full = [r for r in rel if r["start"] >= date.fromisoformat(m.KERNEL_FIXES_WINDOW_START)]
    plateau_rel = full[:-3]
    plateau = [r["fixes"] for r in plateau_rel]
    plateau_avg = sum(plateau) / len(plateau)
    breakout = full[-3:]
    plateau_round = int(round(plateau_avg, -2))   # a plateau is a round number: "near 2,000", not "near 2,039"

    # A Fixes: tag names the commit that introduced the bug: each one is a bug
    # that had already shipped. That is the sentence the slide leads with, and
    # the reason it exists; the bottom panel corroborates, it does not carry it.
    fig = _slide(
        f"Kernel {last['v']}: {last['fixes']:,} fixes to bugs already shipped — after {len(plateau)} releases near {plateau_round:,}",
        f"A Fixes: tag names the commit that introduced the bug, so every one is a bug that was already in the tree and running  ·  "
        f"plateau {plateau_avg:,.0f} a release over {len(plateau)} releases ({plateau_rel[0]['v']}–{plateau_rel[-1]['v']}), then "
        + " / ".join(f"{r['fixes']:,}" for r in breakout)
        + "  ·  bottom: kernel CNA CVEs per calendar month, same axis",
    )

    x0 = datetime(axis_start.year, axis_start.month, 1)
    x1 = datetime.combine(anchor_day, datetime.min.time()) + timedelta(days=20)
    ax_top = fig.add_axes([0.085, 0.50, 0.685, CONTENT_TOP - 0.50])
    ax_bot = fig.add_axes([0.085, AXES_BOTTOM, 0.685, 0.50 - 0.045 - AXES_BOTTOM])
    for ax in (ax_top, ax_bot):
        _style_axes(ax)
        ax.grid(False, axis="x")
        ax.set_xlim(x0, x1)
        ax.xaxis.set_major_locator(mdates.MonthLocator(bymonth=(1, 4, 7, 10)))
        ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %Y"))
        ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{int(v):,}"))
    ax_top.tick_params(axis="x", labelbottom=False, length=0)
    ax_bot.tick_params(axis="x", labelsize=F_TICK - 1)

    # ── top panel ───────────────────────────────────────────────────────────
    y_top = max(r["fixes"] for r in drawn) * 1.30
    ax_top.set_ylim(0, y_top)
    for r in drawn:
        left = max(r["start"], axis_start)
        width = (r["end"] - left).days + 1
        ax_top.bar([datetime.combine(left, datetime.min.time())], [r["fixes"]], width=width - 2.0,
                   align="edge", color=(m.C_RED if r is last else m.C_BLUE), alpha=0.95,
                   edgecolor=BG, linewidth=0.6, zorder=3)
        mid = datetime.combine(left + timedelta(days=width // 2), datetime.min.time())
        if r in breakout:
            ax_top.annotate(f"{r['fixes']:,}", xy=(mid, r["fixes"]), xytext=(0, 3), textcoords="offset points",
                            ha="center", va="bottom", fontsize=F_SMALL, fontweight="bold", color=INK, zorder=5)
        if width >= 30:   # the first release's window is clipped to a sliver by the axis start
            t = ax_top.annotate(r["v"], xy=(mid, 0), xytext=(0, 3), textcoords="offset points", ha="center",
                                va="bottom", fontsize=7.5, color=INK, fontweight="bold", zorder=5)
            _stroke(t, 1.8)
    ax_top.axhline(plateau_avg, color=INK3, linestyle=(0, (6, 4)), linewidth=1.1, alpha=0.8, zorder=2)
    ax_top.text(
        x0 + timedelta(days=12), y_top * 0.955,
        f"- - -  {plateau_avg:,.0f} a release across the {len(plateau)} releases from {plateau_rel[0]['v']} to "
        f"{plateau_rel[-1]['v']} ({min(plateau):,}–{max(plateau):,})\n"
        f"        — most of them before this axis begins\n"
        f"bar width = the release's development window  ·  nothing after "
        f"{last['end'].strftime('%-d %b')}: the next release is still in development",
        ha="left", va="top", fontsize=F_SMALL, color=INK3, style="italic", linespacing=1.4,
    )
    ax_top.set_ylabel("Fixes: tags per release", fontsize=F_TICK - 1, color=INK2)
    # Both 7.2 figures, each with its basis: the bar is the chart's polyline, the
    # article's prose counts more broadly. Quoting one over the other is fine once
    # the slide shows both.
    prose = m.LWN_FIXES_ARTICLE_72_COMMITS if last["v"] == "7.2" else None
    _end_labels(ax_top, [{
        "y": last["fixes"], "color": m.C_RED, "main": f"{last['v']}: {last['fixes']:,} fixes",
        "sub": (f"chart value · LWN text: {prose:,}" if prose else f"released {last['end'].strftime('%-d %b %Y')}"),
    }], min_gap=0.2)

    # ── bottom panel ────────────────────────────────────────────────────────
    y_bot = max(mo["cves"] for mo in months) * 1.32
    ax_bot.set_ylim(0, y_bot)
    for mo in complete:
        ax_bot.bar([datetime.combine(mo["start"], datetime.min.time())], [mo["cves"]],
                   width=mo["days"] - 2.0, align="edge",
                   color=(m.C_RED if mo is complete[-1] else m.C_BLUE), alpha=0.95,
                   edgecolor=BG, linewidth=0.6, zorder=3)
    if partial:
        # The running month, drawn the way this deck draws every partial period:
        # present, but visibly unfinished — the bar spans only the days it holds
        # and is outlined rather than solid, and it is kept out of the figures
        # quoted above. No invented container, just a month that has not ended.
        ax_bot.bar([datetime.combine(partial["start"], datetime.min.time())], [partial["cves"]],
                   width=max(partial["days"] - 1.0, 1.0), align="edge", color=m.C_RED, alpha=0.35,
                   edgecolor=m.C_RED, linewidth=1.2, linestyle=(0, (3, 2)), zorder=3)
        t = ax_bot.annotate(
            f"{partial['start'].strftime('%b')} 1–{partial['end'].day}: {partial['cves']:,}\n(part month)",
            xy=(datetime.combine(partial["start"], datetime.min.time()) + timedelta(days=partial["days"] / 2),
                partial["cves"]),
            xytext=(0, 5), textcoords="offset points", ha="center", va="bottom",
            fontsize=F_SMALL - 0.5, color=INK2, style="italic", linespacing=1.3, zorder=5)
        _stroke(t, 2.5)
    ax_bot.axhline(base_avg, color=INK3, linestyle=(0, (6, 4)), linewidth=1.1, alpha=0.8, zorder=2)
    ax_bot.set_ylabel("kernel CNA CVEs per month", fontsize=F_TICK - 1, color=INK2)
    ax_bot.annotate(f"{peak['cves']:,}", xy=(datetime.combine(peak["start"], datetime.min.time())
                                             + timedelta(days=peak["days"] / 2), peak["cves"]),
                    xytext=(0, 3), textcoords="offset points", ha="center", va="bottom",
                    fontsize=F_SMALL, fontweight="bold", color=INK, zorder=5)
    _end_labels(ax_bot, [
        {"y": peak["cves"], "color": m.C_RED, "main": f"{peak['start'].strftime('%b %Y')}: {peak['cves']:,} CVEs",
         "sub": "the busiest month since the CNA began"},
        {"y": base_avg, "color": INK3, "main": f"{base_avg:,.0f} a month", "sub": f"- - -  {base_label} average"},
    ], min_gap=0.2)

    # The honest reading of the two panels, now that they share an axis: both
    # series stepped up in 2026 and the fixes step comes first, but there is one
    # step in each — the order is visible, the interval is not measurable. No
    # multiplier, no lag figure and no prediction is claimed from that.
    pre = full[-4]
    ax_bot.text(
        0.012, 0.955,
        f"Both stepped up in {anchor_day.year}: Fixes: tags {pre['fixes'] / pre['days']:.0f} → "
        f"{last['fixes'] / last['days']:.0f} a day from the {breakout[0]['v']} cycle "
        f"({breakout[0]['start'].strftime('%-d %b')} on), kernel CVEs {base_avg:,.0f} → {recent_avg:,.0f} a month "
        f"({recent[0]['start'].strftime('%b')}–{recent[-1]['start'].strftime('%b')} against the {base_label} average).\n"
        f"One step in each series: the order is visible, the interval between them is not measurable from it.",
        transform=ax_bot.transAxes, ha="left", va="top", fontsize=F_SMALL, color=INK2, style="italic", linespacing=1.4,
    )
    # Before February 2024 there was no kernel CNA, so there is nothing to count.
    ax_bot.axvspan(x0, datetime(cna_start.year, cna_start.month, 1), color=INK3, alpha=0.08, zorder=1)
    ax_bot.text(datetime(cna_start.year, cna_start.month, 1) - timedelta(days=4), y_bot * 0.035,
                f"CNA began {cna_start.strftime('%b %Y')}  ", ha="right", va="bottom",
                fontsize=F_SMALL - 1, color=INK3, style="italic", rotation=90)

    # The top panel's numbers are LWN's, credited the way the footer credits
    # Vulners for the bottom. The plot's form is this dashboard's own; only the
    # per-release counts are cited, as facts.
    fig.text(
        0.77, 0.50 - 0.012,
        "Data Source: Fixes: tag counts per release from LWN.net, Jonathan Corbet, "
        "“Development statistics for the 7.2 kernel”, 2026-08-17",
        ha="right", va="top", fontsize=F_FOOT, color=INK3, style="italic",
    )
    _save(fig, output_filename, "kernel fixes vs publishing")


# ── 14–16. EPSS: the recency penalty (by year, by age), and recall of exploited CVEs ────────

_epss_ctx_cache = {}


def _epss_context(epss_rows, anchor_date):
    """Resolve the EPSS feeds once for both slides: the anchor feed and its
    annual snapshots, the cohort-aging stats, and the per-year recall rows."""
    key = (anchor_date, len(epss_rows))
    if key in _epss_ctx_cache:
        return _epss_ctx_cache[key]
    data_dir = m._epss_data_dir()
    try:
        anchor_path = m.download_latest_epss_scores(data_dir)
    except Exception as e:  # noqa: BLE001
        print(f"EPSS slides skipped: {e}")
        _epss_ctx_cache[key] = None
        return None
    feed_date = m.epss_date_from_filename(anchor_path)
    snapshots = m.resolve_aging_snapshots(data_dir, feed_date, anchor_path)
    kept_maps = {}
    aging = m.calculate_cohort_aging_stats(
        m.cohort_aging_from_rows(epss_rows, snapshots, keep_path=anchor_path, out_maps=kept_maps),
        snapshots,
    ) if len(snapshots) >= 2 else None
    anchor_year = int(anchor_date[:4])
    years = [str(y) for y in range(anchor_year - m.EPSS_RECALL_YEARS_BACK, anchor_year + 1)]
    epss_map = kept_maps.get(anchor_path) or m.load_epss_scores_csv(anchor_path)
    kev_ids = m.load_cisa_kev_cves()          # the same catalog the exploitation slides use
    recall, cutoff_md = m.epss_recall_by_year(epss_rows, epss_map, anchor_date, years, exploited_ids=kev_ids or None)
    del epss_map
    kept_maps.clear()
    ctx = {"feed_date": feed_date, "snapshots": snapshots, "aging": aging, "recall": recall, "cutoff_md": cutoff_md}
    _epss_ctx_cache[key] = ctx
    return ctx


def slide_epss_by_year(epss_rows, anchor_date, output_filename=SLIDE_FILES["epss_by_year"]):
    """The top panel of cve_epss_comparison.py's recency dashboard as a slide:
    each annual EPSS snapshot's cohorts by publication year, every line ending
    on its own current year (starred), plus the previous year's cohort climbing
    out of the floor between the last two snapshots."""
    ctx = _epss_context(epss_rows, anchor_date)
    if not ctx or not ctx["aging"]:
        return
    snapshots, cells = ctx["snapshots"], ctx["aging"]["cells"]
    cutoff_pct = m.EPSS_HIGH_CUTOFF * 100

    lines = []
    for snap in snapshots:
        pts = sorted((y, c["pct_ge_cutoff"]) for y, c in cells[snap["date"]].items() if c)
        if pts:
            lines.append({"snap": snap, "pts": pts})
    if len(lines) < 2:
        return
    years = sorted({y for ln in lines for y, _ in ln["pts"]})
    pos = {y: i for i, y in enumerate(years)}
    floors = [ln["pts"][-1][1] for ln in lines]

    # The cohort that was the floor in the previous snapshot, seen again now.
    newest = snapshots[-1]
    pivot_year = str(int(newest["date"][:4]) - 1)
    pivot_snap = next((s for s in snapshots if s["date"][:4] == pivot_year), None)
    pivot = None
    if pivot_snap and cells[pivot_snap["date"]].get(pivot_year) and cells[newest["date"]].get(pivot_year):
        pivot = (cells[pivot_snap["date"]][pivot_year]["pct_ge_cutoff"],
                 cells[newest["date"]][pivot_year]["pct_ge_cutoff"])

    print("\n[epss_by_year] % of scored CVEs with EPSS >= 10%, by publication year")
    for ln in lines:
        snap = ln["snap"]
        print(f"  snapshot {snap['date']} ({snap['model_version'] or 'model n/a'}): "
              + ", ".join(f"{y}: {p:.1f}%" for y, p in ln["pts"]))
    if pivot:
        print(f"  {pivot_year} cohort: {pivot[0]:.1f}% when new -> {pivot[1]:.1f}% a year on")

    fig = _slide(
        f"Each EPSS snapshot rates its own year's CVEs lowest, {len(lines)} of {len(lines)}",
        f"Starred: the snapshot's current-year cohort, at {min(floors):.1f}–{max(floors):.1f}%  ·  "
        + (f"{pivot_year}'s CVEs went {pivot[0]:.1f}% → {pivot[1]:.1f}% once they were no longer the newest  ·  "
           if pivot else "")
        + f"% of scored CVEs with EPSS ≥ {cutoff_pct:.0f}%, counting only CVEs published by the snapshot date",
    )
    ax = fig.add_axes([0.085, AXES_BOTTOM, 0.865, CONTENT_TOP - AXES_BOTTOM])
    _style_axes(ax)
    for ln in lines:
        snap = ln["snap"]
        color = m.YEAR_COLORS.get(snap["date"][:4], m.C_GRAY)
        xs = [pos[y] for y, _ in ln["pts"]]
        ys = [p for _, p in ln["pts"]]
        label = f"EPSS {snap['date']}" + (f" ({snap['model_version']})" if snap["model_version"] else "")
        ax.plot(xs, ys, color=color, linewidth=2.8, marker="o", markersize=7, alpha=0.95, zorder=4, label=label)
        ax.plot(xs[-1], ys[-1], marker="*", markersize=22, color=color, markeredgecolor=INK,
                markeredgewidth=1.2, linestyle="None", zorder=5)
        ax.annotate(f"{ys[-1]:.1f}%", xy=(xs[-1], ys[-1]), xytext=(0, -17), textcoords="offset points",
                    ha="center", va="top", fontsize=F_LABEL, fontweight="bold", color=color, zorder=6)
    if pivot:
        x = pos[pivot_year]
        ax.annotate("", xy=(x, pivot[1]), xytext=(x, pivot[0]),
                    arrowprops=dict(arrowstyle="->", color=INK, linewidth=2, alpha=0.9), zorder=6)
        ax.annotate(f"{pivot_year} was the floor when new.\nA year on: {pivot[0]:.1f}% → {pivot[1]:.1f}%",
                    xy=(x, (pivot[0] + pivot[1]) / 2), xytext=(0.015, 0.14), textcoords="axes fraction",
                    ha="left", va="center", fontsize=F_LABEL, fontweight="bold", color=INK,
                    arrowprops=dict(arrowstyle="-", color=INK, alpha=0.22, linewidth=1.0, shrinkA=4, shrinkB=10))
    y_max = max(p for ln in lines for _, p in ln["pts"]) * 1.12
    # Room under 0% for the floor values: the newest cohorts sit almost on it.
    ax.set_ylim(-y_max * 0.09, y_max)
    ax.set_yticks([t for t in ax.get_yticks() if 0 <= t <= y_max])
    ax.spines["left"].set_bounds(0, y_max)
    ax.set_xlim(-0.3, len(years) - 0.7)
    ax.set_xticks(range(len(years)))
    ax.set_xticklabels(years, fontsize=F_TICK + 1, fontweight="bold")
    ax.set_xlabel("CVE publication year", fontsize=F_TICK, color=INK2)
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:.0f}%"))
    ax.set_ylabel(f"CVEs with EPSS ≥ {cutoff_pct:.0f}%", fontsize=F_TICK, color=INK2)
    leg = ax.legend(loc="upper right", facecolor="#262626", edgecolor="#444444", fontsize=F_LABEL,
                    title="★ = that snapshot's own current year", title_fontsize=F_SMALL + 1)
    leg.get_title().set_color(INK2)
    _save(fig, output_filename, "EPSS by publication year")


def slide_epss_cohort_age(epss_rows, anchor_date, output_filename=SLIDE_FILES["epss_cohort_age"]):
    """The middle panel of cve_epss_comparison.py's recency dashboard as a
    slide: each annual EPSS snapshot's cohorts by age at scoring time."""
    ctx = _epss_context(epss_rows, anchor_date)
    if not ctx or not ctx["aging"]:
        return
    aging, snapshots = ctx["aging"], ctx["snapshots"]
    cells, drops = aging["cells"], aging["drops"]
    cutoff_pct = m.EPSS_HIGH_CUTOFF * 100

    lines = []
    for snap in snapshots:
        pts = sorted((c["age"], c["pct_ge_cutoff"]) for c in cells[snap["date"]].values() if c)
        if pts:
            lines.append({"snap": snap, "pts": pts, "drop": drops.get(snap["date"])})
    if not lines:
        return
    falls = [ln["drop"]["drop_pct"] for ln in lines if ln["drop"]]

    print("\n[epss_cohort_age] % of scored CVEs with EPSS >= 10%, by cohort age at scoring time")
    for ln in lines:
        snap = ln["snap"]
        print(f"  snapshot {snap['date']} ({snap['model_version'] or 'model n/a'}): "
              + ", ".join(f"age {a}: {p:.1f}%" for a, p in ln["pts"])
              + (f"  -> fall {ln['drop']['drop_pct']:.0f}%" if ln["drop"] else ""))

    fig = _slide(
        "EPSS scores every cohort lowest when it is new: all four snapshots, no exceptions",
        f"A property of the scoring, not of the bugs: re-indexed by age at scoring time, each annual snapshot falls "
        f"{min(falls):.0f}–{max(falls):.0f}% from its oldest cohort to its newest  ·  "
        f"% of scored CVEs with EPSS ≥ {cutoff_pct:.0f}%  ·  snapshots {', '.join(s['date'] for s in snapshots)}",
    )
    ax = fig.add_axes([0.085, AXES_BOTTOM, 0.70, CONTENT_TOP - AXES_BOTTOM])
    _style_axes(ax)
    labels = []
    for ln in lines:
        year = ln["snap"]["date"][:4]
        color = m.YEAR_COLORS.get(year, m.C_GRAY)
        xs, ys = zip(*ln["pts"])
        ax.plot(xs, ys, color=color, linewidth=2.8, marker="o", markersize=7, alpha=0.95, zorder=4)
        main = f"EPSS {year}"
        sub = (f"−{ln['drop']['drop_pct']:.0f}% oldest → newest" if ln["drop"] else "") \
            + (f" · {ln['snap']['model_version']}" if ln["snap"]["model_version"] else "")
        labels.append({"y": ys[0], "color": color, "main": main, "sub": sub})
    ages = sorted({a for ln in lines for a, _ in ln["pts"]})
    y_max = max(p for ln in lines for _, p in ln["pts"]) * 1.15
    ax.set_ylim(0, y_max)
    ax.set_xlim(max(ages) + 0.15, -0.15)          # oldest left, newest right
    ax.set_xticks(ages)
    ax.set_xticklabels([f"{a} yr{'s' if a != 1 else ''} old" if a else "same year" for a in ages], fontsize=F_TICK)
    ax.set_xlabel("cohort age when the snapshot scored it", fontsize=F_TICK, color=INK2)
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:.0f}%"))
    ax.set_ylabel(f"CVEs with EPSS ≥ {cutoff_pct:.0f}%", fontsize=F_TICK, color=INK2)
    _end_labels(ax, labels, min_gap=0.105)
    _save(fig, output_filename, "EPSS cohort age")


def slide_epss_recall(epss_rows, anchor_date, output_filename=SLIDE_FILES["epss_recall"]):
    """The top panel of cve_epss_comparison.py's overlap chart, reduced to the
    figure that matters: the share of each year's exploited CVEs that EPSS
    flagged, with the exploited counts as context."""
    ctx = _epss_context(epss_rows, anchor_date)
    if not ctx or not ctx["recall"]:
        return
    rows = [r for r in ctx["recall"] if r["n_wild"] > 0]
    if len(rows) < 2:
        return
    cutoff_pct = m.EPSS_HIGH_CUTOFF * 100
    first, last = rows[0], rows[-1]
    cutoff = datetime.strptime(f"2000-{ctx['cutoff_md']}", "%Y-%m-%d").strftime("%b %-d")

    print(f"\n[epss_recall] same period Jan 1 – {cutoff}, EPSS feed {ctx['feed_date']}, threshold > {cutoff_pct:.0f}%, exploited = CISA KEV")
    for r in rows:
        print(f"  {r['year']}: in KEV {r['n_wild']:,}, EPSS-flagged {r['n_epss']:,}, both {r['both']:,}, "
              f"recall {r['recall']:.1f}%  (published {r['pop']:,})")

    # The claim the data supports: a band, not a trend, and the share of
    # known-exploited CVEs that still sit under the threshold.
    n_kev = sum(r["n_wild"] for r in rows)
    n_both = sum(r["both"] for r in rows)
    miss_pct = (1 - n_both / n_kev) * 100 if n_kev else 0.0
    lo, hi = min(r["recall"] for r in rows), max(r["recall"] for r in rows)
    fig = _slide(
        f"EPSS flags {lo:.0f}–{hi:.0f}% of CISA KEV CVEs; {miss_pct:.0f}% of known-exploited bugs score under {cutoff_pct:.0f}%",
        f"Caught = EPSS > {cutoff_pct:.0f}% in today's feed ({ctx['feed_date']})  ·  of each year's CVEs that are in the "
        f"CISA KEV catalog, published Jan 1 – {cutoff}  ·  {n_both} of {n_kev} across the four years, no clear trend",
    )
    ax = fig.add_axes([0.085, AXES_BOTTOM, 0.865, CONTENT_TOP - AXES_BOTTOM])
    _style_axes(ax)
    ax.grid(False, axis="x")
    xs = np.arange(len(rows))
    vals = [r["recall"] for r in rows]
    colors = [m.YEAR_COLORS.get(r["year"], m.C_GRAY) for r in rows]
    ax.bar(xs, vals, 0.58, color=colors, alpha=0.95, edgecolor=BG, linewidth=0.6, zorder=3)
    for x, r in zip(xs, rows):
        ax.annotate(f"{r['recall']:.0f}%", xy=(x, r["recall"]), xytext=(0, 30), textcoords="offset points",
                    ha="center", va="bottom", fontsize=F_TITLE - 2, fontweight="bold", color=INK, zorder=5)
        ax.annotate(f"{r['both']:,} of {r['n_wild']:,} in KEV", xy=(x, r["recall"]), xytext=(0, 8),
                    textcoords="offset points", ha="center", va="bottom", fontsize=F_LABEL + 1, fontweight="bold",
                    color=INK, zorder=5)
    ax.set_ylim(0, 100)
    ax.set_xlim(-0.6, len(rows) - 0.4)
    ax.set_xticks(xs)
    ax.set_xticklabels([r["year"] for r in rows], fontsize=F_TICK + 2, fontweight="bold")
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:.0f}%"))
    ax.set_ylabel("CISA KEV CVEs that EPSS flagged", fontsize=F_TICK, color=INK2)
    ax.axhline(50, color=INK3, linestyle=(0, (6, 4)), linewidth=1.0, alpha=0.6, zorder=2)
    ax.text(len(rows) - 0.42, 51, "half of them", ha="right", va="bottom", fontsize=F_SMALL, color=INK3, style="italic")
    _save(fig, output_filename, "EPSS recall")


# ── Driver ──────────────────────────────────────────────────────────────────

_RENDERERS = [
    ("yearly_cumulative", slide_yearly_cumulative),
    ("ytd_growth", slide_ytd_growth),
    ("daily_by_month", slide_daily_by_month),
    ("sankey_flow", slide_sankey_flow),
    ("incomplete_month", slide_incomplete_month),
    ("active_cnas", slide_active_cnas),
    ("projections", slide_projections),
    ("status_yearly", slide_status_yearly),
    # The web chart stacks both weekly views in one tall picture; a slide gets one each.
    ("status_weekly", slide_status_weekly_absolute),
    ("status_weekly", slide_status_weekly_normalized),
    ("status_by_cna", slide_status_by_cna),
    ("unanalyzed_enrichment_by_cna", slide_unanalyzed_enrichment_by_cna),
    ("candidate_track", slide_candidate_track),
    ("fanin_chrome", slide_fanin_chrome),
    ("fanin_chrome", slide_fanin_chrome_estate),      # reads the CSV the line above writes
    ("fanin_chrome", slide_cwe_chrome),
    ("cwe_android", slide_cwe_android),
    ("fanout_downstream", slide_fanout_downstream),
    ("fanout_downstream_extra", slide_fanout_downstream_extra),
    ("fanout_status", slide_fanout_status),
    ("fanout_status", slide_fanout_status_timeline),
    ("fanout_status", slide_fanout_status_timeline_extra),
    ("exploitation_vs_volume", slide_exploitation_vs_volume),
    ("exploitation_vs_volume", slide_exploitation_share),
    ("exploitation_wild", slide_exploitation_wild),
    ("exploitation_trends", slide_exploitation_trends),
    ("exploitation_trends", slide_exploitation_trends_indexed),
    ("exploitation_trends", slide_exploitation_trends_24m),
    ("kernel_fixes", slide_kernel_fixes),
    ("epss", slide_epss_by_year),
    ("epss", slide_epss_cohort_age),
    ("epss", slide_epss_recall),
]


def build_render_batches(inputs):
    """Group ``_RENDERERS`` into independent batches for parallel execution.

    Coupled slides stay sequential inside one batch:
    - ``slide_fanin_chrome`` -> ``slide_fanin_chrome_estate`` (shared CSV)
    - ``slide_fanout_downstream`` -> ``slide_fanout_downstream_extra`` (shared audit cache)
    - ``slide_epss_*`` (shared ``_epss_context``)
    """
    batches = []
    # Keys whose renderers share disk or in-memory state are batched together.
    coupled_groups = {
        slide_fanin_chrome: "fanin_chrome_csv",
        slide_fanin_chrome_estate: "fanin_chrome_csv",
        slide_fanout_downstream: "fanout_audit",
        slide_fanout_downstream_extra: "fanout_audit",
        slide_epss_by_year: "epss_ctx",
        slide_epss_cohort_age: "epss_ctx",
        slide_epss_recall: "epss_ctx",
    }
    group_idx = {}
    for key, fn in _RENDERERS:
        kwargs = inputs.get(key)
        if kwargs is None:
            continue
        call = ("monthly_slides", fn.__name__, (), kwargs, True, key)
        grp = coupled_groups.get(fn)
        if grp is not None:
            if grp in group_idx:
                batches[group_idx[grp]].append(call)
            else:
                group_idx[grp] = len(batches)
                batches.append([call])
        else:
            batches.append([call])
    return batches


def render_all(inputs):
    """Draw every slide whose inputs ``monthly._run_monthly`` collected.

    A slide is an extra, so one failing must not take the report or the web
    charts down with it: the error is printed and the rest still render.
    """
    for key, fn in _RENDERERS:
        kwargs = inputs.get(key)
        if kwargs is None:
            continue
        try:
            fn(**kwargs)
        except Exception:  # noqa: BLE001
            print(f"Slide '{key}' failed; skipping:\n{traceback.format_exc()}")
