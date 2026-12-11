'''Monthly CVE/CNA statistics dashboard.

Generation logic extracted verbatim from the original
cve_monthly_stats_comparison.py so both the site orchestrator (``python -m src``)
and the thin local wrapper drive one copy of the code. Produces the eight charts
(six monthly ones plus the two NVD-status ones that used to live in
cve_status_stats.py) and the aligned-table report; no CSV/TXT outputs, no tqdm, no stdout-teeing on the
published path.
'''
import calendar
import collections
import concurrent.futures
import csv
import io
import json
import multiprocessing
import os
import re
import threading
import time
from contextlib import redirect_stdout
from datetime import date, datetime, timedelta

try:
    import orjson as _orjson
except ImportError:
    _orjson = None

import glob
import gzip
import ijson
import numpy as np
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import matplotlib
matplotlib.use("Agg")  # headless: never needs a display in CI
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import matplotlib.image as mpimg
import matplotlib.patheffects as path_effects
import matplotlib.ticker
import matplotlib.lines
import matplotlib.colors
import matplotlib.patches
from matplotlib.path import Path

from ..base import Dashboard, DashboardResult
from . import _scan_worker
from ._scan_worker import (
    _ANDROID_BULLETIN_URL,
    _CHROME_FIX_VER,
    _CHROME_NESSUS_VER,
    _CHROME_POST_URL,
    _EMAIL_RE,
    _android_row,
    _chrome_row,
    fanout_record,
)

# ── Shared in-memory JSON file cache & thread-local HTTP session pool ────────
_JSON_FILE_CACHE = {}  # path -> ((mtime_ns, size), parsed_obj)
_JSON_FILE_LOCK = threading.Lock()
_THREAD_LOCAL = threading.local()


def _http_session():
    """Per-thread pooled requests.Session with retries (keep-alive across calls)."""
    sess = getattr(_THREAD_LOCAL, "http_session", None)
    if sess is None:
        sess = requests.Session()
        adapter = HTTPAdapter(
            pool_connections=16,
            pool_maxsize=32,
            max_retries=Retry(
                total=3,
                backoff_factor=1,
                status_forcelist=[429, 500, 502, 503, 504],
                allowed_methods=["GET", "POST"],
            ),
        )
        sess.mount("https://", adapter)
        sess.mount("http://", adapter)
        _THREAD_LOCAL.http_session = sess
    return sess


def _read_json_cached(path):
    """Parse ``path`` once per ``(mtime_ns, size)``; returns ``None`` on error."""
    try:
        st = os.stat(path)
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        return None
    with _JSON_FILE_LOCK:
        hit = _JSON_FILE_CACHE.get(path)
        if hit is not None and hit[0] == sig:
            return hit[1]
    try:
        with open(path, "rb") as f:
            raw = f.read()
        data = _orjson.loads(raw) if _orjson is not None else json.loads(raw)
    except (OSError, ValueError):
        return None
    with _JSON_FILE_LOCK:
        _JSON_FILE_CACHE[path] = (sig, data)
    return data


def _write_json_cached(path, data):
    """Write ``data`` to ``path`` and refresh the in-memory file cache."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if _orjson is not None:
        raw = _orjson.dumps(data)
        with open(path, "wb") as f:
            f.write(raw)
    else:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)
    try:
        st = os.stat(path)
        sig = (st.st_mtime_ns, st.st_size)
        with _JSON_FILE_LOCK:
            _JSON_FILE_CACHE[path] = (sig, data)
    except OSError:
        pass

# Configuration
TOP_N = 15
# Cap the analysis at a fixed date ("YYYY-MM-DD"); None = through the last full
# day. Env-overridable so the final 2026 run can be pinned to 2026-12-31 (full
# year) — the workflow sets CVE_CUT_OFF_DATE at the year boundary.
CUT_OFF_DATE = os.getenv("CVE_CUT_OFF_DATE") or None
_WRITE_CSV = False   # published path writes no CSV; a local caller may flip this
# Also render every chart a second time as a 16:9 presentation slide (see
# ``monthly_slides``). Off on the published path — the page shows only the six
# charts in CHART_FILES — and flipped on by the local wrapper.
_SLIDES = False
# Experiment: draw the monthly-flow Sankey a second time with its lanes picked and
# ranked by the anchor month's volume instead of the year's (the month's own top
# TOP_N CNAs, so a month leader outside the year's top gets a lane), saved next to it as
# ``cve_monthly_stats_comparison_sankey_monthly_by_month.png``. Off on the
# published path, which shows only the charts in CHART_FILES.
_SANKEY_MONTH_ORDER = False
# The two kinds of run. The site build (``python -m src``) draws the page's
# charts from the one ``cve`` archive plus the two small feeds those charts
# need (the CISA KEV catalog and the CVE Program's CNA roster), and nothing
# else. A local run (``configure_local_run``, called by the wrapper
# cve_monthly_stats_comparison.py) adds the slides, CSVs and experiments and
# every source only they read: the EPSS feeds and Vulners ``audit/cve`` and
# ``search/id``. Each of those fetches calls
# ``_local_only`` first, so a site build that reached one fails loudly instead
# of quietly downloading more.
_LOCAL = False


def configure_local_run():
    """Switch this module to a local run: slides, CSVs, the experiments, and the
    local-only data sources."""
    global _LOCAL, _WRITE_CSV, _SLIDES, _SANKEY_MONTH_ORDER
    _LOCAL = _WRITE_CSV = _SLIDES = _SANKEY_MONTH_ORDER = True


def _local_only(what):
    if not _LOCAL:
        raise RuntimeError(f"{what} is a local-only data source; the site build must not fetch it "
                           "(see configure_local_run).")

# Last day the numbers actually cover (the anchor). Set by count_monthly_cves()
# and stamped into every chart footer next to the generation date; the two are
# never the same day, and a stale upstream dump makes them drift further apart.
_DATA_THROUGH = None

# Frozen reference predictions calculated on June 6, 2026 (Jan-May completed).
REFERENCE_PREDICTIONS = {
    "06": 7479,
    "07": 8292,
    "08": 8578,
    "09": 10922,
    "10": 11517,
    "11": 8642,
    "12": 16634,
}

# Index of the first month REFERENCE_PREDICTIONS forecasts. The 100k-baseline
# curve rides the actuals up to the month before it and the reference numbers
# from there to December, so this is also the first month whose baseline point
# is a projection worth labelling as one. Derived from the table rather than
# written down twice, so extending the table moves the boundary with it.
_BASELINE_PROJ_IDX = min(int(m) for m in REFERENCE_PREDICTIONS) - 1

# FIRST's Vulnerability Forecasting SIG mid-year forecast for the anchor year's
# full-year CVE count, published June 15th. Drawn on the yearly cumulative chart
# (web and slide) as a dashed "finish line": the axis is raised to keep it in
# view until the current year's curve crosses it.
FIRST_FORECAST_TOTAL = 66_000
FIRST_FORECAST_LABEL = "FIRST Mid-Year Vulnerability Forecast Update, June 15th"

# A second level on the same chart: this multiple of the previous year's
# full-year total ("2× 2025"). Dashed like the forecast and the earlier years'
# totals and kept in view like the forecast, with a star and a dated callout on
# the day the current year's curve crosses it.
CUMULATIVE_MARK_MULTIPLE = 2
# A round-number tier above it, drawn and starred the same way.
CUMULATIVE_ROUND_TOTAL = 100_000
CUMULATIVE_MARK_STAR = "#FFBB33"


def clamp_growth(g_m):
    """Bound a projected YoY growth factor.

    The fitted trend is extrapolated as-is — there is no ceiling. Only the floor
    is real: below -100% a month would publish a negative number of CVEs. An
    earlier version also capped growth at +300%, which silently flattened the
    tail of the year once the regression line climbed past it (December 2026
    reached +299.5%, half a point from being truncated without any visible sign).
    """
    return max(-1.0, g_m)


# Charts, in the order they appear on the page (written into the out_dir given
# to generate()). These filenames match what the plotting functions emit.
CHART_FILES = [
    "cve_monthly_stats_comparison_yearly_cumulative.png",
    "cve_monthly_stats_comparison_ytd_growth.png",
    "cve_monthly_stats_comparison_daily_by_month.png",
    "cve_monthly_stats_comparison_sankey_monthly.png",
    "cve_monthly_stats_comparison_incomplete_month.png",
    "cve_monthly_stats_comparison_active_cnas.png",
    "cve_monthly_stats_comparison_projection.png",
    "cve_monthly_stats_comparison_nvd_status_yearly.png",
    "cve_monthly_stats_comparison_nvd_status_weekly.png",
    "cve_monthly_stats_comparison_nvd_status_by_cna.png",
    "cve_monthly_stats_comparison_nvd_unanalyzed_enrichment_by_cna.png",
    "cve_monthly_stats_comparison_exploitation_trends.png",
    "cve_monthly_stats_comparison_exploitation_sankey.png",
    "cve_monthly_stats_comparison_candidate_track.png",
]

# Per-chart anchor (the shareable ``#monthly-<anchor>`` fragment on the page) and
# the short name shown in the section's jump list. Anchors are part of published
# URLs — rename a chart file freely, but keep these stable.
CHART_LINKS = {
    "cve_monthly_stats_comparison_yearly_cumulative.png": ("cumulative", "Cumulative CVEs by year"),
    "cve_monthly_stats_comparison_ytd_growth.png": ("pace", "Year-over-year pace"),
    "cve_monthly_stats_comparison_daily_by_month.png": ("daily", "CVEs per day, by month"),
    "cve_monthly_stats_comparison_sankey_monthly.png": ("cna-flow", "Monthly flow by CNA"),
    "cve_monthly_stats_comparison_active_cnas.png": ("active-cnas", "Active CNAs by month"),
    "cve_monthly_stats_comparison_incomplete_month.png": ("month-comparison", "Month-to-month comparison"),
    "cve_monthly_stats_comparison_projection.png": ("projection", "Year-end projections"),
    "cve_monthly_stats_comparison_nvd_status_yearly.png": ("nvd-status-yearly", "NVD status by year"),
    "cve_monthly_stats_comparison_nvd_status_weekly.png": ("nvd-status-weekly", "NVD status by week"),
    "cve_monthly_stats_comparison_nvd_status_by_cna.png": ("nvd-status-cna", "NVD status by CNA"),
    "cve_monthly_stats_comparison_nvd_unanalyzed_enrichment_by_cna.png": ("nvd-unanalyzed-enrichment", "NVD-unanalyzed enrichment by CNA"),
    "cve_monthly_stats_comparison_exploitation_trends.png": ("exploitation", "Exploitation vs volume"),
    "cve_monthly_stats_comparison_exploitation_sankey.png": ("exploitation-age", "When exploited CVEs were published"),
    "cve_monthly_stats_comparison_candidate_track.png": ("reserved", "Reserved but unpublished"),
}

# The jump list at the top of the page is one line per group, not one line per
# chart; the names here are those lines' headings.
CHART_GROUPS = {
    "cve_monthly_stats_comparison_yearly_cumulative.png": "Volume",
    "cve_monthly_stats_comparison_ytd_growth.png": "Volume",
    "cve_monthly_stats_comparison_daily_by_month.png": "Volume",
    "cve_monthly_stats_comparison_sankey_monthly.png": "Volume",
    "cve_monthly_stats_comparison_incomplete_month.png": "Volume",
    "cve_monthly_stats_comparison_active_cnas.png": "Volume",
    "cve_monthly_stats_comparison_projection.png": "Volume",
    "cve_monthly_stats_comparison_nvd_status_yearly.png": "NVD status",
    "cve_monthly_stats_comparison_nvd_status_weekly.png": "NVD status",
    "cve_monthly_stats_comparison_nvd_status_by_cna.png": "NVD status",
    "cve_monthly_stats_comparison_nvd_unanalyzed_enrichment_by_cna.png": "NVD status",
    "cve_monthly_stats_comparison_exploitation_trends.png": "Beyond the count",
    "cve_monthly_stats_comparison_exploitation_sankey.png": "Beyond the count",
    "cve_monthly_stats_comparison_candidate_track.png": "Beyond the count",
}

MONTHLY_BLURB = (
    "Welcome to the Vulnpocalypse. This is the counter I keep running in the "
    "corner of the screen so I can watch the CVE pipeline lap every year that "
    "came before it. Every chart here is one more angle on the same story: how "
    "fast CVEs are being published, and how far ahead of the years before it "
    "the current pace is running. Data is from the Vulners CVE archive. Grab a "
    "coffee before you scroll."
)

# Caption shown beneath each chart image (keyed by chart filename). Kept purely
# descriptive of what the chart shows — no specific figures, dates, or trend
# claims that would go stale as the data updates.
CHART_CAPTIONS = {
    "cve_monthly_stats_comparison_yearly_cumulative.png": (
        "Five years, five lines, one very rude red one. The newest year crosses "
        "the full-year totals of earlier years long before its own twelve months "
        "are up, then keeps climbing like the finish line owed it money. Numbers "
        "that took those years a whole year to reach, it reaches with months to "
        "spare. The gap between the red line and the pack is not a rendering "
        "glitch. That is just the tide coming in."
    ),
    "cve_monthly_stats_comparison_ytd_growth.png": (
        "This is the speedometer, and the needle is pinned. The current year sits "
        "well above the prior year's line and stays there. The two lines shook "
        "hands once, early on, and have not spoken since."
    ),
    "cve_monthly_stats_comparison_daily_by_month.png": (
        "The speedometer, taken apart one day at a time. Each panel is a month "
        "and each bar is one day's worth of new CVEs, all on the same scale, so "
        "a bar means the same number wherever it stands. Gray bars are weekends, "
        "the only days the pipeline still slows down; the dashed yellow line is "
        "the month's median day, and the number on top is its busiest day. Read "
        "left to right and the floor rises, not just the spikes: an ordinary "
        "weekday late in the year looks like a record day from its first months."
    ),
    "cve_monthly_stats_comparison_sankey_monthly.png": (
        "The lines above tell you how fast; this one tells you who. The same "
        "firehose, sliced by month and split by CNA, so you can watch the ribbons "
        "swell. Every column hangs from the same line and is drawn to one scale, "
        "so a height means the same number of CVEs wherever it sits: trace one "
        "CNA's band across the months, or measure a handful of the newest month's "
        "publishers against everything an earlier month managed. The dashed line "
        "carries one whole month across the picture for exactly that — wherever "
        "it crosses, everything above it is that month's worth of CVEs. This is "
        'what "more of everything, from everyone" looks like when you actually '
        "draw it."
    ),
    "cve_monthly_stats_comparison_active_cnas.png": (
        "Before anyone starts guessing at year-end, a headcount. Every chart so "
        "far counts CVEs; this one counts the publishers behind them. A CNA is "
        "active in a month if it put out at least one CVE that month, and the "
        "bar says how many did. The green slice is the ones turning up for the "
        "first time this year, and the red line is the running tally of "
        "distinct publishers since January 1st, which climbs by exactly that "
        "slice every month. The grey ladder of floating bars above everything "
        "is the whole roster as it grew through the year \u2014 each bar spans "
        "from the CNAs listed on cve.org on the 1st of the month to the last "
        "day, with the next month starting where the previous one ended "
        "(dashed for the incomplete month's current count), and the green share "
        "and n/m count above each rung show how many of that month's newly "
        "onboarded CNAs actually published a CVE during the year \u2014 so "
        "the gap between it and the red line is the publishers that have been "
        "silent all year. Two things to read. The "
        "bars barely move while the CVE counts keep climbing, so the extra "
        "volume is the same crowd "
        "publishing more, not a crowd that doubled. And the red line never "
        "flattens \u2014 there is always one more publisher that was quiet until "
        "now, which is the part the projections below have to live with."
    ),
    "cve_monthly_stats_comparison_incomplete_month.png": (
        "Down from the whole year to a single window. Three snapshots of the exact "
        "same slice of the calendar, lined up side "
        "by side: this month so far in the middle, the same days of last month on "
        "the left, and the same stretch a year ago on the right. Same window, "
        "three different levels of pain. It answers two questions at a glance, "
        "whether the current month is already outrunning the one before it, and "
        "how much further ahead of last year the whole pipeline has drifted. The "
        "current column is rarely the short one."
    ),
    "cve_monthly_stats_comparison_projection.png": (
        "Two ways to guess where this ends, and neither one lets you sleep. One "
        "line runs the current rate forward; the other draws the rounder "
        "baseline. Both land well above where the prior year finished, which "
        "already reads like the good old days. The asterisks mean projection. The "
        "slope means call the cavalry."
    ),
    "cve_monthly_stats_comparison_exploitation_trends.png": (
        "The pile outgrows the people reading it. Does the part attackers "
        "actually use grow with it? Three counts, one panel each: every CVE "
        "published in a month, the CVEs CISA added to its Known Exploited "
        "Vulnerabilities catalog that month, and every CVE Vulners has seen "
        "exploited in the wild, KEV included. Neither exploited count goes by "
        "publication date: a KEV entry lands in the month CISA added it, and "
        "an exploited CVE in the month its first source saw it exploited (or "
        "CISA added it, if that came first), however old the CVE is. Sources "
        "sometimes backdate that first sighting, so recent months can still "
        "grow. The window is the last three years and rolls forward a "
        "month at a time; the month still running trails off to a hollow "
        "marker and stays out of the fit until it closes. Each "
        "panel is a log axis spanning the same ratio, so a "
        "doubling is the same height in all three and the slopes compare "
        "directly. The dashed line is the series' growth trend, fitted so a few "
        "wild months cannot drag it around, and the title gives each one as a "
        "yearly rate. The shaded band is how far an ordinary month strays from "
        "it; a ringed month strayed further, and a run of them at the end is a "
        "series outgrowing its own trend. KEV sits straight under publications "
        "so those two slopes can be read side by side. Read the slopes, not the "
        "heights."
    ),
    "cve_monthly_stats_comparison_exploitation_sankey.png": (
        "The slopes say how fast exploitation grows; they do not say how old the "
        "CVEs being exploited are. This turns the same events around. On the "
        "right is every month of the year so far, split into the CVEs CISA added "
        "to KEV that month (blue) and the ones first seen exploited that month "
        "that CISA did not list (red). On the left is when those same CVEs were "
        "published: this year month by month, then last year, the year before, "
        "the four years before that, and everything older. The ribbons wear the "
        "publication period's colour, so green is this year's own CVEs and the "
        "yellow, orange, purple and gray are older debts coming due. A CVE first "
        "seen in one month and KEV-listed in a later one shows up in both, so "
        "the unit is an event, not a CVE, and the month still running is drawn "
        "lighter on both sides. Read how much of each month's block is green, "
        "and how much of that green comes from the month itself or the one "
        "right before it: the title puts a number on that gap, and on the share "
        "that waited more than a year. Then look at the thin ribbon at the very "
        "top: CVEs exploited while their IDs are still only reserved, with no "
        "published record to read. That queue is next."
    ),
    "cve_monthly_stats_comparison_nvd_status_yearly.png": (
        "Counting is one thing; looking is another. Every CVE published carries an "
        "NVD status that says how far the analysts got with it, and this stacks a "
        "year's worth of them into one bar. The blue is what NVD has actually "
        "analysed. The gray at the top is Deferred: waved through without a look. "
        "The warm colors are the queue, everything still waiting its turn. Watch "
        "how the bars grow, and watch how much of each new bar is anything other "
        "than blue."
    ),
    "cve_monthly_stats_comparison_nvd_status_weekly.png": (
        "The same statuses, week by week, full weeks only. The top chart is the "
        "raw count, so the spikes are the weeks that hurt. The bottom chart "
        "squeezes every week to the same height, so what is left is the mix: how "
        "much of each week's output got analysed, how much was deferred, and how "
        "much is still sitting in the queue. When the warm band grows, "
        "the backlog is growing faster than the analysts."
    ),
    "cve_monthly_stats_comparison_nvd_status_by_cna.png": (
        "Same statuses, third cut: whose CVEs they are. Every CVE published since "
        "the first of January through the last full week, grouped by the CNA that "
        "issued it, one bar per publisher, as long as its volume. The fifteen "
        "biggest publishers get a row of their own; everyone else shares the top "
        "one. The numbers inside a bar are that publisher's own mix in percent. "
        "Blue is what NVD analysed, gray is what it deferred without a look, "
        "and the warm colors are the queue. Read down the gray: some publishers "
        "are waved through almost wholesale, others barely at all. Read down the "
        "warm colors to see whose backlog it actually is."
    ),
    "cve_monthly_stats_comparison_nvd_unanalyzed_enrichment_by_cna.png": (
        "And when NVD has not analysed a CVE — deferred or still sitting in the "
        "queue — what enrichment did the CVE Program itself actually ship? This "
        "takes the same full-weeks window since the first of January, keeps only "
        "the CVEs NVD has not analysed (excluding Analyzed, Modified, Rejected, "
        "and Reserved), and ranks the fifteen biggest publishers by that "
        "unanalyzed volume with everyone else pooled at the top. Each column "
        "measures the share of a CNA's unanalyzed records carrying CVSS, CWE, or "
        "CPE provided by either the CNA itself (solid) or an ADP such as CISA "
        "Vulnrichment where the CNA left the field blank (hatched). Dashed lines "
        "mark the average across all unanalyzed CVEs. Read across the three "
        "columns to see where CNA and ADP enrichment fills the NVD gap — and "
        "where it falls short."
    ),
    "cve_monthly_stats_comparison_candidate_track.png": (
        "And here is the part nobody counts. These are CVE IDs already reserved "
        "but not yet published — the queue behind the curtain, the storm still out "
        "at sea, none of it counted in the numbers above. Each row is a source "
        "feeding that backlog; each column is a month; the brighter the cell, the "
        "more reserved CVEs that source touched. Read a column to see who's driving "
        "the month, and watch the rows: a band that sits dark and then suddenly "
        "lights up is a new source arriving — the next wave forming before it "
        "breaks. Whatever the rest of this page frightened you with, it hasn't "
        "counted these yet."
    ),
}

# The three-column comparison chart loses its "so far" framing on a run where the
# anchor month has closed (the 1st of the following month): all three columns are
# whole months then, so the caption is swapped for this one.
COMPLETE_MONTH_CAPTION = (
    "Down from the whole year to a single window. The month that just closed, "
    "boxed in on both sides: the finished month in "
    "the middle, the month before it on the left, and the same month a year ago "
    "on the right. Three whole months, nothing clipped to match, nothing still "
    "to come in. It answers two questions at a glance, whether the month that "
    "just ended outran the one before it, and how much further ahead of last "
    "year the whole pipeline has drifted. The middle column is rarely the short "
    "one."
)

# ── Shared chart palette ─────────────────────────────────────────────────────
# The series colours of every non-Sankey chart. #FF4757 is the anchor and is
# also rank 1 of the Sankey lane palette (``SANKEY_RANK_COLORS``, further down);
# the Sankey's other lanes have their own, larger set since fifteen lanes must
# stay apart everywhere on the picture. Colorblind separation on the dark
# (#1E1E1E) surface is validated with the dataviz palette validator.
C_RED = "#FF4757"     # current year / primary emphasis  (Sankey rank 1)
C_BLUE = "#2E86DE"    # previous year / reference
C_GREEN = "#2ED573"   # positive / baseline projection
C_YELLOW = "#F1C40F"
C_GRAY = "#747D8C"    # oldest year / neutral data        (Sankey Others)

# Fixed color per calendar year for the multi-year comparison charts.
YEAR_COLORS = {
    "2022": C_GRAY,
    "2023": C_YELLOW,
    "2024": C_GREEN,
    "2025": C_BLUE,
    "2026": C_RED,
}

# ── Chrome releases ──────────────────────────────────────────────────────────
# The Chrome CNA as the dashboard names it: ``count_monthly_cves`` takes the
# record's ``cna`` field and falls back to ``reporter`` — Chrome's records carry
# no ``cna`` and ``reporter == "Chrome"``, which is the Sankey's "Chrome" lane.
# For the anchor year every Chrome CVE's release facts are kept for the fan-in
# slide: the Chrome release post it links to, the Chrome security advisory it
# references (``type: chrome`` in enchantments.dependencies.references, a
# ``GCSA-…`` id) and the Chrome version named by its Nessus plugin id.
#
# The release post — the ``chromereleases.googleblog.com`` URL in the record's
# own ``references`` — is the release itself, and is the only one of the three
# that a CVE carries on the day it is published: the advisory id and the Nessus
# plugin id are enrichments that land a day or more later, so a release
# pinned by those alone is missing from the slide until the archive catches up.
# One post can carry several advisories (a desktop and a mobile bulletin for
# the same build), and each advisory belongs to exactly one post.
#
# ``_CHROME_FIX_VER`` reads the fixed version out of the description ("prior to
# 153.0.8010.36"), which is the only version a fresh record names. It can
# differ from the Nessus plugin's version by the last component — Chrome
# numbers a release's platforms separately — so it is a display fallback, never
# a grouping key.
CHROME_CNA = "Chrome"


# ── Android security bulletins ───────────────────────────────────────────────
# The Android CNA (``reporter == "google_android"``; Pixel publishes as the
# separate Google_Devices CNA) releases its CVEs in security bulletins, and
# every record links its own bulletin in ``references`` from the day it is
# published: ``source.android.com/docs/security/bulletin/2026/2026-11-01`` for
# the monthly Android bulletin, ``…/aaos/2026/…``, ``…/wear/…``, ``…/xr/…``,
# ``…/pixel/…`` for the other products, ``…/android-17`` for a platform
# release. That path is the bulletin key the CWE slide groups by.
ANDROID_CNA = "google_android"

# ── Fan-out: one CVE, many downstream advisories ─────────────────────────────
# The fan-out slide takes one CVE and counts the distinct downstream records
# that reference it — a distribution's advisory, a vendor's bulletin, an
# ecosystem's advisory — grouped by who issued them. The CVE was picked once,
# offline, from the 2026 CVEs with the most such references (see
# FANOUT_SHORTLIST, whose counts the local run writes to CSV); the picture is
# then drawn from the archive record on every run.
FANOUT_CVE = "CVE-2026-31431"
FANOUT_SHORTLIST = [
    "CVE-2026-31431",   # Linux kernel, KEV
    "CVE-2026-43284",   # Linux kernel, KEV
    "CVE-2026-46300",   # Linux kernel, KEV
    "CVE-2026-42945",   # NGINX, KEV
    "CVE-2025-69419",   # OpenSSL (published Jan 2026)
    "CVE-2026-28390",   # OpenSSL
    "CVE-2026-45447",   # OpenSSL
    "CVE-2026-25210",   # libexpat
    "CVE-2026-35385",   # OpenSSH
    "CVE-2026-5450",    # glibc
    "CVE-2026-35535",   # sudo
    "CVE-2026-11822",   # SQLite
    "CVE-2026-33845",   # GnuTLS
    "CVE-2026-8286",    # curl
    "CVE-2025-14524",   # curl (published Jan 2026)
    "CVE-2026-34743",   # XZ Utils
    "CVE-2026-3381",    # Compress::Raw::Zlib (zlib class)
    "CVE-2026-11979",   # libxml2
    "CVE-2026-4480",    # Samba, KEV
]
# Further CVEs drawn on the same frame, one slide each, saved as
# cve_monthly_stats_comparison_fanout_downstream_<cve id, lower case>_slide.png.
FANOUT_EXTRA_CVES = [
    "CVE-2026-109618",  # PHP, VulnCheck KEV
    "CVE-2026-111497",  # brotli (Google)
    "CVE-2026-123158",  # OpenSSH sshd, musl without PAM password bypass
]
# Reference types that are not downstream changes: scanners and detection
# content, CVE mirrors and aggregators, exploit and news feeds, KEV lists.
FANOUT_EXCLUDE = {
    "nessus", "openvas", "nuclei", "tenable", "qualysblog", "veracode", "snyk",
    "ptsecurity", "cvelist", "nvd", "euvd", "vulnrichment", "circl", "cnnvd", "cnvd",
    "bdu_fstec", "attackerkb", "ncsc", "jvn", "kaspersky", "cve", "vulnersosv", "cert",
    "githubexploit", "gitee", "kitploit", "packetstorm", "packetstormnews", "exploitdb",
    "metasploit", "seebug", "zdt", "thn", "talosblog", "rapid7blog", "avleonov",
    "hackerone", "zdi", "wizblog", "akamaiblog", "nodejsblog", "vulncheck_kev", "ics",
    "wordfence", "patchstack", "chrome", "epss", "cisa", "cisa_kev", "mssecure", "securelist",
    "wired", "impervablog", "anthropic", "krebs", "threatpost", "malwarebytes", "schneier",
    "trendmicroblog", "googleprojectzero", "checkpoint_advisories",
}
# Per-CVE tracker pages of vendors that also issue advisories — a page, not a
# change; the advisories are counted instead.
FANOUT_TRACKERS = {"redhatcve", "ubuntucve", "susecve", "debiancve"}
# Reference type -> who issued the record.
FANOUT_GROUPS = {
    "redhat": "Red Hat", "ubuntu": "Ubuntu", "suse": "SUSE", "opensuse": "SUSE",
    "debian": "Debian", "amazon": "Amazon Linux", "oraclelinux": "Oracle Linux",
    "rocky": "Rocky Linux", "almalinux": "AlmaLinux", "fedora": "Fedora", "mageia": "Mageia",
    "alpinelinux": "Alpine", "cgr": "Chainguard", "wolfi": "Chainguard",
    "cbl_mariner": "Azure Linux", "photon": "VMware Photon", "rosalinux": "ROSA Linux",
    "redos": "RED OS", "astralinux": "Astra Linux", "slackware": "Slackware",
    "freebsd": "FreeBSD", "freebsd_advisory": "FreeBSD", "virtuozzo": "Virtuozzo",
    "cloudlinux": "CloudLinux", "gentoo": "Gentoo", "archlinux": "Arch Linux",
    "ibm": "IBM", "aix": "IBM", "hpe": "HPE", "f5": "F5 / NGINX", "nginx": "F5 / NGINX",
    "broadcom": "Broadcom", "arista": "Arista", "cisco": "Cisco", "nvidia": "NVIDIA",
    "oracle": "Oracle", "acronis": "Acronis", "mscve": "Microsoft", "mskb": "Microsoft",
    "apple": "Apple", "mozilla": "Mozilla", "atlassian": "Atlassian", "gitlab": "GitLab",
    "juniper": "Juniper", "paloalto": "Palo Alto", "fortinet": "Fortinet", "huawei": "Huawei",
    "github": "GitHub Advisory Database", "pypa": "PyPI", "rubygems": "RubyGems",
    "friendsofphp": "Packagist (PHP)", "spring": "Spring", "npm": "npm",
    "ivanti": "Ivanti", "samba": "Samba", "sqlite": "SQLite", "curl": "curl", "openssl": "OpenSSL",
    "kernel": "kernel.org", "xen": "Xen", "qemu": "QEMU", "vmware": "VMware", "citrix": "Citrix",
    "dell": "Dell", "lenovo": "Lenovo", "intel": "Intel", "amd": "AMD", "sap": "SAP", "siemens": "Siemens",
    "schneider": "Schneider Electric", "jenkins": "Jenkins", "drupal": "Drupal", "joomla": "Joomla",
    "moodle": "Moodle", "nodejs": "Node.js", "php": "PHP", "postgresql": "PostgreSQL", "mysql": "MySQL",
    "kubernetes": "Kubernetes", "docker": "Docker", "haproxy": "HAProxy", "openbsd": "OpenBSD", "netbsd": "NetBSD",
}
# OSV mirrors many of the above under its own ids; the prefix says whose
# record it is. ``None`` = not a downstream change (per-CVE tracker entries,
# OSS-Fuzz, malicious-package reports, upstream's own advisories).
FANOUT_OSV_PREFIXES = [
    ("RHSA-", "Red Hat"), ("RHBA-", "Red Hat"), ("RHEA-", "Red Hat"),
    ("USN-", "Ubuntu"), ("LSN-", "Ubuntu"), ("UBUNTU-CVE-", None),
    ("DSA-", "Debian"), ("DLA-", "Debian"), ("DTSA-", "Debian"), ("DEBIAN-CVE-", None),
    ("SUSE-", "SUSE"), ("OPENSUSE-", "SUSE"),
    ("ALSA-", "AlmaLinux"), ("ALBA-", "AlmaLinux"), ("ALEA-", "AlmaLinux"),
    ("RLSA-", "Rocky Linux"), ("RXSA-", "Rocky Linux"), ("ELSA-", "Oracle Linux"),
    ("MGASA-", "Mageia"), ("ALPINE-", "Alpine"), ("CGA-", "Chainguard"), ("GLSA-", "Gentoo"),
    ("ASA-", "Arch Linux"), ("BIT-", "Bitnami"), ("MINI-", "Minimus"),
    ("CLSA-", "CloudLinux"), ("OESA-", "openEuler"), ("AZL-", "Azure Linux"), ("ROOT-OS-", "Root OS"),
    ("BELL-", "BellSoft"), ("ECHO-", "Echo"), ("CLEANSTART-", "CleanStart"), ("JLSEC-", "Jetify"),
    ("GHSA-", "GitHub Advisory Database"), ("GO-", "Go (pkg.go.dev)"), ("PYSEC-", "PyPI"),
    ("RUSTSEC-", "crates.io"), ("HSEC-", "Haskell"), ("PSF-", "Python (PSF)"), ("RSEC-", "R (CRAN)"),
    ("MAL-", None), ("CURL-", None), ("OSV-", None), ("GSD-", None), ("UVI-", None),
    ("EUVD-", None), ("CVE-", None),
]
_FANOUT_RHSA = re.compile(r"^(RH[SBE]A-\d{4}:\d+)")


def _fanout_route(ref_type, ref_id):
    """(issuer, canonical id) for one reference, or ``None`` when it is not a
    downstream record. Canonical ids let the same advisory seen through two
    sources (a vendor feed and OSV) count once."""
    rid = str(ref_id).strip().upper()
    if ref_type in FANOUT_EXCLUDE or ref_type in FANOUT_TRACKERS:
        return None
    if ref_type == "osv":
        rid = rid[4:] if rid.startswith("OSV:") else rid
        for prefix, group in FANOUT_OSV_PREFIXES:
            if rid.startswith(prefix):
                if group is None:
                    return None
                break
        else:
            group = "OSV (other ecosystems)"
    else:
        group = FANOUT_GROUPS.get(ref_type)
        if group is None:
            group = f"other: {ref_type}"
    # Canonical forms.
    if group == "Red Hat":
        mr = _FANOUT_RHSA.match(rid)
        rid = mr.group(1) if mr else rid
    elif group == "Debian":
        rid = re.sub(r"^DEBIAN:", "", rid)
        rid = re.sub(r":[0-9A-F]+$", "", rid)
    elif group == "Alpine":
        rid = "ALPINE-" + re.sub(r"^ALPINE[:-]", "", rid)
    elif group == "Chainguard":
        rid = re.sub(r"^(CHAINGUARD|WOLFI):", "", rid)
    elif group == "FreeBSD":
        rid = re.sub(r"^FREEBSD_ADVISORY:", "", rid)
    elif group == "Azure Linux":          # CBLMARINER:83249 and AZL-83249 are one record
        rid = re.sub(r"^(CBLMARINER:|AZL-)", "AZL-", rid)
    elif group == "CloudLinux":           # CLSA-2026:177… and CLSA-2026-177… are one record
        rid = rid.replace(":", "-")
    return group, rid


# ── Fan-out, the accurate way: Vulners ``audit/cve`` ─────────────────────────
# ``POST /api/v4/audit/cve {"cve": id}`` returns ``affectedPackages``: one entry
# per fixed package per distro release — ``{id: advisory, name: package,
# range, registry, distro: [family, release]}``. That is the downstream
# picture at the resolution a fleet schedules it: a package update on a
# product release. Responses are cached for a day in DATA_DIR; the archive
# references (``fanout_breakdown``) stay as the offline fallback.
VULNERS_AUDIT_URL = "https://vulners.com/api/v4/audit/cve"
AUDIT_CACHE_BASENAME = "vulners_audit_cache.json"
AUDIT_CACHE_MAX_AGE_H = 24

# distro family (as ``audit/cve`` names it) -> product name on the slide
FANOUT_PRODUCTS = {
    "rhel": "Red Hat Enterprise Linux", "almalinux": "AlmaLinux", "rocky": "Rocky Linux",
    "ubuntu": "Ubuntu", "ubuntu-pro": "Ubuntu Pro (ESM)", "debian": "Debian",
    "sles": "SUSE Linux Enterprise (SLES)", "sles-sap": "SUSE Linux Enterprise for SAP",
    "sled": "SUSE Linux Enterprise Desktop",
    "sle-rt": "SUSE Linux Enterprise Real Time", "sl-micro": "SUSE Linux Micro", "slem": "SUSE Linux Micro",
    "opensuse-leap": "openSUSE Leap", "opensuse-tumbleweed": "openSUSE Tumbleweed",
    "amzn": "Amazon Linux", "fedora": "Fedora", "oracle": "Oracle Linux", "oraclelinux": "Oracle Linux",
    "ol": "Oracle Linux",
    "astra": "Astra Linux", "mageia": "Mageia", "openeuler": "openEuler", "alpine": "Alpine Linux",
    "wolfi": "Wolfi (Chainguard)", "chainguard": "Chainguard", "minimos": "MinimOS (Minimus)",
    "hummingbird": "Hummingbird", "freebsd": "FreeBSD", "photon": "VMware Photon OS",
    "gentoo": "Gentoo", "arch": "Arch Linux", "cbl-mariner": "Azure Linux", "azurelinux": "Azure Linux",
    "rosa": "ROSA Linux", "rosa-server": "ROSA Server", "rosa-virtualization": "ROSA Virtualization",
    "redos": "RED OS", "cloudlinux": "CloudLinux", "virtuozzo": "Virtuozzo",
}
FANOUT_REGISTRIES = {"golang": "Go modules", "npm": "npm", "pypi": "PyPI", "maven": "Maven",
                     "cargo": "crates.io", "rubygems": "RubyGems", "gem": "RubyGems",
                     "composer": "Packagist", "nuget": "NuGet", "conan": "Conan"}
# Package-name suffixes that are the same build, not another product to patch.
_PKG_VARIANT_SUFFIX = re.compile(r"-(debuginfo|debugsource|devel|doc|docs|headers|source|dbg|dbgsym|common|libs)$")


def _audit_cache_path():
    return os.path.join(os.path.abspath(os.getenv("DATA_DIR") or os.getcwd()), AUDIT_CACHE_BASENAME)


def _fetch_audit_cve_api(cve_id, api_key):
    try:
        r = _http_session().post(
            VULNERS_AUDIT_URL,
            headers={"X-Api-Key": api_key, "Content-Type": "application/json"},
            json={"cve": cve_id},
            timeout=60,
        )
        r.raise_for_status()
        result = r.json().get("result")
    except (requests.RequestException, ValueError) as e:
        print(f"audit/cve failed for {cve_id}: {e}")
        return None
    return result if isinstance(result, dict) else None


def prefetch_audit_cves(cve_ids, max_age_h=AUDIT_CACHE_MAX_AGE_H):
    """Concurrently fetch any missing/stale ``audit/cve`` entries in ``cve_ids``
    and flush the cache once."""
    _local_only("Vulners audit/cve")
    path = _audit_cache_path()
    loaded = _read_json_cached(path)
    cache = dict(loaded) if isinstance(loaded, dict) else {}
    now = datetime.now()
    todo = []
    for cve_id in dict.fromkeys(cve_ids):
        hit = cache.get(cve_id)
        if hit and isinstance(hit, dict) and "fetched" in hit and hit.get("result") is not None:
            try:
                if (now - datetime.fromisoformat(hit["fetched"])).total_seconds() / 3600 < max_age_h:
                    continue
            except ValueError:
                pass
        todo.append(cve_id)
    if not todo:
        return
    api_key = os.getenv("VULNERS_API_KEY")
    if not api_key:
        return
    changed = False
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(todo))) as ex:
        for cve_id, result in zip(todo, ex.map(lambda c: _fetch_audit_cve_api(c, api_key), todo)):
            if result is not None:
                cache[cve_id] = {"fetched": datetime.now().isoformat(timespec="seconds"), "result": result}
                changed = True
    if changed:
        try:
            _write_json_cached(path, cache)
        except OSError as e:
            print(f"Could not write {path}: {e}")


def fetch_audit_cve(cve_id, max_age_h=AUDIT_CACHE_MAX_AGE_H):
    """``audit/cve`` result for one CVE (``{"cve", "affectedPackages", "affectedCpe"}``),
    from a cache entry younger than ``max_age_h`` or the API (``max_age_h=0``
    always asks the API, keeping the cache as the fallback). ``None`` without an
    API key or on failure — the caller falls back to the archive references."""
    _local_only("Vulners audit/cve")
    path = _audit_cache_path()
    loaded = _read_json_cached(path)
    cache = loaded if isinstance(loaded, dict) else {}
    hit = cache.get(cve_id)
    if hit and isinstance(hit, dict) and "fetched" in hit:
        try:
            age_h = (datetime.now() - datetime.fromisoformat(hit["fetched"])).total_seconds() / 3600
        except ValueError:
            age_h = float("inf")
        if age_h < max_age_h and hit.get("result") is not None:
            return hit["result"]
    api_key = os.getenv("VULNERS_API_KEY")
    if not api_key:
        print("VULNERS_API_KEY not set; fan-out slide falls back to archive references.")
        return hit.get("result") if hit else None
    result = _fetch_audit_cve_api(cve_id, api_key)
    if result is None:
        return hit.get("result") if hit else None
    cache = dict(cache)
    cache[cve_id] = {"fetched": datetime.now().isoformat(timespec="seconds"), "result": result}
    try:
        _write_json_cached(path, cache)
    except OSError as e:
        print(f"Could not write {path}: {e}")
    return result


VULNERS_SEARCH_ID_URL = "https://vulners.com/api/v3/search/id/"
SEARCH_ID_CACHE_BASENAME = "vulners_search_id_cache.json"


def cache_fetched_at(basename, key):
    """When the cached entry ``key`` in DATA_DIR/``basename`` was fetched (a
    ``datetime``), or ``None``. After a ``fetch_*`` call this dates the data it
    returned: a fresh fetch rewrote it, a failed one fell back to it."""
    path = os.path.join(os.path.abspath(os.getenv("DATA_DIR") or os.getcwd()), basename)
    cache = _read_json_cached(path)
    try:
        return datetime.fromisoformat(cache[key]["fetched"])
    except (ValueError, KeyError, TypeError):
        return None


def fetch_cve_document(cve_id, max_age_h=AUDIT_CACHE_MAX_AGE_H):
    """The live Vulners document for one CVE (``GET /api/v3/search/id/?id=``),
    cached in DATA_DIR like ``fetch_audit_cve`` and with the same ``max_age_h``
    rule. ``None`` without an API key or on failure."""
    _local_only("Vulners search/id")
    path = os.path.join(os.path.abspath(os.getenv("DATA_DIR") or os.getcwd()), SEARCH_ID_CACHE_BASENAME)
    loaded = _read_json_cached(path)
    cache = loaded if isinstance(loaded, dict) else {}
    hit = cache.get(cve_id)
    if hit and isinstance(hit, dict) and "fetched" in hit:
        try:
            age_h = (datetime.now() - datetime.fromisoformat(hit["fetched"])).total_seconds() / 3600
        except ValueError:
            age_h = float("inf")
        if age_h < max_age_h and hit.get("result") is not None:
            return hit["result"]
    api_key = os.getenv("VULNERS_API_KEY")
    if not api_key:
        return hit.get("result") if hit else None
    try:
        r = _http_session().get(
            VULNERS_SEARCH_ID_URL, params={"id": cve_id}, headers={"X-Api-Key": api_key}, timeout=60
        )
        r.raise_for_status()
        result = r.json()["data"]["documents"][cve_id]
    except (requests.RequestException, ValueError, KeyError, TypeError) as e:
        print(f"search/id failed for {cve_id}: {e}")
        return hit.get("result") if hit else None
    if not isinstance(result, dict):
        return hit.get("result") if hit else None
    cache = dict(cache)
    cache[cve_id] = {"fetched": datetime.now().isoformat(timespec="seconds"), "result": result}
    try:
        _write_json_cached(path, cache)
    except OSError as e:
        print(f"Could not write {path}: {e}")
    return result


# The fan-out slides' second layer: libraries that depend on the vulnerable
# one. Vulners' ``vulnersosv`` records name one affected library
# (``baseAffectedLibrary``: registry, name, a version or a version range) and
# the packages that pull it in transitively (``transitiveAffectedLibraries``),
# from a dependency snapshot (``snapshot_date``); they cover maven, pypi, npm
# and cargo only. Each source advisory (PYSEC, GHSA, Snyk, …) carries its own
# copy of the same graph, so dependents are counted distinct per registry and
# name. Asked per CVE through search, never through the ~21 GB archive.
VULNERS_SEARCH_LUCENE_URL = "https://vulners.com/api/v3/search/lucene/"
VULNERSOSV_CACHE_BASENAME = "vulners_vulnersosv_cache.json"
VULNERSOSV_FIELDS = ["id", "cvelist", "href", "snapshot_date", "baseAffectedLibrary", "transitiveAffectedLibraries"]
VULNERSOSV_MAX_DOCS = 2000      # pages of 100; a CVE with more is cut here and says so
VULNERSOSV_REGISTRIES = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "cargo": "crates.io"}


def fetch_vulnersosv(cve_id, max_age_h=AUDIT_CACHE_MAX_AGE_H):
    """The ``vulnersosv`` records naming one CVE (``type:vulnersosv AND
    cvelist:<id>``), trimmed to ``VULNERSOSV_FIELDS``; cached in DATA_DIR with
    ``fetch_audit_cve``'s ``max_age_h`` rule. Returns ``{"docs", "total"}``
    (``total`` as search reports it, which exceeds ``len(docs)`` only past
    ``VULNERSOSV_MAX_DOCS``), or ``None`` without an API key or on failure."""
    _local_only("Vulners vulnersosv search")
    path = os.path.join(os.path.abspath(os.getenv("DATA_DIR") or os.getcwd()), VULNERSOSV_CACHE_BASENAME)
    loaded = _read_json_cached(path)
    cache = loaded if isinstance(loaded, dict) else {}
    hit = cache.get(cve_id)
    if hit and isinstance(hit, dict) and "fetched" in hit:
        try:
            age_h = (datetime.now() - datetime.fromisoformat(hit["fetched"])).total_seconds() / 3600
        except ValueError:
            age_h = float("inf")
        if age_h < max_age_h and hit.get("result") is not None:
            return hit["result"]
    api_key = os.getenv("VULNERS_API_KEY")
    if not api_key:
        return hit.get("result") if hit else None

    def _fetch_page(skip):
        r = _http_session().post(
            VULNERS_SEARCH_LUCENE_URL,
            json={
                "query": f"type:vulnersosv AND cvelist:{cve_id}",
                "skip": skip,
                "size": 100,
                "fields": VULNERSOSV_FIELDS,
            },
            headers={"X-Api-Key": api_key},
            timeout=60,
        )
        r.raise_for_status()
        return r.json()["data"]

    docs, total = [], 0
    try:
        first = _fetch_page(0)
        total = int(first["total"])
        page0 = [h["_source"] for h in first["search"] if isinstance(h.get("_source"), dict)]
        docs.extend(page0)
        target = min(total, VULNERSOSV_MAX_DOCS)
        if page0 and len(docs) < target:
            skips = list(range(len(docs), target, 100))
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(skips))) as ex:
                for pdata in ex.map(_fetch_page, skips):
                    page = [h["_source"] for h in pdata["search"] if isinstance(h.get("_source"), dict)]
                    if not page:
                        break
                    docs.extend(page)
    except (requests.RequestException, ValueError, KeyError, TypeError) as e:
        print(f"vulnersosv search failed for {cve_id}: {e}")
        return hit.get("result") if hit else None
    result = {"docs": docs, "total": total or 0}
    cache = dict(cache)
    cache[cve_id] = {"fetched": datetime.now().isoformat(timespec="seconds"), "result": result}
    try:
        _write_json_cached(path, cache)
    except OSError as e:
        print(f"Could not write {path}: {e}")
    return result


def _library_range(lib):
    """``"1.0.7 – 1.1.0"``, ``"≥ 2.0"``, ``"0.6.0"``: the versions one
    ``vulnersosv`` library entry covers."""
    if lib.get("version"):
        return str(lib["version"])
    lo, hi = lib.get("versionStartIncluding"), lib.get("versionEndIncluding") or lib.get("versionEndExcluding")
    if lo and hi:
        return f"{lo} – {hi}" if lib.get("versionEndIncluding") else f"{lo} – <{hi}"
    if hi:
        return f"≤ {hi}" if lib.get("versionEndIncluding") else f"< {hi}"
    return f"≥ {lo}" if lo else "any"


def library_dependents(result):
    """The second layer, from a ``fetch_vulnersosv`` result: per affected
    library, the distinct packages that depend on it.

    Returns ``(rows, totals)``: ``rows`` sorted by dependents, each
    ``{"registry", "name", "ranges": [affected versions], "span": their
    envelope as text, "dependents": n, "advisories": n}``; ``totals`` = ``{"libraries", "dependents" (distinct
    across libraries), "registries": {registry: dependents}, "snapshot",
    "truncated"}``. ``([], None)`` when there are no records."""
    docs = (result or {}).get("docs") or []
    per, everyone, snapshots = {}, set(), set()
    for d in docs:
        base = d.get("baseAffectedLibrary") or {}
        if not base.get("name"):
            continue
        key = (str(base.get("registry") or "?").lower(), base["name"])
        row = per.setdefault(key, {"ranges": set(), "versions": set(), "dependents": set(), "advisories": set()})
        row["ranges"].add(_library_range(base))
        row["versions"].update(v for v in (base.get("version"), base.get("versionStartIncluding"),
                                           base.get("versionEndIncluding"), base.get("versionEndExcluding"))
                               if v and _version_tuple(v) is not None)
        row["advisories"].add(d.get("href") or d.get("id"))
        for lib in d.get("transitiveAffectedLibraries") or []:
            if isinstance(lib, dict) and lib.get("name"):
                dep = (str(lib.get("registry") or key[0]).lower(), lib["name"])
                if dep != key:
                    row["dependents"].add(dep)
                    everyone.add(dep)
        if d.get("snapshot_date"):
            snapshots.add(d["snapshot_date"])
    if not per:
        return [], None
    def span(r):
        # The advisories' ranges overlap (one per source), so the slide shows
        # their envelope: lowest to highest version any of them names.
        vs = sorted(r["versions"], key=_version_tuple)
        if not vs or len(r["ranges"]) == 1:
            return next(iter(r["ranges"])) if len(r["ranges"]) == 1 else "any"
        return vs[0] if vs[0] == vs[-1] else f"{vs[0]} – {vs[-1]}"

    rows = [{"registry": reg, "name": name, "ranges": sorted(r["ranges"]), "span": span(r),
             "dependents": len(r["dependents"]), "advisories": len(r["advisories"])}
            for (reg, name), r in per.items()]
    rows.sort(key=lambda r: (-r["dependents"], r["registry"], r["name"]))
    registries = collections.Counter(reg for reg, _ in everyone)
    totals = {"libraries": len(rows), "dependents": len(everyone), "registries": dict(registries),
              "snapshot": max(snapshots) if snapshots else None,
              "truncated": (result.get("total") or 0) > len(docs)}
    return rows, totals


# What the dependents' *current* releases do about the vulnerable library, for
# the library-dependents slide. The vulnersosv graph says which versions of
# each dependent admit an affected version and nothing else — no edge, no
# depth, no date — so the rest comes from PyPI's own metadata for each
# package: its latest release, that release's ``requires_dist``, and the
# release history. PyPI only (the slide is skipped for other registries).
PYPI_JSON_URL = "https://pypi.org/pypi/{}/json"
PYPI_CACHE_BASENAME = "pypi_project_cache.json"
# state -> label on the slide, in the order the bar stacks them
LIBDEPS_STATES = {
    "pinned": "current release pins an affected version itself",
    "held": "current release held by another package's pin",
    "admits": "current release admits a fixed build",
    "left_after": "left the affected range after the fix",
    "left_before": "left the affected range before the fix",
    "unknown": "current release in range, route not in the metadata",
}


def fetch_pypi_projects(names, max_age_h=AUDIT_CACHE_MAX_AGE_H):
    """PyPI's JSON for each of ``names``, trimmed to ``{"latest", "requires_dist",
    "releases": {version: [first upload day, yanked]}}``; one DATA_DIR cache with
    ``fetch_audit_cve``'s ``max_age_h`` rule per project. A project PyPI does
    not answer for is left out."""
    _local_only("PyPI project metadata")
    path = os.path.join(os.path.abspath(os.getenv("DATA_DIR") or os.getcwd()), PYPI_CACHE_BASENAME)
    loaded = _read_json_cached(path)
    cache = dict(loaded) if isinstance(loaded, dict) else {}

    def fresh(hit):
        try:
            return (datetime.now() - datetime.fromisoformat(hit["fetched"])).total_seconds() / 3600 < max_age_h
        except (KeyError, TypeError, ValueError):
            return False

    def get(name):
        try:
            r = _http_session().get(PYPI_JSON_URL.format(name), timeout=30)
            r.raise_for_status()
            j = r.json()
            releases = {v: [min(f["upload_time_iso_8601"] for f in files)[:10], all(f.get("yanked") for f in files)]
                        for v, files in j["releases"].items() if files}
            return name, {"latest": j["info"]["version"], "requires_dist": j["info"].get("requires_dist") or [],
                          "releases": releases}
        except (requests.RequestException, ValueError, KeyError, TypeError) as e:
            print(f"PyPI metadata failed for {name}: {e}")
            return name, None

    todo = [n for n in names if not (isinstance(cache.get(n), dict) and fresh(cache[n]))]
    if todo:
        with concurrent.futures.ThreadPoolExecutor(16) as ex:
            for name, result in ex.map(get, todo):
                if result is not None:
                    cache[name] = {"fetched": datetime.now().isoformat(timespec="seconds"), "result": result}
        try:
            _write_json_cached(path, cache)
        except OSError as e:
            print(f"Could not write {path}: {e}")
    return {n: cache[n]["result"] for n in names if isinstance(cache.get(n), dict) and cache[n].get("result")}


def library_dependents_status(result, projects=None):
    """Each dependent in a ``fetch_vulnersosv`` result, classified by what its
    current PyPI release does (``LIBDEPS_STATES``).

    A version of a package is *affected* when the graph lists it (the base
    library's own ranges for the base library). A requirement is judged by the
    release a fresh resolve picks under it — the highest it admits — so
    ``Brotli>=1.0,<=1.2.0`` holds even though 1.0.0–1.0.6 sit outside the
    affected range. The current release ``L`` of a dependent the graph still
    lists is ``pinned`` when such a pick on a base library is affected,
    ``held`` when that is true of a requirement on another listed dependent
    instead (a dependent whose current release is itself ``admits`` does not
    hold), ``admits`` when every pick is clear (a fresh resolve gets a fixed
    build; anything locked or built earlier keeps the old one), and
    ``unknown`` when ``L`` names none of them. A dependent
    whose current release is outside its listed range ``left_after`` or
    ``left_before`` the fix, by the day its first release past the range was
    uploaded against the day the base library's fix was. ``projects`` is
    ``fetch_pypi_projects``' result (fetched here when omitted).

    Returns ``(rows, info)`` — rows ``{"name", "latest", "uploaded", "state",
    "spec", "via", "root", "left_on"}`` (``root``: the package whose own pin
    holds a ``pinned``/``held`` one), info ``{"base": {name: {"fixed",
    "fixed_on"}}, "snapshot", "fetched"}`` — or ``([], None)`` when the result
    is not all PyPI or PyPI did not answer."""
    from packaging.requirements import InvalidRequirement, Requirement
    from packaging.utils import canonicalize_name
    from packaging.version import InvalidVersion, Version

    def ver(v):
        try:
            return Version(str(v))
        except InvalidVersion:
            return None

    def span(lib):
        if lib.get("version"):
            v = ver(lib["version"])
            return (v, v, True)
        return (ver(lib.get("versionStartIncluding")) if lib.get("versionStartIncluding") else None,
                ver(lib.get("versionEndIncluding") or lib.get("versionEndExcluding")),
                bool(lib.get("versionEndIncluding")))

    docs = (result or {}).get("docs") or []
    ranges, base_names, snapshots = collections.defaultdict(list), set(), set()
    for d in docs:
        base = d.get("baseAffectedLibrary") or {}
        if not base.get("name"):
            continue
        if str(base.get("registry") or "").lower() != "pypi":
            return [], None
        b = canonicalize_name(base["name"])
        base_names.add(b)
        ranges[b].append(span(base))
        for lib in d.get("transitiveAffectedLibraries") or []:
            if isinstance(lib, dict) and lib.get("name"):
                ranges[canonicalize_name(lib["name"])].append(span(lib))
        if d.get("snapshot_date"):
            snapshots.add(d["snapshot_date"])
    if not base_names:
        return [], None
    if projects is None:
        projects = fetch_pypi_projects(sorted(ranges))
    projects = {canonicalize_name(k): v for k, v in (projects or {}).items()}
    if not projects:
        return [], None

    def affected(name, v):
        for lo, hi, incl in ranges[name]:
            if v is None or hi is None:
                continue
            if (lo is None or v >= lo) and (v <= hi if incl else v < hi):
                return True
        return False

    def releases(name):
        out = []
        for v, (day, yanked) in (projects.get(name) or {}).get("releases", {}).items():
            pv = ver(v)
            if pv is not None and not yanked:
                out.append((pv, day))
        return sorted(out)

    def ends(name):
        return max((hi for _, hi, _ in ranges[name] if hi is not None), default=None)

    # The fix: the base library's first release past every affected range.
    base_info = {}
    for b in base_names:
        top = ends(b)
        after = [(v, day) for v, day in releases(b) if not v.is_prerelease and top is not None and v > top
                 and not affected(b, v)]
        base_info[b] = {"fixed": str(after[0][0]) if after else None, "fixed_on": after[0][1] if after else None}
    fix_day = min((i["fixed_on"] for i in base_info.values() if i["fixed_on"]), default=None)

    def best(name, spec):
        """The release a fresh resolve picks under ``spec``: the highest it
        admits (pre-releases only when it admits nothing else)."""
        vs = [v for v, _ in releases(name) if spec.contains(v, prereleases=True)]
        final = [v for v in vs if not v.is_prerelease]
        return max(final or vs, default=None)

    by_name, busy = {}, set()

    def clear(name, spec):
        """Does a fresh resolve of ``spec`` get a release of ``name`` that is
        clear of the base library — one the graph does not list, or (for a
        dependent) its current release when that one admits a fixed build?"""
        v = best(name, spec)
        if v is None or not affected(name, v):
            return True
        if name in base_names or name not in projects:
            return False
        row = classify(name)
        return row is not None and row["state"] == "admits" and ver(row["latest"]) == v

    def classify(name):
        if name in by_name or name in busy:
            return by_name.get(name)
        p = projects.get(name)
        if not p:
            return None
        busy.add(name)
        latest = ver(p["latest"])
        uploaded = (p["releases"].get(p["latest"]) or [None])[0]
        row = {"name": name, "latest": p["latest"], "uploaded": uploaded, "state": None, "spec": "",
               "via": None, "root": None, "left_on": None}
        if not affected(name, latest):
            top = ends(name)
            past = [day for v, day in releases(name) if top is not None and v > top and not affected(name, v)]
            row["left_on"] = past[0] if past else uploaded
            row["state"] = "left_after" if fix_day and row["left_on"] and row["left_on"] >= fix_day else "left_before"
        else:
            reqs = []
            for s in p["requires_dist"]:
                try:
                    r = Requirement(s)
                except InvalidRequirement:
                    continue
                if canonicalize_name(r.name) in ranges and canonicalize_name(r.name) != name:
                    reqs.append(r)
            direct = [r for r in reqs if canonicalize_name(r.name) in base_names]
            hubs = [r for r in reqs if r not in direct]
            blocked_direct = [r for r in direct if not clear(canonicalize_name(r.name), r.specifier)]
            blocked_hub = [r for r in hubs if not clear(canonicalize_name(r.name), r.specifier)]
            if blocked_direct:
                row["state"], row["spec"] = "pinned", str(blocked_direct[0]).split(";")[0]
            elif blocked_hub:
                row["state"], row["via"] = "held", canonicalize_name(blocked_hub[0].name)
                row["spec"] = str(blocked_hub[0]).split(";")[0]
            elif reqs:
                row["state"], row["spec"] = "admits", str((direct or reqs)[0]).split(";")[0]
            else:
                row["state"] = "unknown"
        busy.discard(name)
        by_name[name] = row
        return row

    rows = [r for r in (classify(n) for n in sorted(n for n in ranges if n not in base_names)) if r]

    def root(row, seen=()):
        # Up the chain of holding packages to the one that pins the base
        # library itself — or to a hub that has since left the range, when
        # what holds the row is its pin on an older release of that hub.
        if row["state"] == "pinned":
            return row["name"]
        hub = by_name.get(row["via"])
        if hub is None or hub["state"] not in ("pinned", "held") or hub["name"] in seen:
            return row["via"]
        return root(hub, seen + (row["name"],))

    for row in rows:
        if row["state"] in ("pinned", "held"):
            row["root"] = root(row)
    fetched = [cache_fetched_at(PYPI_CACHE_BASENAME, n) for n in ranges]
    info = {"base": base_info, "fix_day": fix_day, "snapshot": max(snapshots) if snapshots else None,
            "fetched": min((t for t in fetched if t), default=None)}
    return rows, info


def nvd_cpe_matches(doc):
    """NVD's vulnerable ``cpeMatch`` entries (``criteria``, ``versionStartIncluding``,
    ``versionEndExcluding``, …) from a Vulners CVE document's
    ``cpeConfigurations.nvdCpeConfiguration``."""
    configs = ((doc or {}).get("cpeConfigurations") or {}).get("nvdCpeConfiguration") or []
    return [c for conf in configs for node in conf.get("nodes") or [] for c in node.get("cpeMatch") or []
            if isinstance(c, dict) and c.get("vulnerable")]


def _version_tuple(text):
    """Leading dotted number of a version string (epoch dropped), padded to three parts."""
    mv = re.match(r"(?:\d+:)?(\d+(?:\.\d+)*)", text or "")
    if not mv:
        return None
    parts = [int(x) for x in mv.group(1).split(".")]
    return tuple(parts + [0] * (3 - len(parts)))


def _audit_distro_pairs(distro):
    """Expand an ``audit/cve`` ``distro`` array into ``(family, release)`` pairs.

    ``affectedPackages`` entries frequently span multiple releases or sibling
    distro families in one list (e.g. ``["opensuse-leap", "opensuse-leap-16.0",
    "sles", "sles-16.0", "sles-sap", "sles-sap-16.0"]`` or ``["alpine",
    "alpine-3.23", "alpine-3.24"]``). Taking only ``distro[0]`` and
    ``distro[1]`` silently drops every other family and release in the list.
    """
    toks = [t for t in (distro or []) if t]
    if not toks:
        return []
    # A token is a family if it is a known family or serves as a ``<fam>-``
    # prefix for another token in the same list.
    families = []
    fam_set = set()
    for t in toks:
        if t in FANOUT_PRODUCTS or any(other != t and other.startswith(t + "-") for other in toks):
            if t not in fam_set:
                families.append(t)
                fam_set.add(t)
    rels_by_fam = collections.defaultdict(list)
    for t in toks:
        if t in fam_set:
            continue
        # Longest matching family prefix wins (e.g. ``sles-sap-16.0`` -> ``sles-sap``, not ``sles``).
        matches = [f for f in families if t.startswith(f + "-")]
        if matches:
            rels_by_fam[max(matches, key=len)].append(t)
        else:
            families.append(t)
            fam_set.add(t)
    pairs = []
    for f in families:
        if rels_by_fam[f]:
            for r in rels_by_fam[f]:
                pairs.append((f, r))
        else:
            pairs.append((f, f))
    return pairs


def fanout_cpe_mismatch(audit_result, cpe_matches):
    """The fixed downstream builds of the CPE's own product that NVD's version
    ranges still match as vulnerable — fixes backported onto an older upstream
    version. Only packages named after the CPE product (``php``, ``php8.4``,
    ``php-8.2``, ``php82``, …) with a ``<fixed`` range are compared.

    Returns ``{"product", "ranges": [(start or None, end)], "builds": n,
    "matched": [{"family", "release", "package", "fixed"}]}``, or ``None``
    when there is nothing to compare."""
    ranges, products = [], set()
    for c in cpe_matches or []:
        parts = str(c.get("criteria") or "").split(":")
        end = _version_tuple(c.get("versionEndExcluding"))
        if len(parts) < 5 or end is None:
            continue
        products.add(parts[4])
        ranges.append((c.get("versionStartIncluding"), c["versionEndExcluding"]))
    if len(products) != 1 or not audit_result:
        return None
    product = products.pop()

    def in_nvd_range(v):
        return any((start is None or _version_tuple(start) <= v) and v < _version_tuple(end)
                   for start, end in ranges)

    builds, matched = set(), []
    for p in audit_result.get("affectedPackages") or []:
        name = str(p.get("name") or "").lstrip("*")
        rng = str(p.get("range") or "").strip()
        if (not name or re.sub(r"[-_.]?\d[\d.]*$", "", name.lower()) != product
                or not rng.startswith("<") or rng.startswith("<=") or rng == "<0"):
            continue
        pairs = _audit_distro_pairs(p.get("distro"))
        if not pairs:
            reg = p.get("registry") or "?"
            pairs = [(reg, reg)]
        fixed = re.sub(r"^\d+:", "", rng[1:])
        v = _version_tuple(fixed)
        if v is None:
            continue
        for family, release in pairs:
            if (family, release, name, fixed) in builds:
                continue
            builds.add((family, release, name, fixed))
            if in_nvd_range(v):
                matched.append({"family": family, "release": release, "package": name, "fixed": fixed})
    return {"product": product, "ranges": ranges, "builds": len(builds), "matched": matched}


def fanout_packages(audit_result):
    """Downstream package updates per product, from an ``audit/cve`` result.

    One update = one package name on one product release; the same package
    listed under two advisories (a vendor's own id and OSV's mirror, or a
    ``*source`` entry from DEBIANCVE alongside its unprefixed OSV mirror) is
    one update. Only entries that name a fixed version count (``_audit_is_fix``):
    ``affectedPackages`` also carries OSV's enumerated affected builds (``=x``),
    Chainguard/Wolfi's not-affected sentinel (``<0``), and releases with no fix
    yet (``<=x``, a bare ``>=x``), which are not rebuilds. Returns ``(rows,
    totals)``: ``rows`` sorted by updates, each ``{"product", "updates",
    "releases", "advisories", "packages": [base names by frequency]}``;
    ``totals`` = ``{"updates", "products", "releases", "advisories"}``.
    """
    per = {}
    all_releases, all_advisories, all_updates = set(), set(), set()
    for p in (audit_result or {}).get("affectedPackages") or []:
        if not isinstance(p, dict) or not p.get("name") or not _audit_is_fix(p.get("range")):
            continue
        pkg_name = str(p["name"]).lstrip("*")
        if not pkg_name:
            continue
        pairs = _audit_distro_pairs(p.get("distro"))
        if not pairs:
            pairs = [(None, p.get("registry") or "?")]
        adv = _fanout_route_advisory(p.get("id"))
        base_pkg = _PKG_VARIANT_SUFFIX.sub("", pkg_name)
        for family, release in pairs:
            if family:
                product = FANOUT_PRODUCTS.get(family, family)
            else:
                product = FANOUT_REGISTRIES.get(p.get("registry"), f"{p.get('registry') or 'other'} packages")
            row = per.setdefault(product, {"updates": set(), "releases": set(), "advisories": set(),
                                           "packages": collections.Counter()})
            update = (release, pkg_name)
            if update not in row["updates"]:
                row["updates"].add(update)
                row["packages"][base_pkg] += 1
            row["releases"].add(release)
            row["advisories"].add(adv)
            all_updates.add((product,) + update)
            all_releases.add((product, release))
            all_advisories.add(adv)
    # Vendor advisories reach audit/cve only as ``affectedCpe`` configurations.
    # A vendor's own products count one update per product line × fixed
    # version (``versionEndExcluding``; an entry naming no fixed version is not
    # a fix, as above). Microsoft's Azure Linux / CBL-Mariner CPEs are distro
    # packages and join an Azure Linux package row instead — unless
    # ``affectedPackages`` already gave one, so nothing counts twice.
    distro_rows = set(per)
    ms_distro_re = re.compile(r"(" + "|".join(_FANOUT_MS_DISTRO) + r")_(.+?)(?:_\d[\w.+~-]*)?$")
    for adv in (audit_result or {}).get("affectedCpe") or []:
        vendor = FANOUT_VENDOR_ADVISORIES.get((adv or {}).get("type"))
        if not vendor:
            continue
        configs = (adv.get("cpeConfigurations") or {}).get("vulnersCpeConfiguration") or []
        for match in (c for conf in configs for node in conf.get("nodes") or [] for c in node.get("cpeMatch") or []):
            fixed = match.get("versionEndExcluding")
            parts = str(match.get("criteria") or "").split(":")
            if not match.get("vulnerable") or not fixed or len(parts) < 5:
                continue
            name = parts[4]
            mdist = ms_distro_re.match(name) if adv["type"] == "mscve" else None
            if mdist:
                family, release = _FANOUT_MS_DISTRO[mdist.group(1)]
                product = FANOUT_PRODUCTS[family]
                if product in distro_rows:
                    continue
                pkg, update, kind = mdist.group(2), (release, mdist.group(2)), "package"
            else:
                line = _fanout_vendor_product(name)
                product, release, pkg, update, kind = vendor, line, re.sub(r"\s+\d.*$", "", line) or line, \
                    (line, fixed), "vendor"
            row = per.setdefault(product, {"updates": set(), "releases": set(), "advisories": set(),
                                           "packages": collections.Counter(), "kind": kind})
            if update not in row["updates"]:
                row["updates"].add(update)
                row["packages"][pkg] += 1
            row["releases"].add(release)
            row["advisories"].add(adv["id"])
            all_updates.add((product,) + update)
            all_releases.add((product, release))
            all_advisories.add(adv["id"])
    rows = [{
        "product": product, "updates": len(r["updates"]), "releases": len(r["releases"]),
        "advisories": len(r["advisories"]), "kind": r.get("kind", "package"),
        # Ties broken by shorter name, then alphabetically: keeps canonical names
        # (``dotnet10``, ``brotli``) ahead of verbose subpackages and stays deterministic.
        "packages": [n for n, _ in sorted(r["packages"].items(), key=lambda kv: (-kv[1], len(kv[0]), kv[0]))],
    } for product, r in per.items()]
    rows.sort(key=lambda r: (-r["updates"], r["product"]))
    totals = {"updates": len(all_updates), "products": len(rows), "releases": len(all_releases),
              "advisories": len(all_advisories),
              "vendor_updates": sum(r["updates"] for r in rows if r["kind"] == "vendor")}
    return rows, totals


# ``affectedCpe`` document type -> vendor, for the vendors whose advisories
# list fixed versions of their own products. Upstream projects and
# aggregators (cve, github, pypa, snyk, mend, veracode, openssl, curl, nginx)
# restate the upstream fix, and Red Hat is already in ``affectedPackages``.
FANOUT_VENDOR_ADVISORIES = {
    "mscve": "Microsoft", "paloalto": "Palo Alto Networks", "f5": "F5", "broadcom": "Broadcom",
    "ibm": "IBM", "hpe": "HPE", "cisco": "Cisco", "fortinet": "Fortinet", "juniper": "Juniper",
    "citrix": "Citrix", "vmware": "VMware", "siemens": "Siemens", "sap": "SAP",
    "sick": "SICK", "elastic": "Elastic",
}
_FANOUT_MS_DISTRO = {
    "azl3": ("azurelinux", "azurelinux-3.0"),
    "azl4": ("azurelinux", "azurelinux-4.0"),
    "cbl2": ("azurelinux", "cbl-mariner-2.0"),
}
_FANOUT_VENDOR_WORDS = {".net": ".NET", "powershell": "PowerShell", "visual": "Visual", "studio": "Studio",
                        "pan-os": "PAN-OS", "microsoft": ""}


def _fanout_vendor_product(cpe_product):
    """A product line as a vendor advisory names it in its CPE, readable and
    with Microsoft's per-OS/per-arch splits folded: ``.net_10.0_installed_on_linux``
    -> ``.NET 10.0``, ``windows_11_26h2_for_arm64-based_systems`` -> ``windows 11 26h2``,
    ``microsoft_visual_studio_2026_version_18.11`` -> ``Visual Studio 2026 18.11``."""
    cleaned = cpe_product.replace("\\", "")
    cleaned = re.sub(r"(_installed_on_.*|_for_(?:arm64|x64|x86)-based_systems)$", "", cleaned)
    words = cleaned.replace("_version_", "_").split("_")
    out = [_FANOUT_VENDOR_WORDS.get(w, w) for w in words]
    return " ".join(w for w in out if w)


def _audit_is_fix(rng):
    """True when an ``affectedPackages`` range names a fixed version: a strict
    upper bound (``<x``, ``>=a,<b``, FreeBSD's ``<x,epoch``). ``=x`` is one
    affected build; ``<=x`` and a bare ``>=x`` mean no fixed version yet; a
    bare ``<0`` is Chainguard/Wolfi's OSV encoding for not-affected."""
    return any(
        (s := part.strip()).startswith("<") and not s.startswith("<=") and s != "<0"
        for part in str(rng or "").split(",")
    )


def _fanout_route_advisory(adv_id):
    """Canonical advisory id for an ``affectedPackages`` entry: OSV mirrors and
    Red Hat's per-CVE suffixes collapse onto the vendor's own id."""
    rid = str(adv_id or "").upper()
    rid = rid[4:] if rid.startswith("OSV:") else rid
    mr = _FANOUT_RHSA.match(rid)
    if mr:
        return mr.group(1)
    rid = re.sub(r"^DEBIAN:", "", rid)
    rid = re.sub(r":[0-9A-F]{5}$", "", rid)
    return rid


# ── Fix status: one CVE, which affected releases have the fix ────────────────
# The fan-out slide counts rebuilt packages; this one asks the question after
# it — of the releases each vendor lists as affected, which have shipped a fix.
# ``audit/cve`` cannot answer it (for this CVE it carries Debian only, and lists
# fixed ranges, not open ones), so the table below is HAND-ASSEMBLED from each
# vendor's own tracker on FIXSTATUS_CHECKED: Debian security tracker (via
# Vulners DEBIANCVE + DSA-6528-1), ubuntu.com/security/cves/<id>.json, Red Hat
# hydra securitydata, suse.com/security/cve/<id>.html, OSV AZL-97814 (Azure
# Linux) and BELL-CVE-2026-80521 (Alpaquita). A release counts once, as its
# vendor lists it (SUSE lists modules on one kernel as separate products);
# "fixed" means a fixed package is published, anything else is "vulnerable".
# Re-check the trackers and update the table, not the slide, to refresh it.
FIXSTATUS_CVE = "CVE-2026-80521"
FIXSTATUS_CHECKED = "2026-09-30"
FIXSTATUS_EVENTS = [          # (date, what) — from the kernel CNA, THN and the PoC repo
    ("2026-08-06", "fixed upstream"),
    ("2026-08-26", "CVE published"),
    ("2026-09-22", "container-escape exploit public"),
]
# (vendor, release, state, detail)
FIXSTATUS_RELEASES = [
    ("Ubuntu", "22.04 LTS", "vulnerable", "11 kernels needed"),
    ("Ubuntu", "24.04 LTS", "vulnerable", "31 needed, 1 pending"),
    ("Ubuntu", "26.04 LTS", "vulnerable", "13 needed, generic pending"),
    ("SUSE", "SLES 16.0", "vulnerable", ""),
    ("SUSE", "SLES 16.1", "vulnerable", ""),
    ("SUSE", "SLES for SAP 16.0", "vulnerable", ""),
    ("SUSE", "SLES for SAP 16.1", "vulnerable", ""),
    ("SUSE", "SLE HA 16.0", "vulnerable", ""),
    ("SUSE", "SLE HA 16.1", "vulnerable", ""),
    ("SUSE", "SL Micro 6.2", "vulnerable", ""),
    ("SUSE", "Leap 16.0", "vulnerable", ""),
    ("Debian", "12 bookworm", "vulnerable", "6.1, no upstream fix"),
    ("Debian", "13 trixie", "fixed", "6.12.111-1, DSA-6528-1 (Sep 29)"),
    ("Debian", "14 forky", "fixed", "7.1.10-1"),
    ("BellSoft Alpaquita", "23", "vulnerable", "6.1, no upstream fix"),
    ("BellSoft Alpaquita", "25", "fixed", "6.12.111-r0"),
    ("BellSoft Alpaquita", "stream", "fixed", "6.18.53-r0"),
    ("Red Hat", "RHEL 10", "vulnerable", "Affected, no erratum"),
    ("Azure Linux", "3.0", "vulnerable", "6.6, no upstream fix"),
]
# The day each fixed release got its fix, for the timeline version of the
# slide. Debian: tracker.debian.org news — trixie by DSA-6528-1 into
# stable-security; forky when 7.1.12-1 MIGRATED to testing (7.1.10-1 reached
# unstable on Aug 24 but never migrated itself). Alpaquita: the ``t:`` build
# timestamp of linux-lts in the release's APKINDEX on packages.bell-sw.com.
FIXSTATUS_FIXED_ON = {
    ("Debian", "14 forky"): "2026-09-03",
    ("BellSoft Alpaquita", "stream"): "2026-09-25",
    ("BellSoft Alpaquita", "25"): "2026-09-28",
    ("Debian", "13 trixie"): "2026-09-29",
}
# Releases the same trackers mark not affected (older kernels, before 6.10 and
# before the 6.1.141 / 6.6.93 backports).
FIXSTATUS_NOT_AFFECTED = "RHEL 6–9, SLES 12 / 15, openSUSE Leap 15, Ubuntu 14.04–20.04"
# Upstream stable branches, from the kernel CNA's affected ranges.
FIXSTATUS_UPSTREAM_FIXED = ["6.12.111", "6.18.53", "7.1.10", "7.2"]
FIXSTATUS_UPSTREAM_OPEN = ["6.1 (≥ 6.1.141)", "6.6 (≥ 6.6.93)"]

# Further CVEs for the fix-status TIMELINE slide only, one picture each
# (``…_fanout_status_timeline_<cve-id lower>_slide.png``). Same rules as the
# table above: HAND-ASSEMBLED from each vendor's tracker on ``checked``, a
# release counted as its vendor lists it, "fixed" = a fixed package published.
# Keys mirror the FIXSTATUS_* constants; ``what`` names the bug in the
# subtitle, ``fix_labels`` shortens the label of several releases fixed by one
# vendor on one day, ``open_names`` shortens a vendor's open list in the right
# margin, ``note`` is the italic line under it, ``sources`` the footer.
#
# CVE-2026-98432 (ipv4 SYN-ACK inet_opt use-after-free, CVSS 9.8), checked
# 2026-11-02 against: Debian security tracker + tracker.debian.org news
# (DSA-6568-1 Oct 16, DLA-4841-1 Oct 17, forky by 7.2.11-1's testing migration
# Oct 18 — 7.2.10-1, the first fixed upload, never migrated itself);
# ubuntu.com CVE JSON (main ``linux`` package: "pending" = fixed kernel built,
# not yet released, so vulnerable; ESM releases listed as Ubuntu lists them;
# 14.04 not affected); Red Hat hydra (RHSA-2026:93412–93415, Nov 1; RHEL 9's
# kernel-rt still "Affected"; RHEL 6/7 not affected); suse.com CVE page +
# announcement release dates (products under general or LTSS support, Server /
# SAP / Micro / Leap only — modules and extensions on the same kernel left
# out, as are EOL products such as Leap 15.x); OSV BELL-CVE-2026-98432 with
# APKINDEX build times (Alpaquita); OSV AZL-108246 + packages.microsoft.com
# file dates (Azure Linux, kernel-6.6.159.1-1); Amazon ALAS (AL2 4.14/5.4/
# 5.10/5.15 and AL2023 6.1/6.12/6.18, all streams fixed by Oct 30).
FIXSTATUS_EXTRA = [dict(
    cve="CVE-2026-98432",
    what="Linux kernel ipv4 SYN-ACK use-after-free, CVSS 9.8",
    checked="2026-11-02",
    events=[
        ("2026-10-01", "fixed upstream"),
        ("2026-10-15", "CVE published"),
        ("2026-10-29", "public exploits on GitHub"),
    ],
    releases=[
        ("Ubuntu", "16.04 ESM", "vulnerable", "needed"),
        ("Ubuntu", "18.04 ESM", "vulnerable", "needed"),
        ("Ubuntu", "20.04 ESM", "vulnerable", "needed"),
        ("Ubuntu", "22.04 LTS", "vulnerable", "5.15.0-203.213 pending"),
        ("Ubuntu", "24.04 LTS", "vulnerable", "6.8.0-149.149 pending"),
        ("Ubuntu", "26.04 LTS", "vulnerable", "7.0.0-43.43 pending"),
        ("Ubuntu", "26.10", "vulnerable", "7.3.0-10.10 pending"),
        ("SUSE", "SLES 16.0", "fixed", "SUSE-SU-2026:24437-1"),
        ("SUSE", "SLES for SAP 16.0", "fixed", "SUSE-SU-2026:24446-1"),
        ("SUSE", "SL Micro 6.2", "fixed", "SUSE-SU-2026:24386-1"),
        ("SUSE", "Leap 16.0", "fixed", "openSUSE-SU-2026:22167-1"),
        ("SUSE", "SLES 15 SP4-LTSS", "fixed", "SUSE-SU-2026:4937-1"),
        ("SUSE", "SLES 15 SP5-LTSS", "fixed", "SUSE-SU-2026:4936-1"),
        ("SUSE", "SLES 15 SP6-LTSS", "fixed", "SUSE-SU-2026:4934-1"),
        ("SUSE", "SLES for SAP 15 SP4", "fixed", "SUSE-SU-2026:4937-1"),
        ("SUSE", "SLES for SAP 15 SP5", "fixed", "SUSE-SU-2026:4936-1"),
        ("SUSE", "SLES for SAP 15 SP6", "fixed", "SUSE-SU-2026:4934-1"),
        ("SUSE", "SLE Micro 5.4", "fixed", "SUSE-SU-2026:4939-1"),
        ("SUSE", "SLE Micro 5.5", "fixed", "SUSE-SU-2026:4938-1"),
        ("SUSE", "SLES 15 SP7", "vulnerable", "In progress"),
        ("SUSE", "SLES for SAP 15 SP7", "vulnerable", "In progress"),
        ("SUSE", "SL Micro 6.0", "vulnerable", "Affected"),
        ("SUSE", "SL Micro 6.1", "vulnerable", "Affected"),
        ("SUSE", "SLES 12 SP5-LTSS", "vulnerable", "Affected"),
        ("Debian", "12 bookworm", "fixed", "6.1.190-1, DLA-4841-1"),
        ("Debian", "13 trixie", "fixed", "6.12.113-1, DSA-6568-1"),
        ("Debian", "14 forky", "fixed", "7.2.11-1"),
        ("Red Hat", "RHEL 8", "fixed", "RHSA-2026:93414"),
        ("Red Hat", "RHEL 9", "fixed", "RHSA-2026:93412 (kernel-rt open)"),
        ("Red Hat", "RHEL 10", "fixed", "RHSA-2026:93413"),
        ("Amazon Linux", "2", "fixed", "ALAS2-2026-4065, ALAS2KERNEL-*"),
        ("Amazon Linux", "2023", "fixed", "ALAS2023-2026-3365"),
        ("Azure Linux", "3.0", "fixed", "6.6.159.1-1"),
        ("BellSoft Alpaquita", "23", "vulnerable", "6.1, no fixed build"),
        ("BellSoft Alpaquita", "25", "vulnerable", "6.12, no fixed build"),
        ("BellSoft Alpaquita", "stream", "fixed", "6.18.58-r0"),
    ],
    fixed_on={
        ("Debian", "13 trixie"): "2026-10-16",
        ("Debian", "12 bookworm"): "2026-10-17",
        ("Debian", "14 forky"): "2026-10-18",
        ("Azure Linux", "3.0"): "2026-10-20",
        ("BellSoft Alpaquita", "stream"): "2026-10-23",
        ("SUSE", "SLES 16.0"): "2026-10-24",
        ("SUSE", "SLES for SAP 16.0"): "2026-10-24",
        ("SUSE", "SL Micro 6.2"): "2026-10-24",
        ("SUSE", "Leap 16.0"): "2026-10-24",
        ("SUSE", "SLES 15 SP4-LTSS"): "2026-10-29",
        ("SUSE", "SLES 15 SP5-LTSS"): "2026-10-29",
        ("SUSE", "SLES 15 SP6-LTSS"): "2026-10-29",
        ("SUSE", "SLES for SAP 15 SP4"): "2026-10-29",
        ("SUSE", "SLES for SAP 15 SP5"): "2026-10-29",
        ("SUSE", "SLES for SAP 15 SP6"): "2026-10-29",
        ("SUSE", "SLE Micro 5.4"): "2026-10-29",
        ("SUSE", "SLE Micro 5.5"): "2026-10-29",
        ("Amazon Linux", "2"): "2026-10-30",
        ("Amazon Linux", "2023"): "2026-10-30",
        ("Red Hat", "RHEL 8"): "2026-11-01",
        ("Red Hat", "RHEL 9"): "2026-11-01",
        ("Red Hat", "RHEL 10"): "2026-11-01",
    },
    fix_labels={
        ("SUSE", "2026-10-24"): "16.0: SLES, SAP, Micro 6.2, Leap",
        ("SUSE", "2026-10-29"): "15 SP4–SP6 LTSS, SAP, Micro 5.4/5.5",
        ("Amazon Linux", "2026-10-30"): "2, 2023",
        ("Red Hat", "2026-11-01"): "RHEL 8, 9, 10",
    },
    open_names={
        "Ubuntu": ["16.04, 18.04, 20.04 (ESM)", "22.04, 24.04, 26.04 LTS", "26.10"],
        "SUSE": ["SLES / SAP 15 SP7", "SL Micro 6.0, 6.1", "SLES 12 SP5-LTSS"],
    },
    note="Upstream stable is fixed on every branch (5.10.272 … 7.2.10). Ubuntu 22.04–26.10 "
         "have fixed kernels built but not yet released. SUSE: products under general or LTSS "
         "support; modules and EOL releases left out.",
    sources="Status: Debian, Ubuntu, Red Hat and SUSE trackers, OSV, Amazon ALAS · fix dates: advisory "
            "release dates, Debian package tracker, Azure Linux and Alpaquita package repositories",
    sources_wrap=100,
    cve_in_title=True,
    label_gap=2.2,
    label_at={("Amazon Linux", "2026-10-30"): ("2026-10-27", 28.6),
              ("Red Hat", "2026-11-01"): ("2026-10-27", 34.7)},
)]


def fanout_breakdown(references):
    """Distinct downstream records per issuer for one CVE's
    ``enchantments.dependencies.references``. Returns ``{issuer: set(ids)}``."""
    groups = collections.defaultdict(set)
    for ref in references if isinstance(references, list) else ():
        if not isinstance(ref, dict):
            continue
        for rid in ref.get("idList") or []:
            routed = _fanout_route(ref.get("type"), rid)
            if routed:
                groups[routed[0]].add(routed[1])
    return dict(groups)


# ── Exploitation signals vs publication volume ───────────────────────────────
# CISA KEV additions by ``dateAdded`` are set against the monthly publication
# count; the catalog is fetched the way cve_epss_comparison.py does it, once a
# day into DATA_DIR. (The archive's ``wildExploited`` flag was tried as a second
# series on the same chart and dropped: by publication month it says little the
# KEV series does not. It has a slide of its own instead, the same picture with
# the flag dated by its earliest source ``firstSeen`` in place of KEV; see
# ``wild_exploited_by_month``.)
EXPLOIT_START_MONTH = "2024-01"
# The corridor is measured over EXPLOIT_START_MONTH..EXPLOIT_CORRIDOR_THROUGH
# and then held: a later complete month outside it is named as an outlier
# rather than silently widening the band (Sep 2026's 43 KEV additions would
# otherwise have stretched 9–32 to 9–43 and kept "never outside" true by
# definition). Each series gets its own band over the same months. Move this
# forward by hand only to re-baseline.
EXPLOIT_CORRIDOR_THROUGH = "2026-08"
# The growth-trends chart (``_prep_exploitation_trends``) rolls instead: the
# last this-many complete months, plus the running month as a dashed tail. On
# the 1st the anchor month has just closed, so it is exactly this many.
EXPLOIT_TRENDS_MONTHS = 36
# A shorter window for the local-only second copy of that chart and its slide
# (``*_exploitation_trends_24m*``): the same picture over the last two years.
EXPLOIT_TRENDS_MONTHS_SHORT = 24
# The window of the local-only published-month copy
# (``*_exploitation_trends_published.png``): the last year.
EXPLOIT_TRENDS_MONTHS_PUBLISHED = 12
KEV_CATALOG_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CATALOG_BASENAME = "known_exploited_vulnerabilities.json"


def download_cisa_kev(data_dir=None):
    """Path to today's copy of the CISA KEV catalog in ``data_dir`` (DATA_DIR by
    default); re-downloaded once a day, else the local copy is kept. ``None``
    when neither a download nor a local copy is available."""
    import urllib.error
    import urllib.request

    data_dir = os.path.abspath(data_dir or os.getenv("DATA_DIR") or os.getcwd())
    target_path = os.path.join(data_dir, KEV_CATALOG_BASENAME)
    if os.path.exists(target_path):
        if datetime.fromtimestamp(os.path.getmtime(target_path)).date() == datetime.now().date():
            return target_path
    print(f"Downloading CISA KEV catalog from: {KEV_CATALOG_URL}")
    try:
        req = urllib.request.Request(
            KEV_CATALOG_URL, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
        )
        with urllib.request.urlopen(req, timeout=15) as response:
            payload = response.read()
        os.makedirs(data_dir, exist_ok=True)
        with open(target_path, "wb") as out_file:
            out_file.write(payload)
        return target_path
    except Exception as e:  # noqa: BLE001 - any failure falls back to the local copy
        print(f"Failed to download CISA KEV catalog: {e}")
        return target_path if os.path.exists(target_path) else None


def load_cisa_kev_cves(data_dir=None):
    """The set of CVE ids in the CISA KEV catalog (upper-cased), or an empty set
    when the catalog is unavailable. Ported from cve_epss_comparison.py."""
    path = download_cisa_kev(data_dir)
    if not path:
        return set()
    data = _read_json_cached(path)
    if not isinstance(data, dict):
        print(f"Could not read KEV catalog {path}")
        return set()
    return {str(v.get("cveID")).upper().strip() for v in data.get("vulnerabilities", []) if v.get("cveID")}


def kev_additions_by_month(data_dir=None, through=None):
    """``{"YYYY-MM": additions}`` from the CISA KEV catalog's ``dateAdded``, plus
    the catalog's release date; ``({}, None)`` when the catalog is unavailable.
    When ``through`` (``"YYYY-MM-DD"``) is given, entries added after that day
    are excluded so KEV counts match the archive anchor."""
    path = download_cisa_kev(data_dir)
    if not path:
        return {}, None
    data = _read_json_cached(path)
    if not isinstance(data, dict):
        print(f"Could not read KEV catalog {path}")
        return {}, None
    counts = collections.Counter()
    cutoff = through[:10] if through else None
    for vuln in data.get("vulnerabilities", []):
        added = str(vuln.get("dateAdded") or "")
        if len(added) >= 7:
            if cutoff and len(added) >= 10 and added[:10] > cutoff:
                continue
            counts[added[:7]] += 1
    return dict(counts), (data.get("dateReleased") or "")[:10] or None


def _months_between(first, last):
    """Month-start dates from ``first`` ("YYYY-MM") to ``last`` inclusive."""
    cur = datetime.strptime(first, "%Y-%m").date()
    end = datetime.strptime(last, "%Y-%m").date()
    out = []
    while cur <= end:
        out.append(cur)
        cur = (cur + timedelta(days=32)).replace(day=1)
    return out


def wild_exploited_by_month(wild_first_seen, anchor_date):
    """``{"YYYY-MM": CVEs}`` from the archive pass's ``wild_first_seen`` (day →
    CVEs first flagged wildExploited that day), days after the anchor dropped.
    Shaped like ``kev_additions_by_month``'s counts, so it can stand in for them."""
    counts = collections.Counter()
    for day, n in (wild_first_seen or {}).items():
        if day <= anchor_date[:10]:
            counts[day[:7]] += n
    return dict(counts)


def _prep_exploitation(stats, anchor_date, anchor_month_complete=False, exploited=None,
                       months_back=None):
    """Complete months from ``EXPLOIT_START_MONTH`` (or the last
    ``months_back`` complete months when given), their publication counts,
    and CISA KEV additions; ``None`` when the catalog is unavailable. Shared by
    ``plot_exploitation_vs_volume`` and the exploitation slides. ``exploited``
    (``{"YYYY-MM": count}``) replaces the KEV series when given — the Vulners
    wildExploited slide passes ``wild_exploited_by_month`` — and still lands
    under the ``"kev"`` key, so every drawing reads it the same way."""
    anchor = date.fromisoformat(anchor_date[:10])
    last = date(anchor.year, anchor.month, 1)
    if not anchor_month_complete:
        last = (last - timedelta(days=1)).replace(day=1)
    start = EXPLOIT_START_MONTH
    if months_back:
        idx = last.year * 12 + last.month - months_back
        start = f"{idx // 12}-{idx % 12 + 1:02d}"
    months = _months_between(start, last.strftime("%Y-%m"))
    if len(months) < 3:
        return None
    keys = [mo.strftime("%Y-%m") for mo in months]
    pubs = [sum(stats.get(k[5:7], {}).get(k[:4], {}).values()) for k in keys]
    if exploited is not None:
        kev_all, kev_released = exploited, None
        if not kev_all:
            print("No wildExploited dates in the archive; exploitation chart skipped.")
            return None
    else:
        kev_all, kev_released = kev_additions_by_month(through=anchor_date[:10])
        if not kev_all:
            print("CISA KEV catalog unavailable; exploitation charts skipped.")
            return None
    # The running anchor month, when there is one: its count so far, kept out
    # of the complete-month series (titles, ratios, corridor) and drawn only as
    # a dashed tail on the volume slide.
    partial = None
    if not anchor_month_complete:
        pm = date(anchor.year, anchor.month, 1)
        pk = pm.strftime("%Y-%m")
        partial = {
            "month": pm, "key": pk, "through": anchor,
            "pub": sum(stats.get(pk[5:7], {}).get(pk[:4], {}).values()),
            "kev": kev_all.get(pk, 0),
            "x": datetime(pm.year, pm.month, 15),
            "lbl": f"{pm.strftime('%b')} 1\u2013{anchor.day} {anchor.year}",
        }
    kev = [kev_all.get(k, 0) for k in keys]
    base = [v for k, v in zip(keys, kev) if k <= EXPLOIT_CORRIDOR_THROUGH]
    band = (min(base), max(base))
    outliers = [(mo, k, v) for mo, k, v in zip(months, keys, kev)
                if k > EXPLOIT_CORRIDOR_THROUGH and not band[0] <= v <= band[1]]
    return {
        "months": months, "keys": keys, "pubs": pubs, "kev": kev,
        # The corridor (``EXPLOIT_CORRIDOR_THROUGH``) and the complete months
        # after it that fall outside, as (month, key, count).
        "band": band, "band_last_lbl": months[len(base) - 1].strftime("%b %Y"), "outliers": outliers,
        "kev_released": kev_released, "last": last, "partial": partial,
        "x": [datetime(mo.year, mo.month, 15) for mo in months],
        "first_lbl": months[0].strftime("%b %Y"), "last_lbl": months[-1].strftime("%b %Y"),
    }



def robust_log_trend(values):
    """A steady-growth trend for a noisy monthly count, robust to its spikes.

    Fits ``log(count) = a + b·month`` by Theil–Sen (the median of every
    pairwise slope, then the median intercept), so a few outlying months cannot
    tilt it the way they tilt least squares — or stretch it the way they stretch
    a min–max band. The band is the trend × exp(±2σ), σ being the residuals'
    MAD scaled to a standard deviation; a month outside it is an outlier.
    Returns ``None`` for fewer than six months or any month at zero.
    """
    y = np.asarray(values, dtype=float)
    if len(y) < 6 or (y <= 0).any():
        return None
    t = np.arange(len(y), dtype=float)
    ly = np.log(y)
    i, j = np.triu_indices(len(y), k=1)
    b = float(np.median((ly[j] - ly[i]) / (j - i)))
    a = float(np.median(ly - b * t))
    resid = ly - (a + b * t)
    sigma = float(1.4826 * np.median(np.abs(resid - np.median(resid))))
    fit = np.exp(a + b * t)
    lo, hi = fit * np.exp(-2 * sigma), fit * np.exp(2 * sigma)
    return {
        "fit": fit.tolist(), "lo": lo.tolist(), "hi": hi.tolist(),
        "annual": float(np.exp(12 * b)),          # growth multiple per year
        "sigma": sigma,
        "outliers": [k for k in range(len(y)) if not lo[k] <= y[k] <= hi[k]],
    }


def _place_clear(txt, candidates, lines, pad_px=2, inside=None):
    """Move ``txt`` to the first of ``candidates`` where no line runs through it.

    ``candidates`` are ``(xy, xytext, ha, va, text)`` tuples for an annotation
    (``text`` None keeps the current string); ``lines`` are ``(ax, xs, ys)``
    polylines in their axes' data units. The text's box, padded by ``pad_px``,
    is tested against each line sampled densely in display space, and must lie
    within ``inside`` (an axes) when given. The first candidate is kept when
    none is clear.
    """
    fig = txt.figure
    renderer = fig.canvas.get_renderer()
    paths = []
    for ax, xs, ys in lines:
        xs = mdates.date2num(xs) if xs and isinstance(xs[0], (date, datetime)) else np.asarray(xs, float)
        pts = ax.transData.transform(np.column_stack([xs, ys]))
        dense = [pts[0]]
        for a, b in zip(pts[:-1], pts[1:]):
            n = max(2, int(np.hypot(*(b - a)) / 2))
            dense.extend(a + (b - a) * t for t in np.linspace(0, 1, n)[1:])
        paths.append(np.array(dense))

    def clear():
        bb = txt.get_window_extent(renderer).padded(pad_px)
        if inside is not None:
            box = inside.get_window_extent(renderer)
            if bb.x0 < box.x0 or bb.x1 > box.x1 or bb.y0 < box.y0 or bb.y1 > box.y1:
                return False
        return not any(
            ((pts[:, 0] >= bb.x0) & (pts[:, 0] <= bb.x1) & (pts[:, 1] >= bb.y0) & (pts[:, 1] <= bb.y1)).any()
            for pts in paths
        )

    original = txt.get_text()
    for xy, xytext, ha, va, text in list(candidates) + [candidates[0]]:
        txt.xy = xy
        txt.set_position(xytext)
        txt.set_ha(ha)
        txt.set_va(va)
        txt.set_text(original if text is None else text)
        if clear():
            return True
    return False

def _prep_exploitation_trends(stats, anchor_date, anchor_month_complete=False, wild_cve_first_seen=None,
                              months_back=EXPLOIT_TRENDS_MONTHS, cve_published=None):
    """Publications, Vulners wildExploited and CISA KEV per complete month over
    the last ``months_back`` (default ``EXPLOIT_TRENDS_MONTHS``), each as a multiple of its own
    first-calendar-year monthly average, with a robust trend
    (``robust_log_trend``) for the two exploited series. ``None`` without the
    KEV catalog or the archive's wildExploited dates.

    The wildExploited series is the union of the flagged CVEs and the KEV
    catalog, each CVE dated by the earlier of its first ``firstSeen`` and its
    KEV ``dateAdded``, so the wider series always contains the narrower one even
    if the flag ever misses a KEV entry. KEV itself is counted by ``dateAdded``,
    as on the KEV slide. The running month is left out: half a month on an
    index axis reads as a collapse.

    ``cve_published`` (CVE id → publication day, the archive pass's
    ``exploited_cve_published``) adds ``by_published`` to the KEV and wild
    series: the same CVEs counted by the month they were published, months
    with none as ``None`` (a log axis has no zero).
    """
    d = _prep_exploitation(stats, anchor_date, anchor_month_complete, months_back=months_back)
    if d is None or not wild_cve_first_seen:
        return None
    path = download_cisa_kev()
    data = _read_json_cached(path) if path else None
    if not isinstance(data, dict):
        print(f"Could not read KEV catalog {path}")
        return None
    kev_added = {
        str(v["cveID"]).upper().strip(): str(v.get("dateAdded") or "")[:10]
        for v in data.get("vulnerabilities", []) if v.get("cveID")
    }
    union = dict(wild_cve_first_seen)
    for cve, added in kev_added.items():
        if len(added) == 10 and (cve not in union or added < union[cve]):
            union[cve] = added
    wild_by_month = collections.Counter(day[:7] for day in union.values() if day <= anchor_date[:10])
    keys = d["keys"]
    series = {
        "pubs": d["pubs"],
        "wild": [wild_by_month.get(k, 0) for k in keys],
        "kev": d["kev"],
    }
    base_keys = [k for k in keys if k[:4] == keys[0][:4]]
    out = {
        "months": d["months"], "keys": keys, "x": d["x"], "last": d["last"],
        "first_lbl": d["first_lbl"], "last_lbl": d["last_lbl"], "base_year": keys[0][:4],
        "kev_only": sum(1 for c in kev_added if c not in wild_cve_first_seen),
        "kev_total": len(kev_added),
        # The running month, for a dashed tail only: never fitted, never quoted.
        "partial": d["partial"],
    }
    part = d["partial"]
    part_vals = ({"pubs": part["pub"], "wild": wild_by_month.get(part["key"], 0), "kev": part["kev"]}
                 if part else {})
    for name, vals in series.items():
        base = sum(vals[:len(base_keys)]) / len(base_keys)
        trend = robust_log_trend(vals)
        # 100% = the series' own trend level in the first month, so all three
        # start together without riding on that one month's noise.
        start = trend["fit"][0] if trend else (vals[0] or 1)
        above = 0
        if trend:
            while above < len(vals) and vals[-1 - above] > trend["hi"][-1 - above]:
                above += 1
        out[name] = {
            "values": vals, "base": base,
            "index": [v / base for v in vals],
            "trend": trend,
            "trend_index": {k: [v / base for v in trend[k]] for k in ("fit", "lo", "hi")} if trend else None,
            "start": start,
            "pct": [v / start * 100 for v in vals],
            "trend_pct": {k: [v / start * 100 for v in trend[k]] for k in ("fit", "lo", "hi")} if trend else None,
            # The newest months in a row above the band: a series outgrowing its
            # own trend, named from the first of them.
            "above_since": d["months"][len(vals) - above] if above >= 2 else None,
            "partial": part_vals.get(name),
            # The running month so far on the indexed charts' scale (None when
            # there is none, or nothing yet — a log axis has no zero).
            "pct_partial": part_vals[name] / start * 100 if part_vals.get(name) else None,
        }
    if cve_published:
        # The same CVEs the solid lines count — dated (added / first seen) in a
        # window month or the running month — by their own publication month.
        # Those published before the window are kept per year for the lead-in.
        first_key = keys[0]
        last_key = part["key"] if part else keys[-1]
        for name, ids in (("kev", kev_added), ("wild", union)):
            same = [c for c, day in ids.items() if first_key <= day[:7] <= last_key and day <= anchor_date[:10]]
            by_pub = collections.Counter(cve_published[c][:7] for c in same if c in cve_published)
            out[name]["by_published"] = [by_pub.get(k) or None for k in keys]
            out[name]["by_published_partial"] = by_pub.get(part["key"]) if part else None
            years = collections.Counter()
            for k, n in by_pub.items():
                if k < first_key:
                    years[k[:4]] += n
            out[name]["by_published_years"] = dict(sorted(years.items()))
            out[name]["by_published_total"] = len(same)
            out[name]["by_published_missing"] = sum(1 for c in same if c not in cve_published)
    return out

def _label_trend_outliers(ax, p, srs, color, fontsize, stroke, ring=11, extra_lines=()):
    """Ring every month outside ``srs``'s trend band and label it with its month
    and count, each label placed clear of the series, its trend line and the
    labels already placed (``_place_clear``)."""
    x = p["x"]
    renderer = ax.figure.canvas.get_renderer()
    lines = [(ax, list(x), srs["values"]), (ax, list(x), srs["trend"]["fit"])] + list(extra_lines)
    # The newest months in a row above the band are one fact, not several: each
    # is ringed, the run is labelled once at its last month.
    run = set()
    if srs.get("above_since"):
        run = set(range(p["months"].index(srs["above_since"]), len(x)))
    for i in srs["trend"]["outliers"]:
        v = srs["values"][i]
        above = v > srs["trend"]["fit"][i]
        ax.plot([x[i]], [v], marker="o", markersize=ring, markerfacecolor="none",
                markeredgecolor=color, markeredgewidth=1.6, zorder=5)
        if i in run and i != len(x) - 1:
            continue
        if i in run:
            first = p["months"][min(run)]
            label = f"{first.strftime('%b')}–{p['months'][i].strftime('%b %Y')}: above the band"
        else:
            label = f"{p['months'][i].strftime('%b %Y')}: {v:,}"
        txt = ax.annotate(label, xy=(x[i], v), xytext=(0, 9),
                          textcoords="offset points", ha="center", va="bottom", fontsize=fontsize,
                          fontweight="bold", color=color, zorder=6)
        stroke(txt)
        # Nearest spots first, on the side the month sticks out to, then
        # further out and on the other side.
        sign = 1 if above else -1
        cands = []
        for dist in (9, 20, 32):
            for dx, ha in ((0, "center"), (dist, "left"), (-dist, "right")):
                for sgn in (sign, -sign):
                    cands.append(((x[i], v), (dx, sgn * dist), ha, "bottom" if sgn > 0 else "top", None))
            cands += [((x[i], v), (dist, 0), "left", "center", None),
                      ((x[i], v), (-dist, 0), "right", "center", None)]
        _place_clear(txt, cands, lines, inside=ax)
        bb = txt.get_window_extent(renderer)
        (x0, y0), (x1, y1) = ax.transData.inverted().transform([(bb.x0, bb.y0), (bb.x1, bb.y1)])
        xs = [mdates.num2date(v_).replace(tzinfo=None) for v_ in (x0, x1, x1, x0, x0, x1)]
        lines.append((ax, xs, [y0, y0, y1, y1, y0, y1]))


def _draw_published_lead_in(ax, srs, color, p, first_year_shown):
    """The lead-in of a published-date panel: the CVEs the panel counts that
    were published before the window, one point per publication year (that
    year's count, as is), on the panel's own y axis (shared), so the two read
    as one chart. Empty years are gaps."""
    years = srs.get("by_published_years") or {}
    first_year = p["months"][0].year
    ys = list(range(first_year_shown, first_year + 1))
    vals = [years.get(str(y_)) or np.nan for y_ in ys]
    light = _blend_white(color, 0.45)
    ax.plot(ys, vals, color=light, linewidth=2.2, linestyle=(0, (2.5, 2)), marker="s", markersize=5, zorder=3)
    if years:
        before = sum(srs["by_published_years"].values())
        t = ax.text(0.05, 0.95, f"{before:,} of {srs['by_published_total']:,} CVEs\npublished before", transform=ax.transAxes,
                    ha="left", va="top", fontsize=12.5, fontweight="bold", color=light, zorder=7)
        t.set_path_effects([path_effects.Stroke(linewidth=4, foreground="#262626"), path_effects.Normal()])


def _style_lead_in(ax, p, first_year_shown, show_x):
    """Shared look of the lead-in column: a darker ground, year ticks, no
    y labels of its own beyond the far-left ones."""
    first_year = p["months"][0].year
    ax.set_facecolor("#262626")
    # A tight right edge: the last year meets the window's first month at the seam.
    ax.set_xlim(first_year_shown - 0.8, first_year + 0.25)
    ys = range(first_year_shown, first_year + 1)
    # The window's own year sits at the seam, next to its first month's
    # label, so it is left unlabelled; the caption names the cut.
    ax.set_xticks([y_ for y_ in ys if y_ % 5 == 0 and first_year - y_ >= 4])
    ax.xaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{int(v)}"))
    ax.tick_params(colors="#CCCCCC", labelsize=13, labelbottom=show_x)
    for label in ax.get_yticklabels() + ax.get_xticklabels():
        label.set_fontweight("bold")
    ax.grid(True, color="#444444", linestyle="--", alpha=0.6, linewidth=0.9)
    ax.set_axisbelow(True)
    for spine in ["top", "right"]:
        ax.spines[spine].set_visible(False)
    for spine in ["left", "bottom"]:
        ax.spines[spine].set_color("#555555")


def _blend_white(color, t):
    """``color`` mixed ``t`` of the way to white."""
    r, g, b = matplotlib.colors.to_rgb(color)
    return (r + (1 - r) * t, g + (1 - g) * t, b + (1 - b) * t)


def _trend_panel_ylim(panels, with_partial=False, with_published=False):
    """One log span for every panel — the widest panel's ratio plus room — and
    each panel's limits centred on its own data, so a doubling is the same
    height in all of them. ``with_partial`` keeps the running month in view."""
    def extent(srs):
        vals = list(srs["values"])
        if with_partial and srs.get("partial"):
            vals.append(srs["partial"])
        if srs["trend"]:
            vals += srs["trend"]["lo"] + srs["trend"]["hi"]
        if with_published:
            vals += [v for v in srs.get("by_published") or () if v]
            if with_partial and srs.get("by_published_partial"):
                vals.append(srs["by_published_partial"])
            vals += list((srs.get("by_published_years") or {}).values())
        return min(vals), max(vals)
    ext = [extent(srs) for srs in panels]
    span = max(hi / lo for lo, hi in ext) * 1.35
    return [(np.sqrt(lo * hi) / np.sqrt(span), np.sqrt(lo * hi) * np.sqrt(span)) for lo, hi in ext]


def plot_exploitation_trends(stats, anchor_date, anchor_month_complete=False, wild_cve_first_seen=None,
                             output_filename="cve_monthly_stats_comparison_exploitation_trends.png",
                             months_back=EXPLOIT_TRENDS_MONTHS, cve_published=None):
    """Web version of the exploitation-trends slide: publications, Vulners
    wildExploited (all of KEV included) and CISA KEV, one panel each on log
    axes spanning the same ratio, the two exploited series with a robust growth
    trend and its ±2σ band. On the page as the exploitation chart
    (``#monthly-exploitation``), in place of ``plot_exploitation_vs_volume``.

    ``cve_published`` (local-only copy, ``…_exploitation_trends_published.png``)
    adds to the KEV and exploited panels a short-dashed line of the same CVEs
    counted by their publication month instead; without it the chart is the
    page's, unchanged."""
    p = _prep_exploitation_trends(stats, anchor_date, anchor_month_complete, wild_cve_first_seen, months_back,
                                  cve_published=cve_published)
    if p is None or not all(p[k]["trend"] for k in ("pubs", "wild", "kev")):
        return
    x = p["x"]
    pct = lambda srs: f"{(srs['trend']['annual'] - 1) * 100:+.0f}%"   # noqa: E731
    def _panel_title(base, srs):
        trend_part = f"trend {pct(srs)} a year" + (
            f", above its band since {srs['above_since'].strftime('%b %Y')}"
            if srs.get("above_since") else ""
        )
        one_line = f"{base}  ·  {trend_part}"
        return f"{base}\n{trend_part}" if len(one_line) > 80 else one_line

    panels = [
        (p["pubs"], C_RED, _panel_title("CVE publications", p["pubs"])),
        # KEV straight after publications: their trends are close, and side by
        # side the panels show it.
        (p["kev"], C_BLUE, _panel_title("CISA KEV additions, by date added", p["kev"])),
        (p["wild"], C_YELLOW, _panel_title("Exploited (Vulners wildExploited ∪ KEV), by first seen exploited", p["wild"])),
    ]
    part = p["partial"]
    show_pub = bool(cve_published)
    limits = _trend_panel_ylim([srs for srs, _, _ in panels], with_partial=True, with_published=show_pub)
    if show_pub:
        # The years before the window reach averages far under one a month; one
        # span for every panel would flatten them all, so each panel (window
        # and lead-in together, on one axis) gets its own range here.
        limits = [_trend_panel_ylim([srs], with_partial=True, with_published=True)[0] for srs, _, _ in panels]
        limits = [(lo / 1.3, hi * 4.5) for lo, hi in limits]

    plt.style.use("dark_background")
    if show_pub:
        # The window keeps its width; a narrow column on the left holds the
        # same CVEs published before it, per year, on its own log axis.
        fig = plt.figure(figsize=(20, 14), facecolor="#1E1E1E")
        gs = fig.add_gridspec(3, 2, width_ratios=[1, 4], wspace=0)
        axes = [fig.add_subplot(gs[0, 1])]
        axes += [fig.add_subplot(gs[i, 1], sharex=axes[0]) for i in (1, 2)]
        for ax in axes[:-1]:
            ax.tick_params(labelbottom=False)
        lead_axes = [fig.add_subplot(gs[0, 0], sharey=axes[0])]
        lead_axes += [fig.add_subplot(gs[i, 0], sharex=lead_axes[0], sharey=axes[i]) for i in (1, 2)]
        lead_from = min([int(y_) for k in ("kev", "wild") for y_ in p[k].get("by_published_years") or {}]
                        or [p["months"][0].year])
    else:
        fig, axes = plt.subplots(3, 1, figsize=(16, 14), sharex=True, facecolor="#1E1E1E")
    stroke = lambda t: t.set_path_effects(   # noqa: E731
        [path_effects.Stroke(linewidth=3, foreground="#1E1E1E"), path_effects.Normal()])
    for ax, (srs, color, name), (lo, hi) in zip(axes, panels, limits):
        ax.set_facecolor("#1E1E1E")
        ax.set_yscale("log")
        ax.set_ylim(lo, hi)
        ax.yaxis.set_major_locator(matplotlib.ticker.LogLocator(base=10, subs=(1, 2, 5)))
        ax.yaxis.set_minor_locator(matplotlib.ticker.NullLocator())
        ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:,.0f}" if v >= 1 else f"{v:g}"))
        if srs["trend"]:
            tr = srs["trend"]
            ax.fill_between(x, tr["lo"], tr["hi"], color=color, alpha=0.13, linewidth=0, zorder=1)
            ax.plot(x, tr["fit"], color=color, linewidth=2.2, linestyle=(0, (6, 4)), zorder=2)
        ax.plot(x, srs["values"], color=color, linewidth=3.0 if not srs["trend"] else 2.4,
                marker="o", markersize=5, zorder=3)
        if part and srs["partial"]:
            # The running month as a dashed tail to a hollow marker, the way
            # the other monthly charts draw theirs; kept out of the trend.
            ax.plot([x[-1], part["x"]], [srs["values"][-1], srs["partial"]], color=color, linewidth=2.4,
                    linestyle=(0, (4, 3)), marker="o", markersize=8, markevery=[1],
                    markerfacecolor="#1E1E1E", markeredgewidth=2, zorder=3)
        if show_pub and srs.get("by_published"):
            # The same CVEs, by the month they were published: short dashes,
            # lighter, gaps where a month has none.
            bp = [np.nan if v is None else v for v in srs["by_published"]]
            ax.plot(x, bp, color=_blend_white(color, 0.45), linewidth=2.2, linestyle=(0, (2.5, 2)),
                    marker="s", markersize=3.5, alpha=0.95, zorder=2.5)
            if part and srs.get("by_published_partial") and srs["by_published"][-1]:
                ax.plot([x[-1], part["x"]], [srs["by_published"][-1], srs["by_published_partial"]],
                        color=_blend_white(color, 0.45), linewidth=2.2, linestyle=(0, (2.5, 2)),
                        marker="s", markersize=7, markevery=[1], markerfacecolor="#1E1E1E",
                        markeredgewidth=2, zorder=2.5)
            lax = lead_axes[[s_ for s_, _, _ in panels].index(srs)]
            _draw_published_lead_in(lax, srs, color, p, lead_from)
            # Join the two halves across the seam: the last year on the left
            # to the window's first month, in the same dashes.
            last_year = srs["by_published_years"].get(str(p["months"][0].year))
            if last_year and srs["by_published"][0]:
                fig.add_artist(matplotlib.patches.ConnectionPatch(
                    xyA=(p["months"][0].year, last_year), coordsA=lax.transData,
                    xyB=(mdates.date2num(x[0]), srs["by_published"][0]), coordsB=ax.transData,
                    color=_blend_white(color, 0.45), linewidth=2.2, linestyle=(0, (2.5, 2)), zorder=2.5))
            ax.legend(handles=[
                matplotlib.lines.Line2D([], [], color=color, linewidth=2.4, marker="o", markersize=5,
                                        label="by date added" if srs is p["kev"] else "by first seen exploited"),
                matplotlib.lines.Line2D([], [], color=_blend_white(color, 0.45), linewidth=2.2,
                                        linestyle=(0, (2.5, 2)), marker="s", markersize=3.5,
                                        label="same CVEs, by CVE publication month"),
            ], loc="lower right", fontsize=12, frameon=True,
                facecolor="#1E1E1E", edgecolor="#555555", framealpha=0.85)
        ax._trend_title = ax.text(0.01, 0.95, name, transform=ax.transAxes, ha="left", va="top", fontsize=15,
                fontweight="bold", color=color, zorder=7,
                path_effects=[path_effects.Stroke(linewidth=4, foreground="#1E1E1E"), path_effects.Normal()])
        ax.tick_params(colors="#CCCCCC", labelsize=13)
        for label in ax.get_yticklabels() + ax.get_xticklabels():
            label.set_fontweight("bold")
        ax.grid(True, color="#444444", linestyle="--", alpha=0.6, linewidth=0.9)
        ax.set_axisbelow(True)
        for spine in ["top", "right"]:
            ax.spines[spine].set_visible(False)
        for spine in ["left", "bottom"]:
            ax.spines[spine].set_color("#555555")
    if show_pub:
        # One chart: the lead-in carries the y labels, the window its own
        # left spine as the seam between the two.
        for i, lax in enumerate(lead_axes):
            _style_lead_in(lax, p, lead_from, show_x=(i == 2))
            axes[i].tick_params(labelleft=False)
            axes[i].spines["left"].set_color("#888888")
        t = lead_axes[0].text(
            0.5, 0.5, f"Before {p['first_lbl']}:\nthe same CVEs,\ncounted per\npublication year",
            transform=lead_axes[0].transAxes, ha="center", va="center", fontsize=13, fontweight="bold",
            color="#A4B0BE", linespacing=1.35)
        lead_axes[0].tick_params(labelbottom=False)
        lead_axes[1].set_ylabel("CVEs (log scale)", fontsize=16, fontweight="bold", color="#FFFFFF",
                                labelpad=12)
    else:
        axes[1].set_ylabel("Per month (log scale)", fontsize=16, fontweight="bold", color="#FFFFFF", labelpad=12)
    # Months are plotted on their 15th; quarterly ticks, or every month on a short window.
    axes[-1].xaxis.set_major_locator(mdates.MonthLocator(
        bymonth=range(1, 13) if months_back <= 18 else (1, 4, 7, 10), bymonthday=15))
    if months_back <= 18:
        # A tick a month: the year only on January and the first tick, or the labels touch.
        axes[-1].xaxis.set_major_formatter(plt.FuncFormatter(
            lambda v, pos: mdates.num2date(v).strftime("%b %Y" if pos == 0 or mdates.num2date(v).month == 1
                                                       else "%b")))
    else:
        axes[-1].xaxis.set_major_formatter(mdates.DateFormatter("%b %Y"))
    if part:
        pm = part["month"]
        x_end = (datetime(pm.year, pm.month, 1) + timedelta(days=32)).replace(day=1) + timedelta(days=12)
    else:
        x_end = datetime(p["last"].year, p["last"].month, 1) + timedelta(days=31)
    axes[-1].set_xlim(datetime(p["months"][0].year, p["months"][0].month, 1), x_end)
    fig.suptitle(
        f"Exploitation vs Volume: Growth Trends ({p['first_lbl']} – {p['last_lbl']})\n"
        f"Trend a year: CVE publications {pct(p['pubs'])}, CISA KEV {pct(p['kev'])}, "
        f"exploited CVEs {pct(p['wild'])}",
        fontsize=21, fontweight="bold", color="#FFFFFF", y=0.985,
    )
    # Laid out before the outliers are placed: placement measures the final boxes.
    plt.tight_layout(rect=[0.01, 0.105 if show_pub else 0.085, 0.99, 0.95], h_pad=1.6)
    for ax, (srs, color, _) in zip(axes, panels):
        tail = []
        if part and srs["partial"]:
            tail = [(ax, [x[-1], part["x"]], [srs["values"][-1], srs["partial"]])]
            xy = (part["x"], srs["partial"])
            t = ax.annotate(f"{part['lbl']}\nso far: {srs['partial']:,}", xy=xy, xytext=(0, -12),
                            textcoords="offset points", ha="center", va="top", fontsize=12,
                            color="#CCCCCC", style="italic", linespacing=1.2, zorder=6)
            stroke(t)
            lines = tail + [(ax, list(x), srs["values"])]
            if show_pub and srs.get("by_published"):
                bp = [np.nan if v is None else v for v in srs["by_published"]]
                lines.append((ax, list(x), bp))
                if srs.get("by_published_partial") and bp[-1] == bp[-1]:
                    lines.append((ax, [x[-1], part["x"]], [bp[-1], srs["by_published_partial"]]))
            if srs["trend"]:
                lines += [(ax, list(x), srs["trend"][k]) for k in ("fit", "lo", "hi")]
            _place_clear(t, [(xy, (0, -12), "center", "top", None), (xy, (0, 12), "center", "bottom", None),
                             (xy, (-12, -12), "right", "top", None), (xy, (-12, 12), "right", "bottom", None),
                             (xy, (0, -26), "center", "top", None), (xy, (0, 26), "center", "bottom", None)],
                         lines, inside=ax)
            bb = t.get_window_extent(fig.canvas.get_renderer())
            (x0, y0), (x1, y1) = ax.transData.inverted().transform([(bb.x0, bb.y0), (bb.x1, bb.y1)])
            xs = [mdates.num2date(v_).replace(tzinfo=None) for v_ in (x0, x1, x1, x0, x0, x1)]
            tail.append((ax, xs, [y0, y0, y1, y1, y0, y1]))
        if srs["trend"]:
            # Keep the outlier labels off the panel title as well.
            bb = ax._trend_title.get_window_extent(fig.canvas.get_renderer()).padded(4)
            (x0, y0), (x1, y1) = ax.transData.inverted().transform([(bb.x0, bb.y0), (bb.x1, bb.y1)])
            xs = [mdates.num2date(v_).replace(tzinfo=None) for v_ in (x0, x1, x1, x0, x0, x1)]
            tail = tail + [(ax, xs, [y0, y0, y1, y1, y0, y1])]
            _label_trend_outliers(ax, p, srs, color, 13, stroke, ring=14, extra_lines=tail)
    plt.figtext(
        0.5, 0.032,
        ("Log axes, each panel scaled to its own range. Right of the seam: per month; left: per year.\n"
         if show_pub else
         "Log axes spanning the same ratio: a doubling is the same height in every panel.\n")
        + "Dashed: growth trend fitted robustly (Theil–Sen on log counts); shaded: ±2σ; ringed: months outside it."
        + ("\nHollow marker on a dashed tail: the running month so far, left out of the trend." if part else "")
        + (f"\nShort dashes (KEV and exploited panels): the same CVEs counted by the month they were published; "
           f"left of the seam, those published before {p['first_lbl']}, counted per year." if show_pub else ""),
        ha="center", fontsize=12.5, color="#A4B0BE", style="italic", linespacing=1.4,
    )
    plt.figtext(
        0.5, 0.008, f"{_stamp()} | Data Sources: Vulners CVE Archive, CISA KEV catalog",
        ha="center", fontsize=12, color="#747D8C", style="italic", fontweight="bold",
    )
    _add_logo(fig)
    plt.savefig(output_filename, dpi=200, bbox_inches="tight", facecolor=fig.get_facecolor(), edgecolor="none")
    plt.close()
    saved_files_log.append(f"Saved exploitation-trends chart to {os.path.abspath(output_filename)}")

def _prep_exploitation_publication_flow(anchor_date, wild_cve_first_seen, cve_published, cve_candidate=None):
    """The anchor year's exploitation, month by month, mapped to when the CVEs
    were published, for ``plot_exploitation_publication_sankey``.

    Per month of the anchor year (through the anchor day), two disjoint
    sources: the CVEs CISA added to KEV that month (``dateAdded``), and the
    CVEs first seen exploited that month — Vulners wildExploited ∪ KEV, each
    dated by the earlier of its first ``firstSeen`` and its KEV ``dateAdded``,
    as on the trends chart — that CISA did not list that same month. Within a
    month a CVE counts once; across months it can count twice (first seen in
    one month, KEV-listed in a later one), so the unit is an event, and
    ``repeat`` says how many CVEs that is.

    Publication buckets, newest first: a candidate (reserved, no record yet)
    is its own bucket whatever its placeholder date; then every month of the
    anchor year (and December before it when the anchor is January), then
    whole years, then the four years before those, then older.
    """
    if not wild_cve_first_seen or not cve_published:
        return None
    path = download_cisa_kev()
    data = _read_json_cached(path) if path else None
    if not isinstance(data, dict):
        print(f"Could not read KEV catalog {path}")
        return None
    kev_added = {
        str(v["cveID"]).upper().strip(): str(v.get("dateAdded") or "")[:10]
        for v in data.get("vulnerabilities", []) if v.get("cveID")
    }
    cve_candidate = cve_candidate or set()
    day = anchor_date[:10]
    month = day[:7]
    y, mo = int(month[:4]), int(month[5:7])
    union = dict(wild_cve_first_seen)
    for cve, added in kev_added.items():
        if len(added) == 10 and (cve not in union or added < union[cve]):
            union[cve] = added
    mlbl = lambda k: datetime(int(k[:4]), int(k[5:7]), 1).strftime("%b %Y")   # noqa: E731

    # Exploitation months, newest first (the right column).
    exp_months = [f"{y}-{m_:02d}" for m_ in range(mo, 0, -1)]
    sources = []                         # (month, "kev"|"wild", ids)
    overlap = {}
    for k in exp_months:
        kev_ids = {c for c, d in kev_added.items() if d[:7] == k and d <= day}
        wild_ids = {c for c, d in union.items() if d[:7] == k and d <= day}
        overlap[k] = len(kev_ids & wild_ids)
        sources += [(k, "kev", kev_ids), (k, "wild", wild_ids - kev_ids)]
    seen = collections.Counter(c for _, _, ids in sources for c in ids)

    month_keys = [f"{y}-{m_:02d}" for m_ in range(mo, 0, -1)] + ([f"{y - 1}-12"] if mo == 1 else [])
    buckets = [("candidate", "Reserved, no record yet")]
    buckets += [(k, mlbl(k)) for k in month_keys]
    buckets += [("y1", f"Jan–Nov {y - 1}" if mo == 1 else str(y - 1)), ("y2", str(y - 2)),
                ("y3_6", f"{y - 6}–{y - 3}"), ("older", f"Before {y - 6}"),
                ("unknown", "No publication date")]

    def bucket(cve):
        if cve in cve_candidate:
            return "candidate"
        pub = cve_published.get(cve)
        if not pub:
            return "unknown"
        k = pub[:7]
        if k >= month:
            return month
        if k in month_keys:
            return k
        py = int(k[:4])
        if py == y - 1:
            return "y1"
        if py == y - 2:
            return "y2"
        if py >= y - 6:
            return "y3_6"
        return "older"

    # flows[(exploitation month, source)][publication bucket] = events
    flows = {(k, s): collections.Counter(bucket(c) for c in ids) for k, s, ids in sources}
    pub_totals = {s: collections.Counter() for s in ("kev", "wild")}
    for (k, s), f_ in flows.items():
        pub_totals[s].update(f_)
    targets = [(b, lbl, pub_totals["kev"][b] + pub_totals["wild"][b]) for b, lbl in buckets
               if pub_totals["kev"][b] + pub_totals["wild"][b]]

    # Months between publication and exploitation, per event with a real date.
    def lag(cve, k):
        pub = cve_published.get(cve)
        if not pub or cve in cve_candidate:
            return None
        return (int(k[:4]) - int(pub[:4])) * 12 + int(k[5:7]) - int(pub[5:7])
    lags = [lag(c, k) for k, _, ids in sources for c in ids]
    lags = [v for v in lags if v is not None]
    rows = sorted(
        ((c, k, s, kev_added.get(c, ""), union.get(c, ""), cve_published.get(c, ""), bucket(c))
         for k, s, ids in sources for c in ids),
        key=lambda r: (r[1], r[2], r[5] or "", r[0]),
    )
    return {
        "month": month, "day": day, "year": y, "exp_months": exp_months, "mlbl": mlbl,
        "sources": [(k, s, len(ids)) for k, s, ids in sources], "overlap": overlap,
        "flows": flows, "targets": targets, "pub_totals": pub_totals,
        "total": sum(len(ids) for _, _, ids in sources), "cves": len(seen),
        "repeat": sum(1 for v in seen.values() if v > 1),
        "lag_le1": sum(1 for v in lags if v <= 1), "lag_gt12": sum(1 for v in lags if v > 12),
        "lag_n": len(lags), "rows": rows,
    }


def plot_exploitation_publication_sankey(anchor_date, anchor_month_complete=False, wild_cve_first_seen=None,
                                         cve_published=None, cve_candidate=None,
                                         output_filename="cve_monthly_stats_comparison_exploitation_sankey.png"):
    """Where the year's exploitation comes from in time (local only): a Sankey
    from the period each CVE was published in (left) to the month of the
    anchor year it was added to CISA KEV or first seen exploited (right).
    Both columns draw each period / month as a pair of blocks, KEV over
    exploited, close together under one label; the running month is drawn
    lighter. Heights are counts on one scale. See
    ``_prep_exploitation_publication_flow`` for the sets and buckets."""
    p = _prep_exploitation_publication_flow(anchor_date, wild_cve_first_seen, cve_published, cve_candidate)
    if p is None or not p["total"]:
        return
    d = datetime.strptime(p["day"], "%Y-%m-%d")
    running = None if anchor_month_complete else p["month"]
    style = {"kev": (C_BLUE, "KEV"), "wild": (C_RED, "exploited")}
    names = ("kev", "wild")
    total = p["total"]
    targets = p["targets"]
    flows = p["flows"]
    src_n = {(k, s): n for k, s, n in p["sources"]}
    pub_totals = p["pub_totals"]
    exp_months = [k for k in p["exp_months"] if src_n[(k, "kev")] + src_n[(k, "wild")]]

    pair_gap = total * 0.003
    gap = total * 0.010
    min_slot = total * 0.040

    def column(groups):
        """groups: [(key, {source: n})] → block tops, slot spans, height."""
        span = {g: sum(v.values()) + pair_gap * (sum(1 for v_ in v.values() if v_) - 1) for g, v in groups}
        slot = {g: max(span[g], min_slot) for g in span}
        return span, slot, sum(slot.values()) + gap * (len(groups) - 1)

    left_groups = [(b, {s: pub_totals[s][b] for s in names}) for b, _, _ in targets]
    right_groups = [(k, {s: src_n[(k, s)] for s in names}) for k in exp_months]
    l_span, l_slot, left_h = column(left_groups)
    r_span, r_slot, right_h = column(right_groups)
    H = max(left_h, right_h)

    def place(groups, span, slot, h):
        tops, spans, y_ = {}, {}, H - (H - h) / 2
        for g, v in groups:
            top = y_
            y_ -= (slot[g] - span[g]) / 2
            first_block = True
            for s in names:
                if not v[s]:
                    continue
                if not first_block:
                    y_ -= pair_gap
                tops[(g, s)] = y_
                y_ -= v[s]
                first_block = False
            spans[g] = (top, top - slot[g])
            y_ = top - slot[g] - gap
        return tops, spans

    l_top, l_spans = place(left_groups, l_span, l_slot, left_h)
    r_top, r_spans = place(right_groups, r_span, r_slot, right_h)
    x_l, x_r, w = 0.30, 0.68, 0.016

    plt.style.use("dark_background")
    fig, ax = plt.subplots(figsize=(18, 17), facecolor="#1E1E1E")
    ax.set_facecolor("#1E1E1E")
    ax.set_xlim(0, 1)
    ax.set_ylim(-H * 0.01, H * 1.025)
    ax.axis("off")
    stroke = [path_effects.Stroke(linewidth=3, foreground="#1E1E1E"), path_effects.Normal()]
    shade = lambda s, k: _blend_white(style[s][0], 0.5) if k == running else style[s][0]   # noqa: E731
    # Ribbons wear their publication period's colour (blocks keep KEV blue /
    # exploited red): the anchor year's months share one, each older period
    # has its own, reserved and undated are gray.
    y = p["year"]
    period_of = lambda b: (b if b in ("y1", "y2", "y3_6", "older", "candidate", "unknown")   # noqa: E731
                           else "this_year" if b.startswith(str(y)) else "y1")
    period_color = {"this_year": C_GREEN, "y1": C_YELLOW, "y2": "#FFA502", "y3_6": "#A55EEA",
                    "older": "#A4B0BE", "candidate": "#57606F", "unknown": "#57606F"}
    period_name = {"this_year": str(y), "y1": next((l_ for b_, l_, _ in targets if b_ == "y1"), str(y - 1)),
                   "y2": str(y - 2), "y3_6": f"{y - 6}–{y - 3}", "older": f"before {y - 6}",
                   "candidate": "reserved / undated"}
    ribbon = lambda b, k: (_blend_white(period_color[period_of(b)], 0.45) if k == running   # noqa: E731
                           else period_color[period_of(b)])

    # Ribbons: a left block's outflows stacked in right-column order, a right
    # block's inflows in left-column order, so none cross inside a block.
    l_cur, r_cur = dict(l_top), dict(r_top)
    for b, _, _ in targets:
        for k in exp_months:
            for s in names:
                v = flows[(k, s)].get(b, 0)
                if not v:
                    continue
                y0a, y1a = l_cur[(b, s)], r_cur[(k, s)]
                y0b, y1b = y0a - v, y1a - v
                xa, xb = x_l + w, x_r
                xm = (xa + xb) / 2
                verts = [(xa, y0a), (xm, y0a), (xm, y1a), (xb, y1a), (xb, y1b), (xm, y1b), (xm, y0b),
                         (xa, y0b), (xa, y0a)]
                codes = [Path.MOVETO, Path.CURVE4, Path.CURVE4, Path.CURVE4, Path.LINETO, Path.CURVE4,
                         Path.CURVE4, Path.CURVE4, Path.CLOSEPOLY]
                ax.add_patch(matplotlib.patches.PathPatch(
                    Path(verts, codes), facecolor=ribbon(b, k), alpha=0.30 if k == running else 0.40,
                    edgecolor="none", zorder=1))
                l_cur[(b, s)] -= v
                r_cur[(k, s)] -= v
    # Blocks in the series colour; the running month lighter on both sides
    # (published so far on the left, exploited so far on the right).
    for (b, s), top in l_top.items():
        v = pub_totals[s][b]
        ax.add_patch(matplotlib.patches.Rectangle((x_l, top - v), w, v, facecolor=shade(s, b),
                                                  edgecolor="none", zorder=2))
    for (k, s), top in r_top.items():
        v = src_n[(k, s)]
        ax.add_patch(matplotlib.patches.Rectangle((x_r, top - v), w, v, facecolor=shade(s, k),
                                                  edgecolor="none", zorder=2))

    def label(x, ha, yl, head, parts, color):
        ax.text(x, yl, head, ha=ha, va="bottom", fontsize=14.5, fontweight="bold", color=color,
                path_effects=stroke)
        ax.text(x, yl, " · ".join(parts), ha=ha, va="top", fontsize=12, color="#A4B0BE", path_effects=stroke)

    for b, lbl, n in targets:
        parts = [f"{pub_totals[s][b]:,} {style[s][1]}" for s in names if pub_totals[s][b]]
        if b == running:
            lbl = f"{datetime.strptime(b, '%Y-%m').strftime('%b')} 1–{d.day} {d.year} (so far)"
        pc = period_color[period_of(b)]
        share = n / total
        pct_lbl = "<1%" if 0 < share < 0.005 else f"{share:.0%}"
        label(x_l - 0.010, "right", sum(l_spans[b]) / 2, f"{lbl}:  {n:,}  ({pct_lbl})", parts,
              _blend_white(pc, 0.45) if b == running else pc)
    for k in exp_months:
        n = src_n[(k, "kev")] + src_n[(k, "wild")]
        lbl = p["mlbl"](k)
        if k == running:
            lbl = f"{datetime.strptime(k, '%Y-%m').strftime('%b')} 1–{d.day} {d.year} (so far)"
        parts = [f"{src_n[(k, s)]:,} {style[s][1]}" for s in names if src_n[(k, s)]]
        label(x_r + w + 0.010, "left", sum(r_spans[k]) / 2, f"{lbl}:  {n:,}", parts,
              "#A4B0BE" if k == running else "#FFFFFF")
    ax.text(x_l + w / 2, H * 1.025, "Published", ha="center", va="bottom", fontsize=15, color="#747D8C",
            fontweight="bold")
    ax.text(x_r + w / 2, H * 1.025, f"Added to KEV / first seen exploited, {p['year']}", ha="center",
            va="bottom", fontsize=15, color="#747D8C", fontweight="bold")
    fig.legend(handles=[matplotlib.patches.Patch(color=C_BLUE, label="Block: added to CISA KEV that month"),
                       matplotlib.patches.Patch(color=C_RED, label="Block: first seen exploited that month, "
                                                                   "not KEV-listed that month")],
              loc="upper center", bbox_to_anchor=(0.5, 0.95), ncol=2, fontsize=14, frameon=False,
              labelcolor="#CCCCCC")
    used = [g for g in period_name if any(period_of(b) == g for b, _, _ in targets)]
    fig.legend(handles=[matplotlib.patches.Patch(color=period_color[g], alpha=0.75, label=period_name[g])
                        for g in used],
               loc="upper center", bbox_to_anchor=(0.5, 0.925), ncol=len(used), fontsize=14, frameon=False,
               labelcolor="#CCCCCC", title="Ribbon: published in", title_fontsize=14,
               alignment="center").get_title().set_color("#CCCCCC")

    span_lbl = f"Jan 1–{d.strftime('%b')} {d.day} {d.year}"
    fig.suptitle(
        f"Exploited in {span_lbl}: when were those CVEs published?\n"
        f"{total:,} events · {p['lag_le1'] / p['lag_n']:.0%} published that month or the month before · "
        f"{p['lag_gt12'] / p['lag_n']:.0%} over a year before",
        fontsize=21, fontweight="bold", color="#FFFFFF", y=0.99,
    )
    plt.tight_layout(rect=[0.01, 0.065, 0.99, 0.925])
    plt.figtext(
        0.5, 0.022,
        f"Right: per month, CVEs CISA added to KEV (by date added) and CVEs first seen exploited (Vulners "
        f"wildExploited ∪ KEV, by earliest first-seen date) that CISA did not list that month.\n"
        f"Within a month each CVE counts once; {p['repeat']:,} of the {p['cves']:,} CVEs appear in two months "
        f"(first seen in one, KEV-listed in a later one). Left: the month the CVE record was published.\n"
        f"Blocks: KEV / exploited. Ribbons: publication period. Heights are counts on one scale"
        + ("; the running month is drawn lighter." if running else "."),
        ha="center", fontsize=12.5, color="#A4B0BE", style="italic", linespacing=1.4,
    )
    plt.figtext(
        0.5, 0.004, f"{_stamp()} | Data Sources: Vulners CVE Archive, CISA KEV catalog",
        ha="center", fontsize=12, color="#747D8C", style="italic", fontweight="bold",
    )
    _add_logo(fig)
    plt.savefig(output_filename, dpi=200, bbox_inches="tight", facecolor=fig.get_facecolor(), edgecolor="none")
    plt.close()
    saved_files_log.append(f"Saved exploitation-publication Sankey to {os.path.abspath(output_filename)}")
    if _WRITE_CSV:
        csv_name = os.path.splitext(output_filename)[0] + ".csv"
        with open(csv_name, "w", newline="", encoding="utf-8") as f:
            wr = csv.writer(f)
            wr.writerow(["cve", "exploited_month", "source", "kev_date_added", "first_seen_exploited",
                         "published", "published_bucket"])
            wr.writerows(p["rows"])
        saved_files_log.append(f"Saved exploitation-publication Sankey CSV to {os.path.abspath(csv_name)}")


_TREND_SERIES = (
    # key, colour, name — drawn in this order, publications on top
    ("kev", C_BLUE, "CISA KEV additions"),
    ("wild", C_YELLOW, "Exploited (Vulners wildExploited, all of KEV included)"),
    ("pubs", C_RED, "CVE publications"),
)


def _percent_axis(ax, values):
    """A log y axis in percent of the starting level, ticks at doublings."""
    lo, hi = min(values), max(values)
    ax.set_yscale("log")
    ax.set_ylim(lo / 1.15, hi * 1.18)
    ticks = [v for v in (12.5, 25, 50, 100, 200, 400, 800, 1600) if lo / 1.15 <= v <= hi * 1.18]
    ax.set_yticks(ticks)
    ax.yaxis.set_minor_locator(matplotlib.ticker.NullLocator())
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:g}%"))


def plot_exploitation_trends_indexed(stats, anchor_date, anchor_month_complete=False, wild_cve_first_seen=None,
                                     output_filename="cve_monthly_stats_comparison_exploitation_trends_indexed.png"):
    """The three series from one start: each month as a percentage of the
    series' own trend level in the first month (100%), on one log axis. The
    bold lines are the robust growth trends (``robust_log_trend``), straight on
    a log axis, so their slopes are the yearly rates; the thin lines are the
    months themselves. Local only for now — not in CHART_FILES."""
    p = _prep_exploitation_trends(stats, anchor_date, anchor_month_complete, wild_cve_first_seen)
    if p is None or not all(p[k]["trend"] for k, _, _ in _TREND_SERIES):
        return
    x = p["x"]
    part = p["partial"]
    pct = lambda srs: f"{(srs['trend']['annual'] - 1) * 100:+.0f}%"   # noqa: E731

    plt.style.use("dark_background")
    fig, ax = plt.subplots(figsize=(16, 10), facecolor="#1E1E1E")
    ax.set_facecolor("#1E1E1E")
    allv = []
    for key, color, name in _TREND_SERIES:
        srs = p[key]
        allv += srs["pct"] + srs["trend_pct"]["fit"]
        ax.plot(x, srs["pct"], color=color, linewidth=1.6, marker="o", markersize=4, alpha=0.5, zorder=2)
        so_far = ""
        if part and srs["partial"] == 0:
            so_far = f"  ·  {part['lbl']} so far: 0 (no point on a log axis)"
        if part and srs["pct_partial"]:
            # The running month as a dashed tail to a hollow marker: its count
            # so far, never fitted. Early in a month it sits well below the line.
            allv.append(srs["pct_partial"])
            ax.plot([x[-1], part["x"]], [srs["pct"][-1], srs["pct_partial"]], color=color, linewidth=1.8,
                    linestyle=(0, (4, 3)), alpha=0.8, marker="o", markersize=7, markevery=[1],
                    markerfacecolor="#1E1E1E", markeredgewidth=1.8, zorder=4)
            so_far = f"  ·  {part['lbl']} so far: {srs['partial']:,} = {srs['pct_partial']:.0f}%"
        ax.plot(x, srs["trend_pct"]["fit"], color=color, linewidth=4.0, zorder=3,
                label=f"{name}: trend {pct(srs)} a year{so_far}")
        end = srs["trend_pct"]["fit"][-1]
        t = ax.annotate(f"{end:.0f}%", xy=(x[-1], end), xytext=(8, 0), textcoords="offset points",
                        ha="left", va="center", fontsize=15, fontweight="bold", color=color, zorder=6)
        t.set_path_effects([path_effects.Stroke(linewidth=3, foreground="#1E1E1E"), path_effects.Normal()])
    pubs = p["pubs"]
    t = ax.annotate(f"{p['last_lbl']}: {pubs['pct'][-1]:.0f}%", xy=(x[-1], pubs["pct"][-1]), xytext=(-10, 4),
                    textcoords="offset points", ha="right", va="bottom", fontsize=14, fontweight="bold",
                    color=C_RED, zorder=6)
    t.set_path_effects([path_effects.Stroke(linewidth=3, foreground="#1E1E1E"), path_effects.Normal()])
    ax.axhline(100, color="#A4B0BE", linewidth=1.2, linestyle=(0, (2, 3)), zorder=1)
    _percent_axis(ax, allv)
    ax.set_xlim(datetime(p["months"][0].year, p["months"][0].month, 1),
                datetime(p["last"].year, p["last"].month, 1) + timedelta(days=75))
    ax.xaxis.set_major_locator(mdates.MonthLocator(bymonth=(1, 4, 7, 10), bymonthday=15))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %Y"))
    ax.tick_params(colors="#CCCCCC", labelsize=14)
    for label in ax.get_xticklabels() + ax.get_yticklabels():
        label.set_fontweight("bold")
    ax.set_ylabel(f"% of the series' own {p['first_lbl']} trend level (log scale)",
                  fontsize=16, fontweight="bold", color="#FFFFFF", labelpad=12)
    ax.grid(True, color="#444444", linestyle="--", alpha=0.6, linewidth=0.9)
    ax.set_axisbelow(True)
    for spine in ["top", "right"]:
        ax.spines[spine].set_visible(False)
    for spine in ["left", "bottom"]:
        ax.spines[spine].set_color("#555555")
    since = pubs["above_since"]
    ax.set_title(
        f"Exploitation vs Volume from One Start ({p['first_lbl']} = 100%)\n"
        f"Trend a year: publications {pct(pubs)}, CISA KEV {pct(p['kev'])}, exploited CVEs {pct(p['wild'])}",
        fontsize=20, fontweight="bold", color="#FFFFFF", pad=18,
    )
    handles, labels = ax.get_legend_handles_labels()
    fig.legend(handles[::-1], labels[::-1], loc="lower center", bbox_to_anchor=(0.08, 0.06, 0.88, 0.05),
               mode="expand", ncol=1, facecolor="#262626", edgecolor="#444444", fontsize=13.5,
               borderpad=0.6, framealpha=0.95)
    plt.figtext(
        0.5, 0.03,
        ("Bold: robust trend (Theil–Sen, log counts) · thin: the months · "
         "dashed to hollow: the running month so far, not fitted"
         if part else
         "Bold: growth trend fitted robustly (Theil–Sen on log counts); thin: the months themselves. "
         "Complete months only.")
        + ((f" · publications above their band since {since.strftime('%b %Y')}." if part else
            f" Publications above their trend band since {since.strftime('%b %Y')}.") if since
           else ("." if part else "")),
        ha="center", fontsize=12.5, color="#A4B0BE", style="italic",
    )
    plt.figtext(
        0.5, 0.006, f"{_stamp()} | Data Sources: Vulners CVE Archive, CISA KEV catalog",
        ha="center", fontsize=12, color="#747D8C", style="italic", fontweight="bold",
    )
    plt.tight_layout(rect=[0.01, 0.20, 0.99, 0.99])
    _add_logo(fig)
    plt.savefig(output_filename, dpi=200, bbox_inches="tight", facecolor=fig.get_facecolor(), edgecolor="none")
    plt.close()
    saved_files_log.append(f"Saved indexed exploitation-trends chart to {os.path.abspath(output_filename)}")

# ── The CNA roster: how many CNAs exist at all ───────────────────────────────
# The denominator of the active-CNA chart. cve.org's "List of Partners" page is
# a client-side app with no API of its own — the table it renders is this file
# in the CVE Program's own website repo, which is where the program commits
# every onboarding (a handful of entries a month, several commits a month), so
# reading it is reading the published list itself rather than scraping a page.
# Fetched once a day into DATA_DIR the way the KEV catalog is, with the local
# copy as the fallback: a failed fetch costs the chart its roster line and
# nothing else.
CNA_LIST_REPO = "CVEProject/cve-website"
CNA_LIST_BRANCH = "dev"
CNA_LIST_PATH = "src/assets/data/CNAsList.json"
CNA_LIST_GIT_URL = f"https://github.com/{CNA_LIST_REPO}.git"
CNA_LIST_URL = (
    f"https://raw.githubusercontent.com/{CNA_LIST_REPO}/{CNA_LIST_BRANCH}/{CNA_LIST_PATH}"
)
CNA_LIST_COMMITS_URL = (
    f"https://api.github.com/repos/{CNA_LIST_REPO}/commits"
)
CNA_LIST_BASENAME = "cve_org_cna_list.json"
CNA_LIST_HISTORY_BASENAME = "cve_org_cna_roster_history.json"
_CNA_HISTORY_SOURCE = f"{CNA_LIST_REPO}@{CNA_LIST_BRANCH}:{CNA_LIST_PATH}"
# Roles that assign CVE IDs. The list also carries roles that do not — Root,
# Top-Level Root, Secretariat, ADP — held by organisations that are counted here
# only when they also hold one of these (MITRE and CISA-ICS are CNA-LRs, and the
# CNA of last resort publishes like any other CNA; CISA's ADP entry enriches
# other CNAs' records and assigns nothing, so it is not counted).
CNA_ASSIGNING_ROLES = ("CNA", "CNA-LR")
_cna_roster_cache = {}
_cna_history_attempted = set()
_CNA_DOWNLOAD_LOCK = threading.Lock()
_CNA_HISTORY_LOCK = threading.Lock()


def _extract_assigning_cna_members(data):
    """Extract ``(members, roles)`` from a parsed ``CNAsList.json`` array.

    ``members`` maps each assigning partner's ``shortName`` to
    ``[cnaID, organizationName]``. Keyed by ``shortName`` (not ``cnaID``,
    because cve.org has occasionally issued duplicate ``cnaID`` values), while
    retaining ``cnaID`` so month-over-month diffs can distinguish rebrands from
    newly onboarded CNAs.
    """
    roles = collections.Counter()
    members = {}
    for record in data:
        if not isinstance(record, dict):
            continue
        cna = record.get("CNA") or {}
        held = {r.get("role") for r in (cna.get("roles") or []) if isinstance(r, dict)}
        roles.update(r for r in held if r)
        sn = record.get("shortName")
        if held & set(CNA_ASSIGNING_ROLES) and sn:
            members[sn] = [record.get("cnaID") or "", record.get("organizationName") or ""]
    return members, dict(roles)


def _count_assigning_cnas(data):
    """Count assigning partners and role breakdown from a parsed CNAsList.json array."""
    members, roles = _extract_assigning_cna_members(data)
    return set(members), roles


def download_cna_list(data_dir=None):
    """Path to today's copy of the cve.org partner list in ``data_dir``
    (DATA_DIR by default); re-downloaded once a day, else the local copy is
    kept. ``None`` when neither a download nor a local copy is available."""
    import urllib.request

    data_dir = os.path.abspath(data_dir or os.getenv("DATA_DIR") or os.getcwd())
    target_path = os.path.join(data_dir, CNA_LIST_BASENAME)
    with _CNA_DOWNLOAD_LOCK:
        if os.path.exists(target_path):
            if datetime.fromtimestamp(os.path.getmtime(target_path)).date() == datetime.now().date():
                return target_path
        print(f"Downloading the cve.org CNA list from: {CNA_LIST_URL}")
        try:
            req = urllib.request.Request(
                CNA_LIST_URL, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
            )
            with urllib.request.urlopen(req, timeout=15) as response:
                payload = response.read()
            json.loads(payload)  # a truncated body must not overwrite a good copy
            os.makedirs(data_dir, exist_ok=True)
            tmp_path = target_path + ".tmp"
            with open(tmp_path, "wb") as out_file:
                out_file.write(payload)
            os.replace(tmp_path, target_path)
            return target_path
        except Exception as e:  # noqa: BLE001 - any failure falls back to the local copy
            print(f"Failed to download the cve.org CNA list: {e}")
            return target_path if os.path.exists(target_path) else None


def cna_roster(data_dir=None):
    """How many CNAs the CVE Program currently lists, or ``None`` when the list
    is unavailable.

    Returns ``{"total", "partners", "roles", "shortnames", "retrieved"}``:
    ``total`` is the partners holding an assigning role (``CNA_ASSIGNING_ROLES``)
    — the chart's denominator — ``partners`` is every record on the list
    including the roots and the Secretariat, ``roles`` is the whole role
    breakdown, ``shortnames`` are the assigning partners' short names, and
    ``retrieved`` is the day the local copy was downloaded (the list carries no
    date of its own).
    """
    path = download_cna_list(data_dir)
    if not path:
        return None
    key = (path, os.path.getmtime(path))
    if key in _cna_roster_cache:
        return _cna_roster_cache[key]
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        print(f"Could not read the CNA list {path}: {e}")
        return None
    if not isinstance(data, list) or not data:
        print(f"Unexpected CNA list shape in {path}")
        return None

    members, roles = _extract_assigning_cna_members(data)

    roster = {
        "total": len(members),
        "partners": len(data),
        "roles": roles,
        "shortnames": set(members),
        "members": members,
        "retrieved": datetime.fromtimestamp(os.path.getmtime(path)).strftime("%Y-%m-%d"),
    }
    _cna_roster_cache[key] = roster
    return roster


def _prev_year_month(year, month):
    """Return ``YYYY-MM`` for the calendar month immediately preceding ``year``/``month``."""
    y, mo = int(year), int(month)
    if mo == 1:
        return f"{y - 1:04d}-12"
    return f"{y:04d}-{mo - 1:02d}"


def _month_end_date(year, month):
    """ISO date string ``YYYY-MM-DD`` for the last calendar day of ``year``/``month``."""
    y, mo = int(year), int(month)
    return f"{y:04d}-{mo:02d}-{calendar.monthrange(y, mo)[1]:02d}"


def _github_headers():
    """HTTP headers for GitHub API requests (authenticated when a token is set)."""
    headers = {
        "User-Agent": "VULN-Stats",
        "Accept": "application/vnd.github+json",
    }
    token = os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _select_cna_list_commits_via_git(year_str, cutoffs):
    """Resolve ``{month: (commit_date_iso, sha)}`` using a blobless shallow bare
    git clone of ``CNA_LIST_GIT_URL``.

    Avoids the GitHub REST API completely (no 60 req/hr unauthenticated IP rate
    limit and no token required). ``--filter=blob:none`` fetches only commit and
    tree metadata so ``rev-list --first-parent`` resolves every month-end SHA
    locally; the JSON snapshots themselves are then fetched from
    ``raw.githubusercontent.com`` (also unthrottled by the REST API limit).
    """
    import subprocess
    import tempfile

    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    shallow_since = f"{int(year_str) - 1}-07-01"
    with tempfile.TemporaryDirectory(prefix="cna_roster_git_") as tmpdir:
        bare = os.path.join(tmpdir, "repo.git")
        clone_cmd = [
            "git", "clone", "--bare", "--quiet",
            "--filter=blob:none",
            "--single-branch", "--branch", CNA_LIST_BRANCH,
            f"--shallow-since={shallow_since}",
            CNA_LIST_GIT_URL, bare,
        ]
        res = subprocess.run(clone_cmd, env=env, capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            # Retry without --shallow-since in case the branch has no commits since then
            clone_cmd = [
                "git", "clone", "--bare", "--quiet",
                "--filter=blob:none",
                "--single-branch", "--branch", CNA_LIST_BRANCH,
                CNA_LIST_GIT_URL, bare,
            ]
            res = subprocess.run(clone_cmd, env=env, capture_output=True, text=True, timeout=90)
            if res.returncode != 0:
                raise RuntimeError((res.stderr or res.stdout or f"exit {res.returncode}").strip())

        def _query_all():
            found = {}
            for m, c_iso in cutoffs.items():
                sha = subprocess.check_output(
                    [
                        "git", "-C", bare, "rev-list", "--first-parent", "-n", "1",
                        f"--before={c_iso}", "HEAD", "--", CNA_LIST_PATH,
                    ],
                    env=env, text=True, timeout=15,
                ).strip()
                if sha:
                    c_date = subprocess.check_output(
                        ["git", "-C", bare, "show", "-s", "--format=%cI", sha],
                        env=env, text=True, timeout=15,
                    ).strip()
                    found[m] = (c_date, sha)
            return found

        selected = _query_all()
        if len(selected) < len(cutoffs):
            # Earliest requested month may predate the shallow boundary: unshallow
            # (still --filter=blob:none, so commits/trees only) and re-query.
            unshallow = subprocess.run(
                ["git", "-C", bare, "fetch", "--quiet", "--unshallow"],
                env=env, capture_output=True, text=True, timeout=90,
            )
            if unshallow.returncode == 0:
                selected = _query_all()
        return selected


def _fetch_cna_list_commits_until(earliest_cutoff, latest_cutoff, single_month=False):
    """Return ``[(idx, commit_date_iso, sha), ...]`` for ``CNA_LIST_PATH`` commits
    on ``CNA_LIST_BRANCH`` up to ``latest_cutoff``, stopping once a commit at or
    before ``earliest_cutoff`` has been seen."""
    import urllib.parse
    import urllib.request

    headers = _github_headers()
    per_page = 1 if single_month else 100
    max_pages = 1 if single_month else 10
    commits = []
    idx = 0
    for page in range(1, max_pages + 1):
        params = urllib.parse.urlencode({
            "sha": CNA_LIST_BRANCH,
            "path": CNA_LIST_PATH,
            "until": latest_cutoff,
            "per_page": per_page,
            "page": page,
        })
        req = urllib.request.Request(f"{CNA_LIST_COMMITS_URL}?{params}", headers=headers)
        with urllib.request.urlopen(req, timeout=20) as response:
            page_items = json.loads(response.read())
        if not isinstance(page_items, list) or not page_items:
            break
        oldest_date = None
        for item in page_items:
            if not isinstance(item, dict):
                continue
            sha = item.get("sha")
            commit_obj = item.get("commit") or {}
            c_date = (
                (commit_obj.get("committer") or {}).get("date")
                or (commit_obj.get("author") or {}).get("date")
            )
            if sha and c_date:
                commits.append((idx, c_date, sha))
                idx += 1
                if oldest_date is None or c_date < oldest_date:
                    oldest_date = c_date
        if len(page_items) < per_page or (oldest_date is not None and oldest_date <= earliest_cutoff):
            break
    return commits


def _fetch_cna_list_at_sha(sha):
    """Fetch ``CNAsList.json`` at a specific commit SHA and return ``(total, partners, members)``."""
    import urllib.request

    url = f"https://raw.githubusercontent.com/{CNA_LIST_REPO}/{sha}/{CNA_LIST_PATH}"
    req = urllib.request.Request(
        url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
    )
    with urllib.request.urlopen(req, timeout=20) as response:
        data = json.loads(response.read())
    if not isinstance(data, list) or not data:
        raise ValueError(f"Unexpected CNA list shape at {sha[:10]}")
    members, _ = _extract_assigning_cna_members(data)
    return len(members), len(data), members


def cna_roster_history_details(year_months, data_dir=None, include_members=True):
    """End-of-month listed CNA totals (and optionally member maps) for completed ``YYYY-MM`` months.

    ``CNAsList.json`` itself carries no onboarding dates, only the live roster,
    so month-end snapshots come from the git commit history of that exact file in
    ``CVEProject/cve-website`` (last commit at or before ``YYYY-MM-<last_day>T23:59:59Z``).
    Closed months are immutable and cached on disk in
    ``$DATA_DIR/cve_org_cna_roster_history.json`` so each closed month is fetched
    at most once. Returns ``{ym_str: {"total": int, "members": dict | None}}`` for
    every resolved month (empty dict if offline and uncached).
    """
    yms_norm = sorted({
        f"{int(ym[:4]):04d}-{int(ym[5:7]):02d}"
        for ym in (year_months or ())
        if isinstance(ym, str) and len(ym) >= 7
    })
    if not yms_norm:
        return {}

    data_dir = os.path.abspath(data_dir or os.getenv("DATA_DIR") or os.getcwd())
    cache_path = os.path.join(data_dir, CNA_LIST_HISTORY_BASENAME)

    with _CNA_HISTORY_LOCK:
        cached_months = {}
        if os.path.exists(cache_path):
            try:
                with open(cache_path, "r", encoding="utf-8") as f:
                    payload = json.load(f)
                if (
                    isinstance(payload, dict)
                    and payload.get("source") == _CNA_HISTORY_SOURCE
                    and payload.get("roles") == list(CNA_ASSIGNING_ROLES)
                    and isinstance(payload.get("months"), dict)
                ):
                    cached_months = dict(payload["months"])
            except (OSError, ValueError) as e:
                print(f"Could not read CNA roster history cache {cache_path}: {e}")

        missing = [
            ym for ym in yms_norm
            if not isinstance((cached_months.get(ym) or {}).get("total"), int)
        ]
        # Older caches stored totals and SHAs without member lists; backfill
        # members directly from the cached SHAs without re-cloning git.
        needs_members = [
            ym for ym in yms_norm
            if include_members
            and ym not in missing
            and not isinstance((cached_months.get(ym) or {}).get("members"), dict)
            and isinstance((cached_months.get(ym) or {}).get("sha"), str)
        ]
        attempt_key = (cache_path, tuple(missing), tuple(needs_members))
        if (missing or needs_members) and attempt_key not in _cna_history_attempted:
            _cna_history_attempted.add(attempt_key)
            selected = {}  # ym -> (commit_date, sha)
            for ym in needs_members:
                entry = cached_months[ym]
                selected[ym] = (entry.get("commit_date") or "", entry["sha"])

            if missing:
                cutoffs = {
                    ym: f"{_month_end_date(ym[:4], ym[5:7])}T23:59:59Z"
                    for ym in missing
                }
                earliest_year = min(ym[:4] for ym in missing)
                earliest_cutoff = min(cutoffs.values())
                latest_cutoff = max(cutoffs.values())
                print(
                    f"Fetching end-of-month cve.org CNA counts from git history for: "
                    f"{', '.join(missing)}"
                )
                try:
                    selected.update(_select_cna_list_commits_via_git(earliest_year, cutoffs))
                except Exception as git_err:  # noqa: BLE001 - fall back to GitHub REST API
                    print(
                        f"Git history lookup failed ({git_err}); "
                        f"falling back to GitHub commits API..."
                    )
                    try:
                        commits = _fetch_cna_list_commits_until(
                            earliest_cutoff, latest_cutoff, single_month=(len(missing) == 1),
                        )
                    except Exception as api_err:  # noqa: BLE001 - network/API failure falls back cleanly
                        print(f"Failed to fetch cve.org CNA list commit history: {api_err}")
                        commits = []

                    for ym in missing:
                        c_iso = cutoffs[ym]
                        eligible = [c for c in commits if c[1] <= c_iso]
                        if eligible:
                            _, c_date, sha = max(eligible, key=lambda item: (item[1], -item[0]))
                            selected[ym] = (c_date, sha)
            elif needs_members:
                print(
                    f"Backfilling cached cve.org CNA member rosters for: "
                    f"{', '.join(needs_members)}"
                )

            unique_shas = sorted({sha for _, sha in selected.values()})
            sha_counts = {}
            if unique_shas:
                def _load_one(sha):
                    return sha, _fetch_cna_list_at_sha(sha)

                if len(unique_shas) == 1:
                    try:
                        sha, counts = _load_one(unique_shas[0])
                        sha_counts[sha] = counts
                    except Exception as e:  # noqa: BLE001
                        print(f"Failed to fetch CNA list at {unique_shas[0][:10]}: {e}")
                else:
                    with concurrent.futures.ThreadPoolExecutor(
                        max_workers=min(4, len(unique_shas))
                    ) as ex:
                        futs = {ex.submit(_load_one, sha): sha for sha in unique_shas}
                        for fut in concurrent.futures.as_completed(futs):
                            sha = futs[fut]
                            try:
                                _, counts = fut.result()
                                sha_counts[sha] = counts
                            except Exception as e:  # noqa: BLE001
                                print(f"Failed to fetch CNA list at {sha[:10]}: {e}")

            updated = False
            for ym, (c_date, sha) in selected.items():
                if sha not in sha_counts:
                    continue
                total, partners, members = sha_counts[sha]
                cached_months[ym] = {
                    "total": total,
                    "partners": partners,
                    "sha": sha,
                    "commit_date": c_date,
                    "as_of": _month_end_date(ym[:4], ym[5:7]),
                    "members": members,
                }
                updated = True

            if updated:
                try:
                    os.makedirs(data_dir, exist_ok=True)
                    out_payload = {
                        "source": _CNA_HISTORY_SOURCE,
                        "roles": list(CNA_ASSIGNING_ROLES),
                        "months": dict(sorted(cached_months.items())),
                    }
                    tmp_path = cache_path + ".tmp"
                    with open(tmp_path, "w", encoding="utf-8") as f:
                        json.dump(out_payload, f, indent=2)
                    os.replace(tmp_path, cache_path)
                except OSError as e:
                    print(f"Could not write CNA roster history cache {cache_path}: {e}")

        return {
            ym: {
                "total": cached_months[ym]["total"],
                "members": (
                    cached_months[ym]["members"]
                    if isinstance(cached_months[ym].get("members"), dict)
                    else None
                ),
            }
            for ym in yms_norm
            if isinstance((cached_months.get(ym) or {}).get("total"), int)
        }


def cna_roster_history_ym(year_months, data_dir=None):
    """End-of-month listed CNA counts for a set of ``YYYY-MM`` completed months.

    Thin wrapper around :func:`cna_roster_history_details` returning ``{ym_str: total_int}``.
    """
    details = cna_roster_history_details(year_months, data_dir=data_dir, include_members=True)
    return {ym: info["total"] for ym, info in details.items()}


def cna_roster_history(year, closed_months, data_dir=None):
    """End-of-month listed CNA counts for completed months of ``year``.

    Thin wrapper around :func:`cna_roster_history_ym` returning ``{month_str: total_int}``.
    """
    year_str = str(year)
    yms = [f"{year_str}-{int(m):02d}" for m in (closed_months or ())]
    res = cna_roster_history_ym(yms, data_dir=data_dir)
    return {ym[5:7]: val for ym, val in res.items()}


def _warm_active_cna_roster_history(stats, anchor_date, anchor_month_complete=False):
    """Pre-populate closed-month CNA roster history before worker processes spawn."""
    if not anchor_date or len(anchor_date) < 7:
        return
    year = anchor_date[:4]
    anchor_month = anchor_date[5:7]
    months = [m for m in sorted(stats) if m <= anchor_month and stats[m].get(year)]
    if not months:
        return
    closed = [
        f"{year}-{m}" for m in months
        if not (m == anchor_month and not anchor_month_complete)
    ]
    # Also fetch the month preceding the first plotted month so every month's
    # ladder bar has both its 1st-of-month opening count and month-end count.
    yms = [_prev_year_month(year, months[0])] + closed
    cna_roster_history_ym(yms)


# A record Vulners has not finished processing can carry the assigner's raw
# address (NVD's sourceIdentifier, e.g. "disclosure@vulncheck.com") as its
# ``cna``/``reporter`` instead of the CNA's short name ("VulnCheck"). It is
# transient — the same record reads "VulnCheck" a few hours later — so a run
# just after a CNA's batch counts that CNA twice, once under an address that
# looks like a CNA nobody has seen this year. Seen 2026-11-10: the 02:26 UTC
# page build had 24 such addresses in November (active CNAs 152 vs 133 locally
# six hours later; VulnCheck split 609 + 132). Huntr's "@huntrdev" labels are
# handles, not addresses, and do not match.
_EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
# The address is never mapped by inference — not by contact address, not by
# domain (one domain is shared by up to five distinct CNAs: google.com is
# Google, GoogleCloud, Google_Devices, Mandiant and google_android), and not by
# case-blind spelling (Snow and SNOW are two CNAs). Each such record's CNA is
# read from its own official CVE record, ``cveMetadata.assignerShortName`` on
# the CVE Program's public record API, and cached in DATA_DIR. A record the API
# cannot answer for keeps its address label and is listed in the run's output.
CVE_RECORD_API = "https://cveawg.mitre.org/api/cve/{}"
CVE_ASSIGNER_CACHE_BASENAME = "cve_assigner_cache.json"


class CveAssignerLookup:
    """CVE id -> ``assignerShortName`` from the official CVE record, cached on
    disk (an assigner does not change once a record is published). After the
    first network failure the rest of the run uses the cache only."""

    def __init__(self, data_dir=None):
        data_dir = os.path.abspath(data_dir or os.getenv("DATA_DIR") or os.getcwd())
        self.path = os.path.join(data_dir, CVE_ASSIGNER_CACHE_BASENAME)
        self.cache = {}
        self.dirty = False
        self.offline = False
        self.session = None
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                self.cache = {k: v for k, v in loaded.items() if isinstance(v, str) and v}
        except (OSError, ValueError):
            pass

    def __call__(self, cve_id):
        cve_id = str(cve_id or "").upper()
        if not cve_id.startswith("CVE-"):
            return None
        if cve_id in self.cache:
            return self.cache[cve_id]
        if self.offline:
            return None
        if self.session is None:
            self.session = requests.Session()
            self.session.headers["User-Agent"] = "vuln-stats-dashboard"
        try:
            resp = self.session.get(CVE_RECORD_API.format(cve_id), timeout=15)
            if resp.status_code == 404:
                return None
            resp.raise_for_status()
            meta = resp.json().get("cveMetadata") or {}
        except (requests.RequestException, ValueError) as e:
            print(f"CVE record API unavailable ({e}); assigner addresses stay unresolved.")
            self.offline = True
            return None
        short = meta.get("assignerShortName")
        if not short or str(meta.get("state", "")).upper() != "PUBLISHED":
            return None
        self.cache[cve_id] = short
        self.dirty = True
        return short

    def prefetch(self, cve_ids):
        """Concurrently fetch official CVE records for unresolved ``cve_ids``."""
        if self.offline:
            return
        todo = [
            cid for cid in dict.fromkeys(str(c or "").upper() for c in cve_ids)
            if cid.startswith("CVE-") and cid not in self.cache
        ]
        if len(todo) <= 1:
            return

        def _fetch_one(cve_id):
            if self.offline:
                return cve_id, None, False
            try:
                resp = _http_session().get(
                    CVE_RECORD_API.format(cve_id),
                    headers={"User-Agent": "vuln-stats-dashboard"},
                    timeout=15,
                )
                if resp.status_code == 404:
                    return cve_id, None, False
                resp.raise_for_status()
                meta = resp.json().get("cveMetadata") or {}
            except (requests.RequestException, ValueError) as e:
                return cve_id, str(e), True
            short = meta.get("assignerShortName")
            if not short or str(meta.get("state", "")).upper() != "PUBLISHED":
                return cve_id, None, False
            return cve_id, short, False

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(todo))) as ex:
            for cve_id, val, failed in ex.map(_fetch_one, todo):
                if failed:
                    if not self.offline:
                        print(f"CVE record API unavailable ({val}); assigner addresses stay unresolved.")
                        self.offline = True
                elif val:
                    self.cache[cve_id] = val
                    self.dirty = True

    def save(self):
        if not self.dirty:
            return
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.cache, f, separators=(",", ":"), sort_keys=True)
            os.replace(tmp, self.path)
        except OSError as e:
            print(f"Could not save {self.path}: {e}")


def cna_label_folds(short_names, labels, roster):
    """``{official short name: archive label}`` for short names the archive
    spells differently (``Samsung_Mobile`` → ``SamsungMobile``). A fold happens
    only when it cannot merge two CNAs: the archive label differs from the
    short name in case and punctuation alone, is the only archive label that
    does, is not itself a short name on the cve.org roster, and no other roster
    short name normalises to the same key (Snow / SNOW). Without the roster,
    nothing is folded."""
    if not roster:
        return {}
    key = lambda x: re.sub(r"[^a-z0-9]", "", x.lower())
    roster_keys = collections.Counter(key(s) for s in roster["shortnames"])
    by_key = collections.defaultdict(set)
    for label in labels:
        by_key[key(label)].add(label)
    folds = {}
    for short in short_names:
        k = key(short)
        twins = by_key.get(k, set()) - {short}
        if (len(twins) == 1 and roster_keys[k] <= 1
                and not (twins & roster["shortnames"]) and short not in labels):
            folds[short] = next(iter(twins))
    return folds


# ── Kernel bug-fix discovery vs CVE publishing ───────────────────────────────
# HAND-TRANSCRIBED DATA. The top panel of the kernel-fixes slide is not in the
# archive: it comes from LWN's chart "Bugs introduced and fixed by release",
# Jonathan Corbet, "Development statistics for the 7.2 kernel", LWN.net,
# 2026-08-17, file fixes-7.2.svg (CC BY-SA 4.0). The SVG is matplotlib output,
# so the values below were read off its polylines against the y-axis ticks
# (0..4000, 38.786 px per 1000) rather than estimated by eye; they are still a
# transcription of a published chart, not LWN's underlying data, and are
# rounded to the nearest commit. One release = one x position, v4.0 .. v7.2.
# The four series carry LWN's own legend names.
# The article's text gives 4,830 commits with Fixes tags in 7.2; the chart's
# "Bugs Fixed" polyline reads 4,549 at 7.2 (and "Commits fixed" 4,306). The
# chart evidently counts on a narrower basis than the prose — likely only Fixes
# tags whose target commit lies within the plotted history. The slide draws the
# chart's numbers, since that is what was transcribed, and says so.
LWN_FIXES_SOURCE_URL = "https://lwn.net/Articles/1088776/"   # "Development statistics for the 7.2 kernel", 2026-08-17
LWN_FIXES_ARTICLE_72_COMMITS = 4830   # the prose figure, for the record; not drawn
LWN_FIXES_RELEASES = [
    "4.0", "4.1", "4.2", "4.3", "4.4", "4.5", "4.6", "4.7", "4.8", "4.9", "4.10", "4.11", "4.12", "4.13",
    "4.14", "4.15", "4.16", "4.17", "4.18", "4.19", "4.20",
    "5.0", "5.1", "5.2", "5.3", "5.4", "5.5", "5.6", "5.7", "5.8", "5.9", "5.10", "5.11", "5.12", "5.13",
    "5.14", "5.15", "5.16", "5.17", "5.18", "5.19",
    "6.0", "6.1", "6.2", "6.3", "6.4", "6.5", "6.6", "6.7", "6.8", "6.9", "6.10", "6.11", "6.12", "6.13",
    "6.14", "6.15", "6.16", "6.17", "6.18", "6.19",
    "7.0", "7.1", "7.2",
]
LWN_FIXES_SERIES = {
    # green, thick — Fixes: tags in the release, i.e. bugs fixed
    "Bugs Fixed": [
        239, 272, 355, 361, 380, 400, 435, 598, 628, 785, 804, 991, 884, 927, 1073, 1201, 1198, 1056, 1088, 1161, 1208,
        1222, 1420, 1420, 1458, 1604, 1651, 1548, 1551, 1771, 1700, 2001, 1717, 1740, 1976, 1872, 1667, 2031, 1918, 1993, 1903,
        2112, 2211, 2334, 2089, 1951, 2029, 1991, 1793, 2036, 2134, 1910, 1923, 2151, 2021, 1958, 2036, 2043, 2041, 2121, 2197,
        2940, 3714, 4549,
    ],
    # blue, thin — distinct commits named by those Fixes: tags
    "Commits fixed": [
        229, 263, 345, 350, 365, 389, 427, 579, 607, 744, 765, 945, 853, 875, 1016, 1135, 1155, 1016, 1053, 1120, 1153,
        1165, 1357, 1378, 1398, 1506, 1573, 1472, 1473, 1660, 1602, 1894, 1635, 1690, 1886, 1787, 1564, 1933, 1827, 1885, 1820,
        2021, 2102, 2220, 1992, 1833, 1914, 1867, 1704, 1930, 2019, 1844, 1841, 2049, 1929, 1868, 1952, 1968, 1966, 2028, 2088,
        2797, 3547, 4306,
    ],
    # brown, thick — bugs introduced in the release (found so far)
    "Bugs introduced": [
        733, 754, 1216, 1100, 1015, 1100, 1353, 1219, 1636, 1555, 1494, 1452, 1725, 1455, 1580, 1621, 1559, 1485, 1497, 1788, 1743,
        1647, 1630, 1657, 1648, 1799, 1790, 1761, 1944, 1918, 1574, 1903, 1632, 1576, 1811, 1771, 1734, 1484, 1455, 1570, 1763,
        1699, 1353, 1422, 1430, 1342, 1387, 1265, 1336, 1698, 1197, 1144, 1295, 1110, 1029, 869, 1163, 1073, 818, 842, 839,
        548, 331, 1,
    ],
    # orange, thin — commits in the release later named by a Fixes: tag
    "Buggy commits introduced": [
        500, 546, 778, 707, 646, 725, 868, 767, 984, 924, 905, 876, 1035, 920, 969, 975, 967, 964, 964, 1060, 1087,
        1081, 1064, 1080, 1065, 1065, 1125, 989, 1161, 1228, 1051, 1173, 1028, 1002, 1141, 1099, 996, 992, 947, 1057, 1110,
        1042, 897, 905, 893, 919, 908, 861, 841, 950, 852, 765, 857, 737, 739, 605, 780, 726, 614, 607, 583,
        417, 273, 1,
    ],
}
# Mainline release dates, so the x-axis is time. 4.x and 5.16–5.19 from the
# kernel's release history; 5.0–5.15, 6.x and 7.x from the kernel.org tarball
# listing (mirrors.edge.kernel.org/pub/linux/kernel/v*.x/, which stamps the
# day after a Sunday release — a day's drift that does not show on this axis).
LWN_FIXES_RELEASE_DATES = {
    "4.0": "2015-04-12", "4.1": "2015-06-21", "4.2": "2015-08-30", "4.3": "2015-11-01", "4.4": "2016-01-10",
    "4.5": "2016-03-13", "4.6": "2016-05-15", "4.7": "2016-07-24", "4.8": "2016-10-02", "4.9": "2016-12-11",
    "4.10": "2017-02-19", "4.11": "2017-04-30", "4.12": "2017-07-02", "4.13": "2017-09-03", "4.14": "2017-11-12",
    "4.15": "2018-01-28", "4.16": "2018-04-01", "4.17": "2018-06-03", "4.18": "2018-08-12", "4.19": "2018-10-22",
    "4.20": "2018-12-23",
    "5.0": "2019-03-04", "5.1": "2019-05-06", "5.2": "2019-07-08", "5.3": "2019-09-16", "5.4": "2019-11-25",
    "5.5": "2020-01-27", "5.6": "2020-03-30", "5.7": "2020-06-01", "5.8": "2020-08-03", "5.9": "2020-10-12",
    "5.10": "2020-12-14", "5.11": "2021-02-15", "5.12": "2021-04-26", "5.13": "2021-06-28", "5.14": "2021-08-30",
    "5.15": "2021-10-31", "5.16": "2022-01-09", "5.17": "2022-03-20", "5.18": "2022-05-22", "5.19": "2022-07-31",
    "6.0": "2022-10-03", "6.1": "2022-12-12", "6.2": "2023-02-20", "6.3": "2023-04-24", "6.4": "2023-06-26",
    "6.5": "2023-08-27", "6.6": "2023-10-30", "6.7": "2024-01-08", "6.8": "2024-03-10", "6.9": "2024-05-13",
    "6.10": "2024-07-15", "6.11": "2024-09-15", "6.12": "2024-11-18", "6.13": "2025-01-20", "6.14": "2025-03-24",
    "6.15": "2025-05-26", "6.16": "2025-07-28", "6.17": "2025-09-29", "6.18": "2025-12-01", "6.19": "2026-02-09",
    "7.0": "2026-04-13", "7.1": "2026-06-14", "7.2": "2026-08-17",
}
KERNEL_FIXES_SERIES = "Bugs Fixed"     # the series drawn: Fixes: tags per release
KERNEL_FIXES_WINDOW_START = "2022-01-01"   # the archive's daily counts begin here
# The kernel's own CNA, as the dashboard names it (record ``cna``/``reporter``
# "Linux"); it began assigning CVEs in February 2024, so cycles before that
# carry no kernel CVEs and are excluded from the CVE plateau.
KERNEL_CNA = "Linux"
KERNEL_CNA_START = "2024-02-01"
# The slide's shared calendar axis. The plateau above is still measured from
# KERNEL_FIXES_WINDOW_START (5.17 onwards) and quoted in the label; only the
# bars start here, a month before the kernel CNA's first assignment.
KERNEL_CALENDAR_START = "2024-01-01"


def daily_publication_series(daily_counts, start_date, end_date):
    """Continuous daily publication counts from ``daily_counts[year][mm-dd]``
    between two ISO dates inclusive, as ``(dates, counts)``."""
    start = date.fromisoformat(start_date)
    end = date.fromisoformat(end_date[:10])
    dates, counts = [], []
    cur = start
    while cur <= end:
        dates.append(datetime(cur.year, cur.month, cur.day))
        counts.append(daily_counts.get(str(cur.year), {}).get(cur.strftime("%m-%d"), 0))
        cur += timedelta(days=1)
    return dates, counts


# ── EPSS: recency penalty and recall ─────────────────────────────────────────
# Two slides re-render panels of cve_epss_comparison.py's dashboards from the
# monthly pass. The archive side is collected here (``epss_rows``: one row per
# CVE of the last seven years — id, publication day, exploited-in-the-wild
# flag); the EPSS side is the daily score feeds from empiricalsec/epss_scores,
# fetched and read exactly as that script does (the helpers below are ported
# from it). The feeds are only touched when the slides render, i.e. locally.
EPSS_HIGH_CUTOFF = 0.10            # "EPSS flagged it": score at/above this
EPSS_FEED_BASE_URL = "https://raw.githubusercontent.com/empiricalsec/epss_scores/main"
AGING_SNAPSHOTS_BACK = 3           # snapshots at the anchor feed date, -1y, -2y, -3y
AGING_MAX_AGE = 3                  # cohort ages 0..3 tracked per snapshot
AGING_MAX_DATE_DRIFT_DAYS = 14     # reject a resolved snapshot further than this from target
EPSS_RECALL_YEARS_BACK = 3         # recall slide: anchor year and the three before it
# Rows are kept for cohorts the oldest snapshot can see: anchor year - 3 (oldest
# snapshot) - 3 (its oldest cohort).
EPSS_ROWS_YEARS_BACK = AGING_SNAPSHOTS_BACK + AGING_MAX_AGE


def _epss_data_dir():
    return os.path.abspath(os.getenv("DATA_DIR") or os.getcwd())


def download_latest_epss_scores(data_dir=None):
    """Path to the newest EPSS daily feed (today, walking back up to 7 days),
    downloaded into ``data_dir`` unless already there; falls back to the newest
    local feed. Ported from cve_epss_comparison.py."""
    _local_only("EPSS feeds")
    import urllib.error
    import urllib.request

    data_dir = os.path.abspath(data_dir or _epss_data_dir())
    os.makedirs(data_dir, exist_ok=True)
    today = datetime.now()
    for i in range(7):
        date_check = today - timedelta(days=i)
        file_name = f"epss_scores-{date_check.strftime('%Y-%m-%d')}.csv.gz"
        target_path = os.path.join(data_dir, file_name)
        if os.path.exists(target_path) and os.path.getsize(target_path) > 0:
            return target_path
        url = f"{EPSS_FEED_BASE_URL}/{date_check.strftime('%Y')}/{file_name}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
            with urllib.request.urlopen(req, timeout=15) as response:
                payload = response.read()
            with open(target_path, "wb") as out_file:
                out_file.write(payload)
            print(f"Downloaded EPSS feed {file_name}")
            return target_path
        except urllib.error.HTTPError as e:
            if e.code != 404:
                print(f"HTTP error downloading {file_name}: {e}")
        except Exception as e:  # noqa: BLE001
            print(f"Error downloading {file_name}: {e}")
    existing = sorted(glob.glob(os.path.join(data_dir, "epss_scores-*.csv.gz")))
    if existing:
        print(f"EPSS feed download failed; using newest local feed {os.path.basename(existing[-1])}")
        return existing[-1]
    raise RuntimeError("No EPSS feed could be downloaded and none is present locally.")


def download_historical_epss_scores(data_dir, target_date_str):
    """``(path, actual_date)`` for the EPSS feed nearest ``target_date_str``
    (exact day first, then ±1..7 days). Ported from cve_epss_comparison.py."""
    _local_only("EPSS feeds")
    import urllib.error
    import urllib.request

    target_date = datetime.strptime(target_date_str, "%Y-%m-%d")
    for offset in [0] + [d for i in range(1, 8) for d in (-i, i)]:
        date_check = target_date + timedelta(days=offset)
        date_str = date_check.strftime("%Y-%m-%d")
        file_name = f"epss_scores-{date_str}.csv.gz"
        target_path = os.path.join(data_dir, file_name)
        if os.path.exists(target_path) and os.path.getsize(target_path) > 0:
            return target_path, date_str
        url = f"{EPSS_FEED_BASE_URL}/{date_check.strftime('%Y')}/{file_name}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
            with urllib.request.urlopen(req, timeout=60) as response:
                payload = response.read()
            with open(target_path, "wb") as out_file:
                out_file.write(payload)
            print(f"Downloaded EPSS feed {file_name}")
            return target_path, date_str
        except urllib.error.HTTPError as e:
            if e.code != 404:
                print(f"HTTP error downloading {file_name}: {e}")
        except Exception as e:  # noqa: BLE001
            print(f"Error downloading {file_name}: {e}")
    existing = sorted(glob.glob(os.path.join(data_dir, target_date.strftime("epss_scores-%Y-*.csv.gz"))))
    if existing:
        best = existing[-1]
        return best, os.path.basename(best).replace("epss_scores-", "").replace(".csv.gz", "")
    raise RuntimeError(f"No EPSS feed near {target_date_str} could be downloaded and none is present locally.")


def load_epss_scores_csv(csv_gz_path):
    """``{CVE-ID: epss}`` from one daily feed. Ported from cve_epss_comparison.py."""
    epss_map = {}
    with gzip.open(csv_gz_path, "rt", encoding="utf-8") as f:
        header = f.readline()
        if header.startswith("#"):
            header = f.readline()
        if not header:
            return epss_map
        cols = [c.strip() for c in next(csv.reader([header]))]
        try:
            cve_idx = cols.index("cve")
            epss_idx = cols.index("epss")
        except ValueError:
            return epss_map
        need = max(cve_idx, epss_idx) + 1
        for line in f:
            if '"' in line:
                parts = next(csv.reader([line]))
            else:
                parts = line.rstrip("\r\n").split(",")
            if len(parts) < need:
                continue
            cve = parts[cve_idx]
            epss_val = parts[epss_idx]
            if cve and epss_val:
                try:
                    epss_map[cve.upper()] = float(epss_val)
                except ValueError:
                    pass
    return epss_map


def read_epss_model_version(csv_gz_path):
    """The feed's model version from its leading comment line, or ``None``."""
    try:
        with gzip.open(csv_gz_path, "rt", encoding="utf-8") as f:
            first_line = f.readline()
    except Exception:  # noqa: BLE001
        return None
    if not first_line.startswith("#"):
        return None
    mv = re.search(r"model_version\s*:\s*([^,\s]+)", first_line)
    return mv.group(1) if mv else None


def epss_date_from_filename(csv_gz_path):
    mv = re.search(r"epss_scores-(\d{4}-\d{2}-\d{2})\.csv\.gz$", os.path.basename(csv_gz_path or ""))
    return mv.group(1) if mv else None


def _shift_years(date_obj, years_back):
    try:
        return date_obj.replace(year=date_obj.year - years_back)
    except ValueError:
        return date_obj.replace(year=date_obj.year - years_back, day=28)


def resolve_aging_snapshots(data_dir, anchor_date_str, anchor_path):
    """The anchor feed plus ``AGING_SNAPSHOTS_BACK`` feeds exactly one year apart
    (oldest first), each ``{target, date, path, model_version}``; a feed that
    cannot be fetched or drifts too far from its target is skipped. Ported from
    cve_epss_comparison.py."""
    anchor_date = datetime.strptime(anchor_date_str, "%Y-%m-%d")
    snapshots = [{"target": anchor_date_str, "date": anchor_date_str, "path": anchor_path,
                  "model_version": read_epss_model_version(anchor_path)}]

    def _resolve_one(years_back):
        target_dt = _shift_years(anchor_date, years_back)
        target_str = target_dt.strftime("%Y-%m-%d")
        try:
            path, actual_date = download_historical_epss_scores(data_dir, target_str)
        except Exception as e:  # noqa: BLE001
            print(f"EPSS snapshot {target_str} unavailable ({e}); skipped.")
            return None
        drift = abs((datetime.strptime(actual_date, "%Y-%m-%d") - target_dt).days)
        if drift > AGING_MAX_DATE_DRIFT_DAYS:
            print(f"EPSS snapshot {target_str} resolved to {actual_date}, {drift} days off; skipped.")
            return None
        return {"target": target_str, "date": actual_date, "path": path,
                "model_version": read_epss_model_version(path)}

    with concurrent.futures.ThreadPoolExecutor(max_workers=AGING_SNAPSHOTS_BACK) as ex:
        for snap in ex.map(_resolve_one, range(1, AGING_SNAPSHOTS_BACK + 1)):
            if snap is not None:
                snapshots.append(snap)
    snapshots.sort(key=lambda snap: snap["date"])
    return snapshots


def cohort_aging_from_rows(epss_rows, snapshots, keep_path=None, out_maps=None):
    """Phase two of cve_epss_comparison.py's ``load_epss_cohort_aging_data``, run
    over the rows the monthly pass already holds instead of a second archive
    scan: for every (snapshot, publication-year cohort) the scores that snapshot
    gave the cohort's CVEs published on or before the snapshot date. Returns
    ``{snapshot_date: {year: {"scores", "eligible", "missing"}}}``.

    When ``keep_path`` and ``out_maps`` are given, the loaded score map for
    ``keep_path`` is stored in ``out_maps[keep_path]`` so callers (e.g.
    ``_epss_context``) do not decompress the anchor feed a second time."""
    for snap in snapshots:
        snap_year = int(snap["date"][:4])
        snap["cohort_years"] = [str(snap_year - age) for age in range(AGING_MAX_AGE + 1)]

    # Group rows by publication year once rather than scanning all rows per snapshot.
    by_year = collections.defaultdict(list)
    for cve_key, published_day, _wild in epss_rows:
        by_year[published_day[:4]].append((cve_key, published_day))

    def _score_snap(snap):
        snap_date = snap["date"]
        snap_years = snap["cohort_years"]
        epss_map = load_epss_scores_csv(snap["path"])
        n_scores = len(epss_map)
        get_score = epss_map.get
        bucket_out = {}
        for year in snap_years:
            yr_scores = []
            elig = 0
            miss = 0
            for cve_key, published_day in by_year.get(year, ()):
                if published_day > snap_date:
                    continue
                elig += 1
                epss_val = get_score(cve_key)
                if epss_val is not None:
                    yr_scores.append(epss_val)
                else:
                    miss += 1
            bucket_out[year] = {"scores": np.array(yr_scores), "eligible": elig, "missing": miss}
        kept = epss_map if (keep_path and snap["path"] == keep_path) else None
        return snap_date, n_scores, bucket_out, kept

    res = {}
    if len(snapshots) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(snapshots))) as ex:
            results_list = list(ex.map(_score_snap, snapshots))
    else:
        results_list = [_score_snap(s) for s in snapshots]

    for snap, (snap_date, n_scores, bucket_out, kept) in zip(snapshots, results_list):
        snap["n_scores"] = n_scores
        res[snap_date] = bucket_out
        if kept is not None and out_maps is not None:
            out_maps[keep_path] = kept
    return res


def calculate_cohort_aging_stats(aging_data, snapshots):
    """Ported verbatim in substance from cve_epss_comparison.py: share of each
    scored cohort at/above ``EPSS_HIGH_CUTOFF`` by publication year and by cohort
    age at scoring time, plus each snapshot's own oldest-to-newest fall."""
    cells = {}
    by_age = {age: {} for age in range(AGING_MAX_AGE + 1)}
    for snap in snapshots:
        snap_date = snap["date"]
        snap_year = int(snap_date[:4])
        cells[snap_date] = {}
        for year, bucket in aging_data[snap_date].items():
            year_scores = bucket["scores"]
            n_scored = len(year_scores)
            age = snap_year - int(year)
            if n_scored == 0:
                cells[snap_date][year] = None
                continue
            pct_ge_cutoff = float(np.sum(year_scores >= EPSS_HIGH_CUTOFF)) / n_scored * 100
            cells[snap_date][year] = {
                "age": age, "year": year, "n_scored": n_scored, "eligible": bucket["eligible"],
                "missing": bucket["missing"],
                "unscored_pct": bucket["missing"] / bucket["eligible"] * 100 if bucket["eligible"] else 0.0,
                "pct_ge_cutoff": pct_ge_cutoff,
                "median": float(np.median(year_scores)), "mean": float(np.mean(year_scores)),
            }
            by_age[age][snap_date] = pct_ge_cutoff
    age_spread = {}
    for age, per_snapshot in by_age.items():
        if per_snapshot:
            values = list(per_snapshot.values())
            age_spread[age] = {"min": min(values), "max": max(values), "spread": max(values) - min(values),
                               "mean": sum(values) / len(values), "n_snapshots": len(values)}
    oldest_age = max(age_spread) if age_spread else AGING_MAX_AGE
    drops = {}
    for snap_date, snap_cells in cells.items():
        snap_year = int(snap_date[:4])
        base = snap_cells.get(str(snap_year - oldest_age))
        newest = snap_cells.get(str(snap_year))
        if base and newest and base["pct_ge_cutoff"] > 0:
            ratio = newest["pct_ge_cutoff"] / base["pct_ge_cutoff"]
            drops[snap_date] = {"ratio": ratio, "drop_pct": (1 - ratio) * 100, "from_age": oldest_age}
    return {"cells": cells, "by_age": by_age, "age_spread": age_spread, "drops": drops, "oldest_age": oldest_age}


def epss_recall_by_year(epss_rows, epss_map, anchor_date, years, exploited_ids=None):
    """Per publication year, the same-period (Jan 1 → anchor month-day) sets
    cve_epss_comparison.py's overlap chart uses: CVEs the latest feed scores above
    ``EPSS_HIGH_CUTOFF`` and exploited CVEs, and the share of the exploited ones
    EPSS flagged (recall). "Exploited" is membership of ``exploited_ids`` (the
    CISA KEV catalog on the slide) when given, else the archive's wildExploited
    flag as the standalone script uses."""
    cutoff_md = anchor_date[5:10]
    out = []
    for year in years:
        epss_set, wild_set, pop = set(), set(), 0
        for cve_key, published_day, wild in epss_rows:
            if published_day[:4] != year or published_day[5:10] > cutoff_md:
                continue
            pop += 1
            val = epss_map.get(cve_key)
            if val is not None and val > EPSS_HIGH_CUTOFF:
                epss_set.add(cve_key)
            if (cve_key in exploited_ids) if exploited_ids is not None else wild:
                wild_set.add(cve_key)
        both = epss_set & wild_set
        out.append({
            "year": year, "pop": pop, "n_epss": len(epss_set), "n_wild": len(wild_set), "both": len(both),
            "epss_only": len(epss_set - wild_set), "expl_only": len(wild_set - epss_set),
            "recall": (len(both) / len(wild_set) * 100.0) if wild_set else 0.0,
        })
    return out, cutoff_md


# ── NVD status charts ────────────────────────────────────────────────────────
# Every CVE carries the NVD ``vulnStatus`` it was published with; these two
# charts count them by year and by week. Only the six NVD workflow statuses are
# drawn — "Reserved" (no status) and "Rejected" are never in the picture.
STATUS_START_YEAR = 2022            # the yearly bars start here
STATUS_WEEKLY_START = "2024-01-01"  # the weekly chart starts on the first Monday on/after
# Bottom-to-top stack order of the yearly bars and of the weekly areas.
STATUS_BAR_ORDER = ["Analyzed", "Modified", "Undergoing Analysis", "Awaiting Analysis", "Received", "Deferred"]
STATUS_STACK_ORDER = list(STATUS_BAR_ORDER)
STATUS_COLORS = {
    "Analyzed": "#1E90FF",            # Dodger Blue
    "Modified": "#70A1FF",            # Sky Blue
    "Undergoing Analysis": "#ECCC68", # Warm Yellow
    "Awaiting Analysis": "#FFA502",   # Orange
    "Received": "#FF4757",            # Vibrant Red
    "Deferred": "#747D8C",            # Slate Gray
}
# The statuses that mean "NVD has not looked at this yet".
STATUS_QUEUE = ("Undergoing Analysis", "Awaiting Analysis", "Received")
# The per-CNA status charts: every CVE published from this day through the
# Sunday ending the last full week on or before the anchor (matching the weekly
# status chart's full-weeks cutoff), grouped by CNA, the top TOP_N named and
# the rest pooled into one "Others" row.
STATUS_CNA_START = "2026-01-01"
# Left-to-right order of the per-CNA bars: analysed, then the queue, then deferred.
STATUS_CNA_ORDER = list(STATUS_BAR_ORDER)
# The three enrichment fields measured on non-Analyzed/non-Modified CVEs
# (provided by either the CNA or an ADP): (key, label, solid CNA color, lighter ADP color).
# Colors align with the NVD status palette (Analyzed/Modified blues, queue warm orange/yellow)
# plus the dashboard's C_GREEN for CPE.
UNANALYZED_ENRICHMENT_METRICS = (
    ("cvss", "CVSS", STATUS_COLORS["Analyzed"], STATUS_COLORS["Modified"]),
    ("cwe",  "CWE",  STATUS_COLORS["Awaiting Analysis"], STATUS_COLORS["Undergoing Analysis"]),
    ("cpe",  "CPE",  C_GREEN, "#7BED9F"),
)


def _last_full_week_sunday(anchor_date):
    """Sunday ending the last complete Mon–Sun week on or before ``anchor_date``."""
    anchor = date.fromisoformat(anchor_date[:10])
    return anchor - timedelta(days=(anchor.weekday() + 1) % 7)

# ── Sankey lane colors ───────────────────────────────────────────────────────
# A lane's color belongs to its *place* in the ranking, not to the CNA's name.
# Keying it by name (as this did) leaves any CNA that climbs into the top 15
# without a color of its own — it fell through to the "Others" gray, the one
# color that means "not a ranked lane at all". Ranks are permanent; the CNAs
# holding them are not.
#
# Fifteen lanes that must be told apart *anywhere* on the picture, not only where
# they touch: a reader matches a thin lane on the far right against the legend
# on the left, and lanes further down the stack are thin enough that rank 7 and
# rank 9 sit a hair apart. The old palette maximised only touching pairs and
# carried three near-identical reds (ranks 1, 7, 9: ΔE 3–6), two yellows (2.6),
# three purples and three greens, so it failed exactly that reading.
#
# This set is eight hue families 45° apart in OKLCH, each in a deep and a pale
# tier, so any two lanes differ by hue name or by an obvious lightness step,
# with #FF4757 pinned to rank 1 (the dashboard's accent stays on the biggest
# CNA) and the "Others" gray as the tail lane. Found by search under the dataviz
# validator's rules on the dark #1E1E1E surface, then ordered so touching ranks
# are furthest apart: worst touching pair ΔE 25.4 normal / 21.3 protan-deutan;
# worst pair *anywhere* (gray included) 9.2 normal / 5.6 CVD, against 2.6 / 0.4
# before. Every lane ≥ 3:1 contrast, chroma ≥ 0.10. Re-run the validator
# (all pairs, --mode dark --surface #1E1E1E) if you touch a colour or the order.
SANKEY_RANK_COLORS = [
    "#FF4757",   # 1  Coral Red      (also C_RED, the dashboard's accent)
    "#A5FAAD",   # 2  Pale Mint
    "#14A8A3",   # 3  Teal
    "#EDED1D",   # 4  Yellow
    "#FAADDC",   # 5  Pale Pink
    "#BC1DD3",   # 6  Magenta
    "#FB9B8E",   # 7  Salmon
    "#933EF9",   # 8  Violet
    "#82D5FF",   # 9  Sky Blue
    "#35A35F",   # 10 Green
    "#B4ADFC",   # 11 Lavender
    "#BD7228",   # 12 Brown
    "#7CFDF6",   # 13 Aqua
    "#2891EC",   # 14 Blue
    "#FFBC64",   # 15 Peach
]
SANKEY_OTHERS_COLOR = C_GRAY   # the pooled tail lane, and everyone below rank 15


def sankey_rank_colors(ranked_names):
    """Map top CNAs to their rank color. ``ranked_names`` must be in rank order."""
    return {
        name: SANKEY_RANK_COLORS[i]
        for i, name in enumerate(ranked_names[:len(SANKEY_RANK_COLORS)])
    }


def sankey_lane_colors(stack_order, rank_colors=None):
    """Color every lane of a Sankey stack, given its top-to-bottom order.

    The 15 rank colors are the only colors any Sankey uses: a CNA holding a rank
    wears that rank's color in every chart, which is what lets one be followed
    across them. A chart that names more CNAs than there are ranks — the
    incomplete-month one also names whoever leads the previous month or last
    year's column — paints those lanes in the "Others" gray, since being outside
    the top 15 is exactly what they have in common.
    """
    rank_colors = rank_colors or {}
    return {name: rank_colors.get(name, SANKEY_OTHERS_COLOR) for name in stack_order}


# ── Cumulative-chart geometry ────────────────────────────────────────────────
# The year-over-year cumulative chart is drawn at a *fixed* vertical scale: one
# inch of axes height is always _CUM_CVES_PER_INCH CVEs. A record year therefore
# makes the picture taller rather than squashing every earlier curve towards the
# floor — the whole point of the chart is that the gap between the years is
# legible, and an autoscaled axis erases exactly that as the top curve runs away.
#
# Growth cannot go on forever, so it stops at _CUM_FIG_H_MAX (90% of square). From
# there the figure is frozen and the axis compresses the way an autoscaled one
# always would.
_CUM_FIG_W = 14.0            # inches; the chart's width never changes
_CUM_FIG_H_MIN = 9.0         # the shape the chart had before it started growing
# Tallest figure: 90% of the 14.151in at which the tight-cropped PNG was square.
# With the 2× previous-year line always on the axis (axis_peak) the chart sits at this
# cap every day, so in practice it is the chart's fixed height.
_CUM_FIG_H_MAX = 14.151 * 0.9
_CUM_AXES_TOP_IN = 0.909     # inches reserved above the axes for the title
_CUM_AXES_BOTTOM_IN = 0.701  # inches below it: month ticks + the footer stamp
# 50,571 CVEs — 2025's full-year total plus the headroom below — over 7.3905in of
# axes. That is the scale the chart already had when this was introduced, so
# locking it left the picture of the day untouched and only bites later.
_CUM_CVES_PER_INCH = 6842.8
_CUM_HEADROOM = 1.05         # blank space kept above the tallest curve

# ── Publishing-speed-chart geometry ──────────────────────────────────────────
# Same idea for the YoY publishing-speed chart: one inch of axes height is always
# _SPEED_PER_INCH CVEs/day, so a faster year lifts the red curve off the blue one
# instead of pressing both towards the floor, and the two years stay comparable
# against the same ruler from one run to the next. It grows until the saved PNG
# is square, then the figure is frozen and the axis compresses as before.
_SPEED_FIG_W = 14.0            # inches; the chart's width never changes
_SPEED_FIG_H_MIN = 7.0         # the shape the chart had before it started growing
_SPEED_FIG_H_MAX = 14.085      # tallest figure whose tight-cropped PNG is square
_SPEED_AXES_TOP_IN = 0.6467    # inches reserved above the axes for the title
_SPEED_AXES_BOTTOM_IN = 0.6406 # inches below it: month ticks + the footer stamp
# 346.7 CVEs/day — the 2026 peak of the 30-day average plus the headroom below —
# over 5.7127in of axes, i.e. the scale the chart already had when this was
# introduced. Locking it left the picture of the day untouched.
_SPEED_PER_INCH = 60.69
_SPEED_HEADROOM = 1.05         # blank space kept above the fastest curve

# Monthly-flow Sankey: the two text gutters flanking the columns. Both hold text
# sized in points, so they are reserved in inches and converted to data units at
# draw time (see ``plot_custom_sankey_flow``) — a data-unit margin would mean
# something different in January than in December. The left gutter holds the CNA
# names, the right the last column's values, the cumulative ruler, and the
# overhang of the last header, which is the widest of them ("Aug 1-15" while the
# month is still running).
_SANKEY_GUTTER_IN = 2.55     # inches reserved left of the first column
_SANKEY_VALUES_IN = 1.78     # inches reserved right of the last column

# Monthly-flow Sankey: the vertical frame. The columns all hang from
# ``_SANKEY_Y_TOP`` and the busiest one reaches ``_SANKEY_Y_FLOOR``, which fixes
# the CVEs-per-y-unit scale for the whole picture; everything below the floor is
# the room the callout and the logo sit in. The figure is sized so the y unit
# keeps the value it had at 17.5in (66.86 units per inch) — point-sized text then
# occupies the same fraction of the picture as before, and the extra height goes
# entirely to the bands, which is what it was asked for.
_SANKEY_FIG_W = 19.25
_SANKEY_FIG_H = 20.5
_SANKEY_Y_TOP = 985.0        # the shared baseline every column starts from
_SANKEY_Y_FLOOR = -205.0     # where the busiest column's underside lands
_SANKEY_Y_BOTTOM = -250.0    # bottom of the axis
# Lanes are separated by shrinking each band inward by this much rather than by
# spacing them apart: spacing would push every boundary below it off the CVE
# scale, an inset costs no layout at all. ``_SANKEY_MIN_BAND`` keeps a lane too
# thin to survive the inset visible as a hairline.
_SANKEY_BAND_INSET = 1.8
_SANKEY_MIN_BAND = 1.0
_SANKEY_LABEL_MIN_H = 12.5   # y units a lane needs before its value is printed
_SANKEY_CALLOUT_Y = 5.0      # where the callout sits inside the empty wedge
# Gap kept between the callout's headline and the growth curve overhead, in CVEs
# (the y axis is the CVE axis). Text that grazes the curve reads as attached to
# it; a tenth of a ruler step is enough daylight to keep it its own object.
_SANKEY_CALLOUT_CLEAR = 25.0
# How close to a whole reference month still counts as carrying one. The callout
# names the number of CNAs whose sum lands *nearest* the whole month (ties go to
# the fewer CNAs); this is only the floor below which no sentence is drawn.
_SANKEY_ALMOST = 0.85


def _spread_label_ys(targets, min_gap, lo, hi):
    """Nudge labels apart without reordering them.

    ``targets`` is the y each label wants — its lane's center — listed
    top-to-bottom; the return is the y each one gets: as close to its target as
    a ``min_gap`` spacing inside ``[lo, hi]`` allows. Lanes drawn to a true
    scale stack the small ones far tighter than their own text, and this is what
    keeps that text readable without handing those lanes height they did not
    earn.
    """
    ys = list(targets)
    n = len(ys)
    if n == 0:
        return ys
    for i in range(1, n):                 # settle downward from the top
        ys[i] = min(ys[i], ys[i - 1] - min_gap)
    ys[-1] = max(ys[-1], lo)              # then back up off the floor
    for i in range(n - 2, -1, -1):
        ys[i] = max(ys[i], ys[i + 1] + min_gap)
    ys[0] = min(ys[0], hi)                # and down again if that broke the ceiling
    for i in range(1, n):
        ys[i] = min(ys[i], ys[i - 1] - min_gap)
    return ys


def _spread_label_ys_centered(targets, min_gap, lo, hi):
    """Nudge labels apart symmetrically around each crowded cluster's center.

    Unlike ``_spread_label_ys`` (which settles from a fixed ceiling, suited to
    top-aligned stacks), this projects ``targets`` onto ``y[i] - y[i+1] >= min_gap``
    in least squares via pool-adjacent-violators so a vertically centered column
    expands equally upward and downward, then clamps into ``[lo, hi]``.
    """
    if not targets:
        return []
    blocks = []  # [sum_of_z, count] for z[i] = targets[i] + i * min_gap
    for i, t in enumerate(targets):
        blocks.append([t + i * min_gap, 1])
        while len(blocks) >= 2 and blocks[-2][0] / blocks[-2][1] < blocks[-1][0] / blocks[-1][1]:
            s2, c2 = blocks.pop()
            blocks[-1][0] += s2
            blocks[-1][1] += c2
    ys = []
    idx = 0
    for s_val, count in blocks:
        mean = s_val / count
        for _ in range(count):
            ys.append(mean - idx * min_gap)
            idx += 1
    return _spread_label_ys(ys, min_gap, lo, hi)

# ── Watermark logo ───────────────────────────────────────────────────────────
# Square, transparent-background Vulners logo, overlaid bottom-left on every
# chart. Drop the file at src/assets/vulners_logo.png; if it is missing the
# charts simply render without it (a one-time note is printed).
_LOGO_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "assets", "vulners_logo.png"
)  # -> src/assets/vulners_logo.png
# Sized as a fraction of figure width so it looks the same on every chart when
# the page scales each image to the same on-screen width. Tune these two if the
# real logo reads too big/small. Height is derived to keep the square undistorted.
_LOGO_WIDTH_FRAC = 0.04      # logo width as a fraction of the figure width
_LOGO_MARGIN_X_FRAC = 0.006  # gap from the left edge, fraction of figure width
_LOGO_MARGIN_Y_FRAC = 0.010  # gap from the bottom edge, fraction of figure height
_logo_cache = None           # None = not loaded; False = missing/failed; array = loaded


def _load_logo():
    global _logo_cache
    if _logo_cache is None:
        if os.path.exists(_LOGO_PATH):
            try:
                _logo_cache = mpimg.imread(_LOGO_PATH)
            except Exception as e:  # noqa: BLE001
                print(f"Could not load logo {_LOGO_PATH}: {e}")
                _logo_cache = False
        else:
            print(f"Logo not found at {_LOGO_PATH}; charts render without it.")
            _logo_cache = False
    return _logo_cache if _logo_cache is not False else None


def _add_logo(fig, corners=("bottom-left",)):
    """Overlay the square logo in the given figure corner(s), same physical size
    on every chart (figure-fraction sizing keeps it undistorted)."""
    logo = _load_logo()
    if logo is None:
        return
    fw, fh = fig.get_size_inches()
    aspect = fw / fh
    w = _LOGO_WIDTH_FRAC              # fraction of width
    h = _LOGO_WIDTH_FRAC * aspect     # fraction of height -> physically square
    mx = _LOGO_MARGIN_X_FRAC
    my = _LOGO_MARGIN_Y_FRAC
    for corner in corners:
        x0 = mx if "left" in corner else 1 - mx - w
        y0 = my  # bottom
        ax_logo = fig.add_axes([x0, y0, w, h], zorder=1000)
        ax_logo.imshow(logo, interpolation="antialiased")
        ax_logo.axis("off")


def _cumulative_layout(max_total):
    """Axis top and figure height for a cumulative chart peaking at ``max_total``.

    Returns ``(y_top, fig_h)``. The height tracks the data at a fixed
    CVEs-per-inch scale until the picture is square; beyond that the figure is
    pinned at its maximum and the caller's axis simply holds more per inch.
    """
    y_top = max(max_total, 1) * _CUM_HEADROOM
    chrome = _CUM_AXES_TOP_IN + _CUM_AXES_BOTTOM_IN
    fig_h = chrome + y_top / _CUM_CVES_PER_INCH
    return y_top, min(max(fig_h, _CUM_FIG_H_MIN), _CUM_FIG_H_MAX)


def _speed_layout(max_speed):
    """Axis top and figure height for the speed chart peaking at ``max_speed``.

    The cumulative chart's rule (see ``_cumulative_layout``) applied to CVEs/day:
    a fixed number of CVEs/day per inch of axes until the picture is square,
    then a frozen figure and an axis that holds more per inch.
    """
    y_top = max(max_speed, 1) * _SPEED_HEADROOM
    chrome = _SPEED_AXES_TOP_IN + _SPEED_AXES_BOTTOM_IN
    fig_h = chrome + y_top / _SPEED_PER_INCH
    return y_top, min(max(fig_h, _SPEED_FIG_H_MIN), _SPEED_FIG_H_MAX)


def _pin_axes_height(fig, ax, top_in, bottom_in):
    """Freeze the axes' vertical extent to absolute inches.

    ``tight_layout`` sizes its padding as a *fraction* of the figure, which would
    quietly change the units-per-inch scale the moment the figure grows taller.
    The horizontal box it worked out is kept as-is — that one should keep
    following the width of the y tick labels, which do get wider as the counts
    gain a digit.
    """
    _, fig_h = fig.get_size_inches()
    pos = ax.get_position()
    ax.set_position([
        pos.x0,
        bottom_in / fig_h,
        pos.width,
        (fig_h - top_in - bottom_in) / fig_h,
    ])


# Plotting functions below append their saved-file messages here. Kept so those
# functions stay byte-for-byte identical to the original; not shown on the site.
saved_files_log = []


def _stamp():
    """Footer stamp: when the charts were drawn *and* what date the data runs to.

    The build date alone is misleading — the counts stop at the anchor (the last
    full day) and the upstream archive dump is cut a few hours before that, so a
    rebuild always advances "Generated on" even when nothing new has landed.
    Printing both makes a flat day read as flat data, not a broken build.
    """
    today = datetime.now().strftime("%Y-%m-%d")
    if not _DATA_THROUGH:
        return f"Generated on {today}"
    return f"Generated on {today} | Data through {_DATA_THROUGH}"


def _counter_dd():
    return collections.defaultdict(collections.Counter)


def _candidate_bucket():
    return {
        "active": 0,
        "rejected": 0,
        "ref_types": collections.Counter(),
        "source_sets": collections.Counter(),
    }


def _merge_scan_acc(
    accs,
    stats,
    partial_stats,
    daily_counts_2025,
    daily_counts_2026,
    daily_cna_counts_2026,
    daily_counts,
    daily_counts_kernel,
    candidate_stats,
    status_yearly,
    status_weekly,
    status_cna,
    unanalyzed_enrichment_cna,
    chrome_cves,
    android_cves,
    fanout_records,
    epss_rows,
    wild_first_seen,
    wild_sources,
    wild_cve_first_seen,
    exploited_cve_published,
    exploited_cve_candidate,
    native_labels,
    resolved_labels,
    unresolved_labels,
):
    total_processed = 0
    relevant_found = 0
    for acc in accs:
        total_processed += acc["total_processed"]
        relevant_found += acc["relevant_found"]
        for m, by_y in acc["stats"].items():
            for y, c in by_y.items():
                stats[m][y].update(c)
        for m, by_y in acc["partial_stats"].items():
            for y, c in by_y.items():
                partial_stats[m][y].update(c)
        daily_counts_2025.update(acc["daily_counts_2025"])
        daily_counts_2026.update(acc["daily_counts_2026"])
        for cna, c in acc["daily_cna_counts_2026"].items():
            daily_cna_counts_2026[cna].update(c)
        for y, c in acc["daily_counts"].items():
            daily_counts[y].update(c)
        for y, c in acc["daily_counts_kernel"].items():
            daily_counts_kernel[y].update(c)
        for mkey, cs in acc["candidate_stats"].items():
            dst = candidate_stats[mkey]
            dst["active"] += cs["active"]
            dst["rejected"] += cs["rejected"]
            dst["ref_types"].update(cs["ref_types"])
            dst["source_sets"].update(cs["source_sets"])
        for y, c in acc["status_yearly"].items():
            status_yearly[y].update(c)
        for wk, c in acc["status_weekly"].items():
            status_weekly[wk].update(c)
        for cna, c in acc["status_cna"].items():
            status_cna[cna].update(c)
        for cna, c in acc["unanalyzed_enrichment_cna"].items():
            unanalyzed_enrichment_cna[cna].update(c)
        chrome_cves.extend(acc["chrome_cves"])
        android_cves.extend(acc["android_cves"])
        fanout_records.update(acc["fanout_records"])
        epss_rows.extend(acc["epss_rows"])
        wild_first_seen.update(acc["wild_first_seen"])
        wild_sources.update(acc["wild_sources"])
        wild_cve_first_seen.update(acc["wild_cve_first_seen"])
        exploited_cve_published.update(acc["exploited_cve_published"])
        exploited_cve_candidate.update(acc["exploited_cve_candidate"])
        native_labels.update(acc["native_labels"])
        resolved_labels.update(acc["resolved_labels"])
        unresolved_labels.update(acc["unresolved_labels"])
    return total_processed, relevant_found


def count_monthly_cves(file_path, cut_off_date=None):
    """
    Counts CVEs published month-by-month for 2022 to 2026.
    """
    # stats[month_str][year_str][cna_name] = count
    stats = collections.defaultdict(_counter_dd)
    # partial_stats[month_str][year_str][cna_name] = count (up to current day)
    partial_stats = collections.defaultdict(_counter_dd)
    # daily_counts_2025[month_day_str] = count
    daily_counts_2025 = collections.Counter()
    # daily_counts_2026[month_day_str] = count
    daily_counts_2026 = collections.Counter()
    # daily_cna_counts_2026[cna_name][month_day_str] = count
    daily_cna_counts_2026 = collections.defaultdict(collections.Counter)
    # daily_counts[year_str][month_day_str] = count
    daily_counts = collections.defaultdict(collections.Counter)
    # daily_counts_kernel[year_str][month_day_str] = count, kernel CNA only
    daily_counts_kernel = collections.defaultdict(collections.Counter)
    # candidate_stats["YYYY-MM"] = {"active", "rejected", "ref_types": Counter,
    # "source_sets": Counter of frozenset} -- the "hidden" reserved/candidate
    # CVEs, excluded from the main counts. source_sets keeps each CVE's own set
    # of sources so a pooled row can count CVEs rather than CVE x source pairs.
    candidate_stats = collections.defaultdict(_candidate_bucket)
    # status_yearly[year_str][vulnStatus] and status_weekly[monday_iso][vulnStatus]
    # = count, for the NVD status charts. Counted over every record, candidates
    # and all, the way the standalone cve_status_stats.py did, so those two
    # pictures keep their numbers when drawn from here.
    status_yearly = collections.defaultdict(collections.Counter)
    status_weekly = collections.defaultdict(collections.Counter)
    # status_cna[cna_name][vulnStatus] = count, for the per-CNA status chart:
    # the same records as above, published STATUS_CNA_START through the Sunday
    # ending the last full week on or before the anchor.
    status_cna = collections.defaultdict(collections.Counter)
    # unanalyzed_enrichment_cna[cna_name][metric_key] = count, for the companion
    # chart of CVEs published STATUS_CNA_START..last_full_week_sunday not in
    # Analyzed/Modified status: how many carry CVSS, CWE, or CPE from either
    # the CNA or an ADP.
    unanalyzed_enrichment_cna = collections.defaultdict(collections.Counter)
    # chrome_cves: one row per Chrome-CNA CVE of the anchor year — {"id", "day",
    # "posts": [release-post paths], "advisories": [GCSA ids], "versions":
    # [Chrome versions], "fix_version": the version its description names,
    # "candidate": still reserved}. Reserved CVEs are kept only when they carry
    # a Chrome advisory, release post or Chrome Nessus plugin.
    chrome_cves = []
    # android_cves: one row per Android-CNA CVE of the anchor year — {"id",
    # "day", "bulletin": bulletin path or None, "cwe": [CWE ids]}.
    android_cves = []
    # fanout_records[cve_id] = the archive record's facts the fan-out slide and
    # its shortlist CSV need, for FANOUT_CVE and every FANOUT_SHORTLIST entry.
    fanout_records = {}
    fanout_wanted = set(FANOUT_SHORTLIST) | set(FANOUT_EXTRA_CVES) | {FANOUT_CVE, FIXSTATUS_CVE}
    # epss_rows: (CVE id, publication day, exploited-in-the-wild flag) for every
    # kept CVE of the last EPSS_ROWS_YEARS_BACK+1 years, for the EPSS slides.
    epss_rows = []
    # wild_first_seen["YYYY-MM-DD"] = CVEs whose wildExploited flag was first
    # raised that day: the earliest ``firstSeen`` across the record's
    # ``wildExploitedSources``. Every non-rejected record, candidates included,
    # for the Vulners version of the exploitation-vs-volume slide.
    wild_first_seen = collections.Counter()
    wild_sources = collections.Counter()
    # wild_cve_first_seen[CVE id] = that same earliest firstSeen, per CVE, so
    # the flagged set can be merged with the CISA KEV catalog by id.
    wild_cve_first_seen = {}
    # exploited_cve_published[CVE id] = the record's own publication day, for
    # every flagged CVE and every CISA KEV entry, so the trends chart can count
    # the same CVEs by when they were published (local-only copy of the chart).
    exploited_cve_published = {}
    # The same CVEs that are still candidates (reserved, no published record
    # yet): their "publication" date is only the placeholder's.
    exploited_cve_candidate = set()
    # The site needs these too, for the exploitation Sankey on the page; the
    # KEV catalog is one of the site's allowed feeds.
    kev_ids = load_cisa_kev_cves()
    # Address-shaped CNA labels on records Vulners has not finished processing
    # take the assigner of the record's own official CVE record (see
    # ``CveAssignerLookup``); the archive's own labels are kept apart so a
    # resolved short name is only ever folded into a spelling the archive uses.
    assigner_of = CveAssignerLookup()
    native_labels = set()
    resolved_labels = collections.Counter()   # (address, short name) -> records
    unresolved_labels = collections.Counter()  # address -> records

    if cut_off_date:
        now = datetime.strptime(cut_off_date, "%Y-%m-%d")
        print(f"Limiting analysis to custom cut-off date: {cut_off_date}")
        current_month_int = now.month
        current_month_str = f"{current_month_int:02d}"
        current_day = now.day
    else:
        today = datetime.now()
        now = today - timedelta(days=1)
        print(f"Limiting analysis to last full date: {now.strftime('%Y-%m-%d')}")
        current_month_int = today.month
        current_month_str = f"{current_month_int:02d}"
        current_day = now.day

    anchor_date_str = now.strftime("%Y-%m-%d")
    anchor_year = anchor_date_str[:4]

    # True when the anchor lands on the last day of its month, i.e. the month the
    # data ends in is *finished*. That is what a run on the 1st sees (the anchor
    # is the last full day, so yesterday closed out the previous month), and what
    # the pinned year-end cut-off sees. In that case there is no running partial
    # month: the anchor month is presented as a completed month everywhere —
    # counted as fact in the projection, drawn full-width in the Sankeys.
    anchor_month_complete = (now + timedelta(days=1)).month != now.month

    global _DATA_THROUGH
    _DATA_THROUGH = anchor_date_str

    total_processed = 0
    relevant_found = 0

    abs_file_path = os.path.abspath(file_path)
    if not os.path.exists(file_path):
        print(f"Error: File {abs_file_path} not found.")
        return None

    file_size = os.path.getsize(file_path)
    print(f"Scanning file: {abs_file_path} ({file_size / (1024**3):.2f} GB)")

    start_time = time.time()

    status_cna_end = _last_full_week_sunday(anchor_date_str).isoformat()
    scan_cfg = {
        "anchor_date_str": anchor_date_str,
        "anchor_year": anchor_year,
        "current_day": current_day,
        "status_start_year": STATUS_START_YEAR,
        "status_cna_start": STATUS_CNA_START,
        "status_cna_end": status_cna_end,
        "epss_min_year": int(anchor_year) - EPSS_ROWS_YEARS_BACK,
        "chrome_cna": CHROME_CNA,
        "android_cna": ANDROID_CNA,
        "kernel_cna": KERNEL_CNA,
        "kev_ids": frozenset(kev_ids),
        "fanout_wanted": frozenset(fanout_wanted),
        "assigner_cache": dict(assigner_of.cache),
        "local_mode": _LOCAL,
    }

    chunk_accs = None
    if _scan_worker.is_compact_ndjson_array(file_path):
        n_cpus = os.cpu_count() or 1
        use_mp = (
            file_size >= 16 * 1024 * 1024
            and n_cpus >= 2
            and not os.getenv("VULN_STATS_SERIAL")
        )
        n_workers = min(n_cpus, 8) if use_mp else 1
        ranges = _scan_worker.compute_line_chunks(file_path, n_workers)
        n_chunks = len(ranges)
        tasks = [
            (file_path, s_off, e_off, i == 0, i == n_chunks - 1, scan_cfg)
            for i, (s_off, e_off) in enumerate(ranges)
        ]
        if n_chunks > 1:
            mp_ctx = multiprocessing.get_context("spawn")
            with concurrent.futures.ProcessPoolExecutor(
                max_workers=n_chunks, mp_context=mp_ctx
            ) as ex:
                results_raw = list(ex.map(_scan_worker.scan_chunk, tasks))
        else:
            results_raw = [_scan_worker.scan_chunk(tasks[0])]
        if all(r is not None for r in results_raw):
            chunk_accs = results_raw

    if chunk_accs is not None:
        deferred = []
        for acc in chunk_accs:
            if acc["deferred_email_lines"]:
                deferred.extend(acc["deferred_email_lines"])
                acc["deferred_email_lines"] = []
        if deferred:
            assigner_of.prefetch([cid for cid, _ in deferred])
            def_acc = _scan_worker.make_empty_acc()
            week_cache = {}
            for _cid, raw_line in deferred:
                _scan_worker.process_item(
                    _scan_worker.loads_bytes(raw_line),
                    def_acc,
                    scan_cfg,
                    week_cache,
                    resolve_fn=assigner_of,
                )
            chunk_accs.append(def_acc)
        total_processed, relevant_found = _merge_scan_acc(
            chunk_accs,
            stats, partial_stats, daily_counts_2025, daily_counts_2026,
            daily_cna_counts_2026, daily_counts, daily_counts_kernel,
            candidate_stats, status_yearly, status_weekly, status_cna,
            unanalyzed_enrichment_cna,
            chrome_cves, android_cves, fanout_records, epss_rows,
            wild_first_seen, wild_sources, wild_cve_first_seen,
            exploited_cve_published, exploited_cve_candidate,
            native_labels, resolved_labels, unresolved_labels,
        )
    else:
        try:
            acc = _scan_worker.make_empty_acc()
            week_cache = {}
            with open(file_path, "rb", buffering=4 * 1024 * 1024) as f:
                for item in ijson.items(f, "item", use_float=True):
                    _scan_worker.process_item(item, acc, scan_cfg, week_cache, resolve_fn=assigner_of)
            total_processed, relevant_found = _merge_scan_acc(
                [acc],
                stats, partial_stats, daily_counts_2025, daily_counts_2026,
                daily_cna_counts_2026, daily_counts, daily_counts_kernel,
                candidate_stats, status_yearly, status_weekly, status_cna,
                unanalyzed_enrichment_cna,
                chrome_cves, android_cves, fanout_records, epss_rows,
                wild_first_seen, wild_sources, wild_cve_first_seen,
                exploited_cve_published, exploited_cve_candidate,
                native_labels, resolved_labels, unresolved_labels,
            )
        except ijson.common.IncompleteJSONError as e:
            print(f"\nError: File parsing ended prematurely: {e}")
            print(f"The data file '{abs_file_path}' is corrupted/incomplete.")
            try:
                os.remove(file_path)
                print("Successfully deleted the corrupted file. Please re-run the script to perform a clean download.")
            except Exception as remove_err:
                print(f"Failed to delete the corrupted file: {remove_err}")
            return None

    duration = time.time() - start_time
    print(f"Scan completed in {duration:.2f} seconds.")
    print(f"Total records processed: {total_processed:,}")
    print(f"Total 2022-2026 CVEs found: {relevant_found:,}")

    # The official short name and the archive's own label for a CNA can differ
    # in spelling ("Samsung_Mobile" vs "SamsungMobile"); ``cna_label_folds``
    # moves a resolved short name onto the archive's spelling only where that
    # cannot merge two CNAs.
    assigner_of.save()
    if resolved_labels:
        renames = cna_label_folds({short for _, short in resolved_labels},
                                  native_labels, cna_roster())

        def _fold(counter):
            for old, new in renames.items():
                if old in counter:
                    counter[new] += counter.pop(old)

        for months in (stats, partial_stats):
            for by_year in months.values():
                for counter in by_year.values():
                    _fold(counter)
        _fold(status_cna)             # label -> Counter; Counter += Counter merges
        _fold(unanalyzed_enrichment_cna)
        _fold(daily_cna_counts_2026)
        n = sum(resolved_labels.values())
        print(f"Resolved {n:,} records labelled with an assigner address from their "
              f"official CVE records ({len(resolved_labels)} address/CNA pairs; "
              f"not yet processed by Vulners):")
        for (addr, short), count in resolved_labels.most_common():
            print(f"  {addr} -> {renames.get(short, short)}: {count:,}")
    if unresolved_labels:
        print(f"Note: {sum(unresolved_labels.values()):,} records keep an assigner address "
              f"as their CNA label (no published CVE record to read the assigner from): "
              + ", ".join(f"{a} ({c})" for a, c in unresolved_labels.most_common(10)))

    return {
        "stats": stats,
        "partial_stats": partial_stats,
        "current_month": current_month_str,
        "current_day": current_day,
        "anchor_date": anchor_date_str,
        "anchor_month_complete": anchor_month_complete,
        "daily_counts_2025": daily_counts_2025,
        "daily_counts_2026": daily_counts_2026,
        "daily_counts": daily_counts,
        "daily_counts_kernel": daily_counts_kernel,
        "daily_cna_counts_2026": daily_cna_counts_2026,
        "candidate_stats": candidate_stats,
        "status_yearly": status_yearly,
        "status_weekly": status_weekly,
        "status_cna": status_cna,
        "unanalyzed_enrichment_cna": unanalyzed_enrichment_cna,
        "chrome_cves": chrome_cves,
        "android_cves": android_cves,
        "fanout_records": fanout_records,
        "epss_rows": epss_rows,
        "wild_first_seen": wild_first_seen,
        "wild_cve_first_seen": wild_cve_first_seen,
        "exploited_cve_published": exploited_cve_published,
        "exploited_cve_candidate": exploited_cve_candidate,
        "wild_sources": wild_sources,
    }


def make_incomplete_month_printer(
    month_name,
    data_2025_full,
    data_2025_partial,
    data_2026_partial,
    curr_ytd_2025,
    curr_ytd_2026,
    range_label,
    anchor_date,
    prev_data_2026_full,
    prev_others_count,
):
    """
    Creates and returns a callback function to print comparison stats for an incomplete month.
    Using a factory function avoids closure cell variables defined in a loop and avoids
    mutable default arguments.
    """
    def print_incomplete_month():
        print(f"\n{'=' * 20} Incomplete Month: {month_name} {'=' * 20}")
        print_combined_incomplete_month_table(
            f"Combined Stats for {month_name} (Incomplete)",
            data_2025_full,
            data_2025_partial,
            data_2026_partial,
            curr_ytd_2025,
            curr_ytd_2026,
            f"{month_name} '25",
            f"2025 ({range_label})",
            f"2026 ({range_label})",
            anchor_date,
            print_table=True,
            prev_data_2026_full=prev_data_2026_full,
            prev_others_count=prev_others_count,
        )
    return print_incomplete_month


def print_all_months_table(
    full_months,
    anchor_date,
    stats=None,
    partial_stats=None,
    current_month_str=None,
    incomplete_month_print_fn=None,
    current_month_is_partial=True,
    slope=None,
    intercept=None,
    current_month_yoy_growth=None,
):
    """
    Prints one compact 4-column sub-table per month (CNA | 2025 | 2026 | YoY%)
    followed by a cross-month totals summary.
    full_months: list of (month_str, month_name, data_2025, data_2026)

    ``current_month_is_partial`` is False when the data anchor closed out its
    month (a run on the 1st, or the pinned year-end cut-off): there is then no
    month-to-date to report, every month with data is already in ``full_months``,
    and the projections start at the month after the last of them.
    """
    if not full_months:
        return set()

    # Check if the current month actually has any 2026 records. If not, suppress incomplete month logic.
    current_month_has_data = False
    if (
        current_month_is_partial
        and current_month_str and stats and current_month_str in stats
        and "2026" in stats[current_month_str]
    ):
        current_month_has_data = sum(stats[current_month_str]["2026"].values()) > 0

    # Collect all CNAs across all months
    all_cnas = set()
    for _, _, d25, d26 in full_months:
        all_cnas |= d25.keys()
        all_cnas |= d26.keys()

    combined = []
    for cna in all_cnas:
        row = {"name": cna, "total_26": 0, "total_25": 0}
        for month_str, _, d25, d26 in full_months:
            v25 = d25.get(cna, 0)
            v26 = d26.get(cna, 0)
            row[f"25_{month_str}"] = v25
            row[f"26_{month_str}"] = v26
            row["total_25"] += v25
            row["total_26"] += v26
        combined.append(row)

    def fmt_yoy(curr, prev):
        if prev > 0:
            val = ((curr - prev) / prev) * 100
            return f"{val:+7.1f}%"
        return "   N/A  " if curr == 0 else "  +Inf  "

    # ── Per-month sub-tables ─────────────────────────────────────────────────
    print(f"\nFull Month Comparison \u2014 By Month (As of {anchor_date})")

    all_top_names = set()

    for month_str, month_name, d25, d26 in full_months:
        lbl_25 = f"{month_name[:3]} '25"
        lbl_26 = f"{month_name[:3]} '26"
        lbl_yoy = "YoY %"

        # Identify all CNAs in this specific month
        month_cnas = set(d25.keys()) | set(d26.keys())
        month_rows = []
        for cna in month_cnas:
            month_rows.append({
                "name": cna,
                "v25": d25.get(cna, 0),
                "v26": d26.get(cna, 0)
            })

        # Top CNAs: any CNA in the Top-N for this month in 2025 or 2026
        top_25 = sorted(month_rows, key=lambda x: x["v25"], reverse=True)[:TOP_N]
        top_26 = sorted(month_rows, key=lambda x: x["v26"], reverse=True)[:TOP_N]

        month_top_names = set()
        month_top_names |= {r["name"] for r in top_25 if r["v25"] > 0}
        month_top_names |= {r["name"] for r in top_26 if r["v26"] > 0}
        all_top_names |= month_top_names

        top_rows = [r for r in month_rows if r["name"] in month_top_names]
        other_rows = [r for r in month_rows if r["name"] not in month_top_names]

        # Sort top rows by 2026 volume for this month
        top_rows.sort(key=lambda x: x["v26"], reverse=True)

        rows_fmt = []
        if other_rows:
            v25_oth = sum(r["v25"] for r in other_rows)
            v26_oth = sum(r["v26"] for r in other_rows)
            c25_oth = sum(1 for r in other_rows if r["v25"] > 0)
            c26_oth = sum(1 for r in other_rows if r["v26"] > 0)
            rows_fmt.append({
                "name": "Others",
                "s25": f"{v25_oth:,} ({c25_oth})" if c25_oth > 0 else "0",
                "s26": f"{v26_oth:,} ({c26_oth})" if c26_oth > 0 else "0",
                "yoy": fmt_yoy(v26_oth, v25_oth)
            })

        for r in top_rows:
            rows_fmt.append({
                "name": r["name"],
                "s25": f"{r['v25']:,}",
                "s26": f"{r['v26']:,}",
                "yoy": fmt_yoy(r["v26"], r["v25"])
            })

        g25 = sum(r["v25"] for r in month_rows)
        g26 = sum(r["v26"] for r in month_rows)
        tot_fmt = {
            "name": "Total",
            "s25": f"{g25:,}",
            "s26": f"{g26:,}",
            "yoy": fmt_yoy(g26, g25),
        }

        name_w = 35
        w25 = max(
            len(lbl_25),
            max((len(r["s25"]) for r in rows_fmt), default=0),
            len(tot_fmt["s25"]),
        )
        w26 = max(
            len(lbl_26),
            max((len(r["s26"]) for r in rows_fmt), default=0),
            len(tot_fmt["s26"]),
        )
        wyoy = max(
            len(lbl_yoy),
            max((len(r["yoy"]) for r in rows_fmt), default=0),
            len(tot_fmt["yoy"]),
        )
        sep = name_w + 3 + w25 + 3 + w26 + 3 + wyoy

        print(f"\n  \u2500\u2500 {month_name} \u2500\u2500")
        print(f"  {chr(45) * sep}")
        print(
            f"  {'CNA Name':<{name_w}} | {lbl_25:>{w25}} | {lbl_26:>{w26}} | {lbl_yoy:>{wyoy}}"
        )
        print(f"  {chr(45) * sep}")
        for r in rows_fmt:
            print(
                f"  {r['name']:<{name_w}} | {r['s25']:>{w25}} | {r['s26']:>{w26}} | {r['yoy']:>{wyoy}}"
            )
        print(f"  {chr(45) * sep}")
        print(
            f"  {tot_fmt['name']:<{name_w}} | {tot_fmt['s25']:>{w25}} | {tot_fmt['s26']:>{w26}} | {tot_fmt['yoy']:>{wyoy}}"
        )

    # ── Cross-month totals summary with trend projection ──────────────────────
    lbl_mon = "Month"
    lbl_25t = "2025 Total"
    lbl_26t = "2026 Total"
    lbl_yoyt = "YoY %"
    lbl_mom = "MoM Pred"
    lbl_momp = "MoM %"

    completed_month_strs = [m[0] for m in full_months]
    n = len(full_months)

    # Fit trend line if not passed in from the shared regression in _run_monthly
    if slope is None or intercept is None:
        x_coords = []
        y_coords = []
        for idx, (month_str, _, _, _) in enumerate(full_months, 1):
            g25 = sum(r[f"25_{month_str}"] for r in combined)
            g26 = sum(r[f"26_{month_str}"] for r in combined)
            x_coords.append(idx)
            y_coords.append((g26 - g25) / g25 if g25 > 0 else 0.0)

        slope = 0.0
        intercept = 0.0
        if n >= 2:
            mean_x = sum(x_coords) / n
            mean_y = sum(y_coords) / n
            num = sum((x_coords[i] - mean_x) * (y_coords[i] - mean_y) for i in range(n))
            den = sum((x_coords[i] - mean_x) ** 2 for i in range(n))
            if den != 0:
                slope = num / den
                intercept = mean_y - slope * mean_x
            else:
                intercept = mean_y
        elif n == 1:
            intercept = y_coords[0]

    months_map = {
        "01": "January", "02": "February", "03": "March", "04": "April",
        "05": "May", "06": "June", "07": "July", "08": "August",
        "09": "September", "10": "October", "11": "November", "12": "December"
    }

    # Recursive Month-on-Month (MoM) prediction calculations
    def get_month_total(year_str, month_str):
        if stats and month_str in stats and year_str in stats[month_str]:
            return sum(stats[month_str][year_str].values())
        return 0

    months_list = [f"{i:02d}" for i in range(1, 13)]
    prev_month_map = {
        "01": ("12", "2025", "2024"),
        "02": ("01", "2026", "2025"),
        "03": ("02", "2026", "2025"),
        "04": ("03", "2026", "2025"),
        "05": ("04", "2026", "2025"),
        "06": ("05", "2026", "2025"),
        "07": ("06", "2026", "2025"),
        "08": ("07", "2026", "2025"),
        "09": ("08", "2026", "2025"),
        "10": ("09", "2026", "2025"),
        "11": ("10", "2026", "2025"),
        "12": ("11", "2026", "2025"),
    }

    # Calculate average YoY growth factor acceleration from completed months
    yoy_factors = []
    for ms in completed_month_strs:
        g25 = get_month_total("2025", ms)
        g26 = get_month_total("2026", ms)
        if g25 > 0:
            yoy_factors.append(g26 / g25)

    # Pivot of the MoM prediction chain: the first month with no actuals of its
    # own. That is the running month while one exists; once the anchor month has
    # closed it is simply the month after the last completed one (and "13" — i.e.
    # never — when the year itself is complete).
    if current_month_is_partial:
        cur_month_str = current_month_str or "13"
    else:
        nxt = int(completed_month_strs[-1]) + 1 if completed_month_strs else 13
        cur_month_str = f"{nxt:02d}" if nxt <= 12 else "13"

    # If the current month has data, compute its YoY factor (reusing the shared
    # 30d-MA-floored rate when provided) and include it in the acceleration trend
    current_month_yoy_factor = None
    if current_month_has_data and cur_month_str != "13":
        curr_full_25 = get_month_total("2025", cur_month_str)
        if current_month_yoy_growth is not None and curr_full_25 > 0:
            current_month_yoy_factor = 1.0 + clamp_growth(current_month_yoy_growth)
            yoy_factors.append(current_month_yoy_factor)
        elif partial_stats:
            partial_25 = sum(partial_stats[cur_month_str]["2025"].values()) if (cur_month_str in partial_stats and "2025" in partial_stats[cur_month_str]) else 0
            partial_26 = sum(partial_stats[cur_month_str]["2026"].values()) if (cur_month_str in partial_stats and "2026" in partial_stats[cur_month_str]) else 0
            if partial_25 > 0 and curr_full_25 > 0:
                current_month_yoy_factor = partial_26 / partial_25
                yoy_factors.append(current_month_yoy_factor)

    accelerations = []
    for i in range(1, len(yoy_factors)):
        accelerations.append(yoy_factors[i] - yoy_factors[i-1])
        
    average_acceleration = sum(accelerations) / len(accelerations) if accelerations else 0.0

    mom_predictions = {}
    for ms in months_list:
        prev_ms, prev_yr_26, prev_yr_25 = prev_month_map[ms]
        
        # Decide the 2026 value of the previous month
        if prev_yr_26 == "2026" and prev_ms >= cur_month_str:
            prev_val_26 = mom_predictions[prev_ms]
        else:
            prev_val_26 = get_month_total(prev_yr_26, prev_ms)
            
        curr_val_25 = get_month_total("2025", ms)
        prev_val_25 = get_month_total(prev_yr_25, prev_ms)
        
        # Current month with actual data: use the partial YoY factor as fact
        if ms == cur_month_str and current_month_yoy_factor is not None:
            pred_mom = curr_val_25 * current_month_yoy_factor if curr_val_25 > 0 else 0.0
        elif prev_val_25 > 0:
            yoy_factor = prev_val_26 / prev_val_25
            if current_month_yoy_factor is not None:
                # Current month is fact — only add acceleration for months after it
                if ms > cur_month_str:
                    yoy_factor += average_acceleration
            else:
                # No current month data — use original behavior
                if ms >= cur_month_str:
                    yoy_factor += average_acceleration
            pred_mom = curr_val_25 * yoy_factor
        else:
            pred_mom = 0.0
            
        mom_predictions[ms] = pred_mom

    # Calculate overall YoY and run-rate projections (matching plot_monthly_projections)
    all_months_list = [f"{i:02d}" for i in range(1, 13)]
    all_g25_real = sum(sum(r[f"25_{ms}"] for r in combined) for ms, *_ in full_months)
    all_g26_real = sum(sum(r[f"26_{ms}"] for r in combined) for ms, *_ in full_months)
    remaining_month_strs = [m for m in all_months_list if m not in completed_month_strs]

    def _proj_growth(month_str):
        m_idx = int(month_str)
        if month_str == current_month_str and current_month_has_data and current_month_yoy_growth is not None:
            g_m = current_month_yoy_growth
        elif n >= 2:
            g_m = slope * m_idx + intercept
        elif n == 1:
            g_m = intercept
        else:
            g_m = 0.0
        return clamp_growth(g_m)

    # Build val_2026 dictionary containing actuals/run-rate projections for 2026
    val_2026 = {}
    for month_str, _, _, _ in full_months:
        val_2026[month_str] = sum(r[f"26_{month_str}"] for r in combined)

    for month_str in remaining_month_strs:
        g_m = _proj_growth(month_str)
        g25 = 0
        if stats and month_str in stats and "2025" in stats[month_str]:
            g25 = sum(stats[month_str]["2025"].values())
        val_2026[month_str] = int(round(g25 * (1 + g_m)))

    totals_rows = []
    # 1. Add completed months
    for month_str, month_name, _, _ in full_months:
        g25 = sum(r[f"25_{month_str}"] for r in combined)
        g26 = sum(r[f"26_{month_str}"] for r in combined)
        
        # Check if this completed month has a reference prediction (i.e. June or later)
        ref_pred = REFERENCE_PREDICTIONS.get(month_str)
        if ref_pred is not None:
            t26_str = f"{g26:,} (Pred: {ref_pred:,})"
        else:
            t26_str = f"{g26:,}"
            
        t_mom_val = int(round(mom_predictions.get(month_str, 0)))
        
        # Calculate MoM %
        prev_ms = f"{int(month_str)-1:02d}"
        if month_str == "01":
            prev_val = sum(stats["12"]["2025"].values()) if (stats and "12" in stats and "2025" in stats["12"]) else 0
        else:
            prev_val = val_2026[prev_ms]
            
        mom_pct = ((g26 - prev_val) / prev_val * 100) if prev_val > 0 else 0.0
        mom_pct_str = f"{mom_pct:>+7.1f}%"
        
        totals_rows.append(
            {
                "mon": f"{month_name[:3]} \u2019{month_str}",
                "t25": f"{g25:,}",
                "t26": t26_str,
                "yoy": fmt_yoy(g26, g25),
                "mom_pred": f"{g26:,} (Pred: {t_mom_val:,})",
                "mom_pct": mom_pct_str,
            }
        )

    # 2. Add projected remaining months (if stats is available)
    all_g25_total = all_g25_real
    all_g26_total = all_g26_real
    for month_str in remaining_month_strs:
        month_name = months_map.get(month_str, month_str)
        g_m = _proj_growth(month_str)

        g25 = 0
        if stats and month_str in stats and "2025" in stats[month_str]:
            g25 = sum(stats[month_str]["2025"].values())

        g26_proj = val_2026[month_str]
        all_g25_total += g25
        all_g26_total += g26_proj

        if stats:
            ref_pred = REFERENCE_PREDICTIONS.get(month_str)
            t_mom_val = int(round(mom_predictions.get(month_str, 0)))
            
            # Calculate MoM %
            prev_ms = f"{int(month_str)-1:02d}"
            if month_str == "01":
                prev_val = sum(stats["12"]["2025"].values()) if (stats and "12" in stats and "2025" in stats["12"]) else 0
            else:
                prev_val = val_2026[prev_ms]
            
            # Check if this is the current incomplete month
            if month_str == current_month_str and current_month_has_data:
                g26_act = sum(stats[month_str]["2026"].values()) if "2026" in stats[month_str] else 0
                
                # Format t26 string: "Actual / Reference Prediction (Percent Reached)"
                if ref_pred is not None:
                    pct = (g26_act / ref_pred * 100) if ref_pred > 0 else 0.0
                    t26_str = f"{g26_act:,} / {ref_pred:,} ({pct:.1f}%)"
                else:
                    t26_str = f"{g26_act:,} (Proj: {g26_proj:,}*)"
                
                # YoY string: MTD YoY vs Proj YoY
                g25_partial = sum(partial_stats[month_str]["2025"].values()) if (partial_stats and month_str in partial_stats and "2025" in partial_stats[month_str]) else 0
                yoy_mtd_pct = ((g26_act - g25_partial) / g25_partial * 100) if g25_partial > 0 else 0.0
                yoy_proj_pct = g_m * 100
                yoy_str = f"{yoy_mtd_pct:>+5.1f}% MTD (Proj: {yoy_proj_pct:>+5.1f}%*)"
                mon_label = f"{month_name[:3]} \u2019{month_str} (Inc)"
                
                # MoM % string: MTD MoM vs Proj MoM
                mom_mtd_pct = ((g26_act - prev_val) / prev_val * 100) if prev_val > 0 else 0.0
                mom_proj_pct = ((g26_proj - prev_val) / prev_val * 100) if prev_val > 0 else 0.0
                mom_pct_str = f"{mom_mtd_pct:>+5.1f}% MTD (Proj: {mom_proj_pct:>+5.1f}%*)"
                mom_pred_str = f"{g26_act:,} (Pred: {t_mom_val:,}*)"
            else:
                # Future month (prediction only)
                if ref_pred is not None:
                    t26_str = f"{g26_proj:,}* (Ref: {ref_pred:,})"
                else:
                    t26_str = f"{g26_proj:,}*"
                yoy_str = f"{g_m * 100:>+7.1f}%*"
                mon_label = f"{month_name[:3]} \u2019{month_str}*"
                
                mom_pct = ((g26_proj - prev_val) / prev_val * 100) if prev_val > 0 else 0.0
                mom_pct_str = f"{mom_pct:>+7.1f}%*"
                mom_pred_str = f"{t_mom_val:,}*"

            totals_rows.append(
                {
                    "mon": mon_label,
                    "t25": f"{g25:,}",
                    "t26": t26_str,
                    "yoy": yoy_str,
                    "mom_pred": mom_pred_str,
                    "mom_pct": mom_pct_str,
                }
            )

    all_mom_pred_real = sum(int(round(mom_predictions[ms])) for ms in completed_month_strs)
    all_mom_pred_total = sum(get_month_total("2026", ms) if ms in completed_month_strs else int(round(mom_predictions[ms])) for ms in months_list)

    cum_mom_str = f"{all_g26_real:,} (Pred: {all_mom_pred_real:,})"
    proj_mom_str = f"{all_mom_pred_total:,}*" if (stats and len(completed_month_strs) < 12) else ""

    wmon = max([len(lbl_mon), len("Cumulative"), len("Proj Total")] + [len(r["mon"]) for r in totals_rows])
    wt25 = max([len(lbl_25t), len(f"{all_g25_real:,}"), len(f"{all_g25_total:,}")] + [len(r["t25"]) for r in totals_rows])
    wt26 = max([len(lbl_26t), len(f"{all_g26_real:},"), len(f"{all_g26_total:,}*")] + [len(r["t26"]) for r in totals_rows])
    wyoyt = max([len(lbl_yoyt), len(fmt_yoy(all_g26_real, all_g25_real))] + [len(r["yoy"]) for r in totals_rows])
    wmom = max([len(lbl_mom), len(cum_mom_str), len(proj_mom_str)] + [len(r["mom_pred"]) for r in totals_rows])
    wmomp = max([len(lbl_momp), len("-")] + [len(r["mom_pct"]) for r in totals_rows])
    
    sep = wmon + 3 + wt25 + 3 + wt26 + 3 + wyoyt + 3 + wmom + 3 + wmomp

    if incomplete_month_print_fn is not None:
        incomplete_month_print_fn()

    print("\n  \u2500\u2500 Monthly Totals Summary \u2500\u2500")
    print(f"  {chr(45) * sep}")
    print(
        f"  {lbl_mon:<{wmon}} | {lbl_25t:>{wt25}} | {lbl_26t:>{wt26}} | {lbl_yoyt:>{wyoyt}} | {lbl_mom:>{wmom}} | {lbl_momp:>{wmomp}}"
    )
    print(f"  {chr(45) * sep}")
    for r in totals_rows:
        print(
            f"  {r['mon']:<{wmon}} | {r['t25']:>{wt25}} | {r['t26']:>{wt26}} | {r['yoy']:>{wyoyt}} | {r['mom_pred']:>{wmom}} | {r['mom_pct']:>{wmomp}}"
        )
    print(f"  {chr(45) * sep}")
    print(
        f"  {'Cumulative':<{wmon}} | {all_g25_real:>{wt25},} | {all_g26_real:>{wt26},} | {fmt_yoy(all_g26_real, all_g25_real):>{wyoyt}} | {cum_mom_str:>{wmom}} | {'-':>{wmomp}}"
    )
    if stats and len(completed_month_strs) < 12:
        proj_yoy_pct = ((all_g26_total - all_g25_total) / all_g25_total * 100) if all_g25_total > 0 else 0.0
        proj_yoy_str = f"{proj_yoy_pct:>+7.1f}%*"
        proj_g26_str = f"{all_g26_total:,}*"
        print(
            f"  {'Proj Total':<{wmon}} | {all_g25_total:>{wt25},} | {proj_g26_str:>{wt26}} | {proj_yoy_str:>{wyoyt}} | {proj_mom_str:>{wmom}} | {'-':>{wmomp}}"
        )

    return all_top_names


def _top_n_names(primary, others=()):
    """The ``TOP_N`` CNAs of ``primary`` (CNA -> count) that published anything.

    A tie at the cut is broken by the CNAs' combined count in ``others`` (the
    comparison's other periods), then by name, so the CNA that matters more to
    the picture as a whole gets the lane and the pick is the same on every run
    (set iteration order, and with it a plain sort's tie order, varies per
    process).
    """
    others = [d for d in others if d]

    def key(cna):
        return (-primary.get(cna, 0), -sum(d.get(cna, 0) for d in others), cna)

    return {c for c in sorted(primary, key=key)[:TOP_N] if primary.get(c, 0) > 0}


def print_combined_incomplete_month_table(
    title,
    data_2025_full,
    data_2025_partial,
    data_2026_partial,
    ytd_2025,
    ytd_2026,
    label_25_full,
    label_25_partial,
    label_26_partial,
    anchor_date,
    print_table=True,
    prev_data_2026_full=None,
    prev_others_count=0,
):
    """
    Utility to print a combined table for incomplete months including YTD.
    """
    all_cnas = (
        set(data_2025_full.keys())
        | set(data_2025_partial.keys())
        | set(data_2026_partial.keys())
    )
    combined = []
    for cna in all_cnas:
        combined.append(
            {
                "name": cna,
                "25_full": data_2025_full.get(cna, 0),
                "25_part": data_2025_partial.get(cna, 0),
                "26_part": data_2026_partial.get(cna, 0),
                "ytd_25": ytd_2025.get(cna, 0),
                "ytd_26": ytd_2026.get(cna, 0),
            }
        )

    # Top CNAs from the incomplete/partial periods of 2025 and 2026; a tie at
    # the cut goes to the CNA with more in the other displayed periods.
    top_names = (
        _top_n_names(data_2025_partial, (data_2026_partial, prev_data_2026_full))
        | _top_n_names(data_2026_partial, (data_2025_partial, prev_data_2026_full))
    )

    top_cnas = [r for r in combined if r["name"] in top_names]
    others = [r for r in combined if r["name"] not in top_names]

    top_cnas.sort(key=lambda x: x["26_part"], reverse=True)
    top_names_found = {r["name"] for r in top_cnas}

    display_rows = []
    if others:
        c25f = sum(1 for r in others if r["25_full"] > 0)
        c25p = sum(1 for r in others if r["25_part"] > 0)
        c26p = sum(1 for r in others if r["26_part"] > 0)
        display_rows.append(
            {
                "name": "Others",
                "25_full": sum(r["25_full"] for r in others),
                "25_part": sum(r["25_part"] for r in others),
                "26_part": sum(r["26_part"] for r in others),
                "c25f": c25f,
                "c25p": c25p,
                "c26p": c26p,
                "ytd_25": sum(r["ytd_25"] for r in others),
                "ytd_26": sum(r["ytd_26"] for r in others),
            }
        )
    display_rows.extend(top_cnas)

    # Pre-calculate strings for dynamic formatting
    def fmt_yoy(curr, prev):
        if prev > 0:
            val = ((curr - prev) / prev) * 100
            return f"{val:+8.1f}%"
        return "    N/A  " if curr == 0 else "   +Inf  "

    if prev_data_2026_full is not None:
        total_prev_26_full = sum(prev_data_2026_full.values())
    else:
        total_prev_26_full = 0

    formatted_rows = []
    for r in display_rows:
        if r["name"] == "Others":
            vf_str = f"{r['25_full']:,} ({r['c25f']})" if r["c25f"] > 0 else "0"
            vp25_str = f"{r['25_part']:,} ({r['c25p']})" if r["c25p"] > 0 else "0"
            vp26_str = f"{r['26_part']:,} ({r['c26p']})" if r["c26p"] > 0 else "0"
            prev_part = prev_others_count
        else:
            vf_str = f"{r['25_full']:,}"
            vp25_str = f"{r['25_part']:,}"
            vp26_str = f"{r['26_part']:,}"
            prev_part = prev_data_2026_full.get(r["name"], 0) if prev_data_2026_full is not None else 0

        formatted_rows.append(
            {
                "name": r["name"],
                "vf": vf_str,
                "vp25": vp25_str,
                "vp26": vp26_str,
                "ym": fmt_yoy(r["26_part"], r["25_part"]),
                "mom": fmt_yoy(r["26_part"], prev_part),
                "yf": fmt_yoy(r["26_part"], r["25_full"]),
            }
        )

    # Totals
    g_25f = sum(r["25_full"] for r in combined)
    g_25p = sum(r["25_part"] for r in combined)
    g_26p = sum(r["26_part"] for r in combined)

    total_row = {
        "name": "Total",
        "vf": f"{g_25f:,}",
        "vp25": f"{g_25p:,}",
        "vp26": f"{g_26p:,}",
        "ym": fmt_yoy(g_26p, g_25p),
        "mom": fmt_yoy(g_26p, total_prev_26_full),
        "yf": fmt_yoy(g_26p, g_25f),
    }

    # Widths
    wf = max(
        len(label_25_full),
        max((len(r["vf"]) for r in formatted_rows), default=0),
        len(total_row["vf"]),
    )
    wp25 = max(
        len(label_25_partial),
        max((len(r["vp25"]) for r in formatted_rows), default=0),
        len(total_row["vp25"]),
    )
    wp26 = max(
        len(label_26_partial),
        max((len(r["vp26"]) for r in formatted_rows), default=0),
        len(total_row["vp26"]),
    )
    w_mtd = max(
        len("YoY (MTD)"),
        max((len(r["ym"]) for r in formatted_rows), default=0),
        len(total_row["ym"]),
    )
    w_mom = max(
        len("MoM %"),
        max((len(r["mom"]) for r in formatted_rows), default=0),
        len(total_row["mom"]),
    )
    w_yf = max(
        len("YoY (Full)"),
        max((len(r["yf"]) for r in formatted_rows), default=0),
        len(total_row["yf"]),
    )

    sep_len = 35 + 3 + wf + 3 + wp25 + 3 + wp26 + 3 + w_mtd + 3 + w_mom + 3 + w_yf

    if print_table:
        print(f"\n{title} (Up to {anchor_date})")
        print("-" * sep_len)
        print(
            f"{'CNA Name':<35} | {label_25_full:>{wf}} | {label_25_partial:>{wp25}} | {label_26_partial:>{wp26}} | {'YoY (MTD)':>{w_mtd}} | {'MoM %':>{w_mom}} | {'YoY (Full)':>{w_yf}}"
        )
        print("-" * sep_len)

        for r in formatted_rows:
            print(
                f"{r['name']:<35} | {r['vf']:>{wf}} | {r['vp25']:>{wp25}} | {r['vp26']:>{wp26}} | {r['ym']:>{w_mtd}} | {r['mom']:>{w_mom}} | {r['yf']:>{w_yf}}"
            )

        print("-" * sep_len)
        t = total_row
        print(
            f"{t['name']:<35} | {t['vf']:>{wf}} | {t['vp25']:>{wp25}} | {t['vp26']:>{wp26}} | {t['ym']:>{w_mtd}} | {t['mom']:>{w_mom}} | {t['yf']:>{w_yf}}"
        )

        # Export to CSV — disabled on the published path (no CSV outputs).
        if _WRITE_CSV:
            csv_file = "cve_monthly_stats_comparison_incomplete_month.csv"
            with open(csv_file, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(
                    [
                        "CNA Name",
                        label_25_full,
                        label_25_partial,
                        label_26_partial,
                        "YoY (MTD)",
                        "MoM %",
                        "YoY (Full)",
                    ]
                )
                for idx, r in enumerate(display_rows):
                    f_row = formatted_rows[idx]
                    writer.writerow(
                        [
                            r["name"],
                            r["25_full"],
                            r["25_part"],
                            r["26_part"],
                            f_row["ym"].strip(),
                            f_row["mom"].strip(),
                            f_row["yf"].strip(),
                        ]
                    )
                writer.writerow(
                    [
                        total_row["name"],
                        sum(r["25_full"] for r in combined),
                        sum(r["25_part"] for r in combined),
                        sum(r["26_part"] for r in combined),
                        total_row["ym"].strip(),
                        total_row["mom"].strip(),
                        total_row["yf"].strip(),
                    ]
                )
            saved_files_log.append(f"Saved incomplete month stats to {os.path.abspath(csv_file)}")

    return top_names_found


def print_summary_table(title, ytd_2025, ytd_2026, top_names, anchor_date):
    """
    Utility to print a final summary table for given top names.
    Columns: CNA Name | YTD 2025 | YTD 2026 | YoY %
    """
    combined = []
    all_cnas = set(ytd_2025.keys()) | set(ytd_2026.keys())

    for cna in all_cnas:
        v25 = ytd_2025.get(cna, 0)
        v26 = ytd_2026.get(cna, 0)
        if v25 == 0 and v26 == 0:
            continue
        combined.append({"name": cna, "2025": v25, "2026": v26})

    top_rows = [r for r in combined if r["name"] in top_names]
    others = [r for r in combined if r["name"] not in top_names]

    # Sort top by 2026 YTD
    top_rows.sort(key=lambda x: x["2026"], reverse=True)

    display_rows = []
    if others:
        c25 = sum(1 for r in others if r["2025"] > 0)
        c26 = sum(1 for r in others if r["2026"] > 0)
        display_rows.append(
            {
                "name": "Others",
                "2025": sum(r["2025"] for r in others),
                "2026": sum(r["2026"] for r in others),
                "c25": c25,
                "c26": c26,
            }
        )
    display_rows.extend(top_rows)

    # Pre-calculate strings
    def fmt_yoy_pct(curr, prev):
        if prev > 0:
            val = ((curr - prev) / prev) * 100
            return f"{val:+8.1f}%"
        return "    N/A  " if curr == 0 else "   +Inf  "

    def fmt_yoy_net(curr, prev):
        diff = curr - prev
        return f"{diff:+d}"

    formatted_rows = []
    for r in display_rows:
        if r["name"] == "Others":
            v1_str = f"{r['2025']:,} ({r['c25']})" if r["c25"] > 0 else "0"
            v2_str = f"{r['2026']:,} ({r['c26']})" if r["c26"] > 0 else "0"
        else:
            v1_str = f"{r['2025']:,}"
            v2_str = f"{r['2026']:,}"

        formatted_rows.append(
            {
                "name": r["name"],
                "v1": v1_str,
                "v2": v2_str,
                "yy_net": fmt_yoy_net(r["2026"], r["2025"]),
                "yy_pct": fmt_yoy_pct(r["2026"], r["2025"]),
            }
        )

    # Totals
    g_25 = sum(r["2025"] for r in combined)
    g_26 = sum(r["2026"] for r in combined)
    total_row = {
        "name": "Total",
        "v1": f"{g_25:,}",
        "v2": f"{g_26:,}",
        "yy_net": fmt_yoy_net(g_26, g_25),
        "yy_pct": fmt_yoy_pct(g_26, g_25),
    }

    # Widths
    w1 = max(
        len("YTD 2025"),
        max((len(r["v1"]) for r in formatted_rows), default=0),
        len(total_row["v1"]),
    )
    w2 = max(
        len("YTD 2026"),
        max((len(r["v2"]) for r in formatted_rows), default=0),
        len(total_row["v2"]),
    )
    w3 = max(
        len("YoY Net"),
        max((len(r["yy_net"]) for r in formatted_rows), default=0),
        len(total_row["yy_net"]),
    )
    w4 = max(
        len("YoY %"),
        max((len(r["yy_pct"]) for r in formatted_rows), default=0),
        len(total_row["yy_pct"]),
    )

    sep_len = 35 + 3 + w1 + 3 + w2 + 3 + w3 + 3 + w4

    print(f"\n{title} (Total as of {anchor_date})")
    print("=" * sep_len)
    print(
        f"{'CNA Name':<35} | {'YTD 2025':>{w1}} | {'YTD 2026':>{w2}} | {'YoY Net':>{w3}} | {'YoY %':>{w4}}"
    )
    print("-" * sep_len)

    for r in formatted_rows:
        print(
            f"{r['name']:<35} | {r['v1']:>{w1}} | {r['v2']:>{w2}} | {r['yy_net']:>{w3}} | {r['yy_pct']:>{w4}}"
        )

    print("-" * sep_len)
    t = total_row
    print(
        f"{t['name']:<35} | {t['v1']:>{w1}} | {t['v2']:>{w2}} | {t['yy_net']:>{w3}} | {t['yy_pct']:>{w4}}"
    )

    # Export to CSV — disabled on the published path (no CSV outputs).
    if _WRITE_CSV:
        csv_file = "cve_monthly_stats_comparison_ytd_summary.csv"
        with open(csv_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["CNA Name", "YTD 2025", "YTD 2026", "YoY Net", "YoY %"])
            for r in display_rows:
                writer.writerow(
                    [
                        r["name"],
                        r["2025"],
                        r["2026"],
                        fmt_yoy_net(r["2026"], r["2025"]),
                        fmt_yoy_pct(r["2026"], r["2025"]).strip(),
                    ]
                )
            writer.writerow(
                [
                    total_row["name"],
                    sum(r["2025"] for r in combined),
                    sum(r["2026"] for r in combined),
                    total_row["yy_net"],
                    total_row["yy_pct"].strip(),
                ]
            )
        saved_files_log.append(f"Saved YTD summary stats to {os.path.abspath(csv_file)}")


def _build_sankey_lines(data_2025, data_2026, top_names, label_25, label_26):
    """
    Shared helper that builds SankeyMatic lines from two CNA→count dicts.
    Returns a list of strings (one per Sankey edge).
    """
    sankey_lines = []

    # Calculate "Others" and their contributor counts
    others_2025 = sum(v for k, v in data_2025.items() if k not in top_names)
    others_2026 = sum(v for k, v in data_2026.items() if k not in top_names)
    others_c25 = sum(1 for k, v in data_2025.items() if k not in top_names and v > 0)
    others_c26 = sum(1 for k, v in data_2026.items() if k not in top_names and v > 0)

    # Prepare data for top CNAs + Others
    display_data = []
    if others_2025 > 0 or others_2026 > 0:
        display_data.append(
            {
                "name_25": f"Others, {others_c25}" if others_c25 > 0 else "Others",
                "name_26": f"Others, {others_c26}" if others_c26 > 0 else "Others",
                "2025": others_2025,
                "2026": others_2026,
            }
        )

    # Add top CNAs sorted by their 2026 volume
    sorted_top = sorted(
        [
            {
                "name_25": name,
                "name_26": name,
                "2025": data_2025.get(name, 0),
                "2026": data_2026.get(name, 0),
            }
            for name in top_names
        ],
        key=lambda x: x["2026"],
        reverse=True,
    )
    display_data.extend(sorted_top)

    for item in display_data:
        n25 = item["name_25"]
        n26 = item["name_26"]
        v25 = item["2025"]
        v26 = item["2026"]

        # Stage 1: source -> CNA in 2025
        if v25 > 0:
            sankey_lines.append(f"{label_25} [{v25}] {n25} (2025)")

        # Stage 2: CNA in 2025 -> CNA in 2026
        v_flow = min(v25, v26)
        if v_flow > 0:
            sankey_lines.append(f"{n25} (2025) [{v_flow}] {n26} (2026)")

        # Stage 3: CNA in 2026 -> sink
        if v26 > 0:
            sankey_lines.append(f"{n26} (2026) [{v26}] {label_26}")

    return sankey_lines


def generate_sankeymatic_input(
    ytd_2025, ytd_2026, top_names, filename="cve_monthly_stats_comparison_sankey.txt"
):
    """
    Generates a SankeyMatic-compatible input file based on full YoY data.
    4 data slices: 2025 ytd -> CNA in 2025 -> CNA in 2026 -> 2026 ytd
    """
    sankey_lines = _build_sankey_lines(
        ytd_2025, ytd_2026, top_names, "2025 YTD", "2026 YTD"
    )

    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(sankey_lines))

    saved_files_log.append(f"Saved SankeyMatic input to {os.path.abspath(filename)}")


def generate_sankeymatic_incomplete_month(
    data_2025_partial,
    data_2026_partial,
    top_names,
    month_name,
    current_day,
    filename="cve_monthly_stats_comparison_incomplete_month.txt",
):
    """
    Generates a SankeyMatic-compatible input file for the incomplete (current) month.
    Uses the same conventions as the YTD Sankey.
    """
    range_label = f"{month_name[:3]} 1-{current_day}"
    label_25 = f"2025 ({range_label})"
    label_26 = f"2026 ({range_label})"

    sankey_lines = _build_sankey_lines(
        data_2025_partial, data_2026_partial, top_names, label_25, label_26
    )

    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(sankey_lines))

    saved_files_log.append(f"Saved incomplete-month SankeyMatic input to {os.path.abspath(filename)}")


def generate_sankeymatic_incomplete_vs_full(
    data_2025_full,
    data_2026_partial,
    top_names,
    month_name,
    current_day,
    filename="cve_monthly_stats_comparison_incomplete_vs_full.txt",
):
    """
    Generates a SankeyMatic-compatible input file comparing the full month of 2025
    to the incomplete (current) month of 2026.
    """
    label_25 = f"2025 (Full {month_name})"
    label_26 = f"2026 ({month_name[:3]} 1-{current_day})"

    sankey_lines = _build_sankey_lines(
        data_2025_full, data_2026_partial, top_names, label_25, label_26
    )

    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(sankey_lines))

    saved_files_log.append(f"Saved incomplete-vs-full-month SankeyMatic input to {os.path.abspath(filename)}")



def generate_sankeymatic_monthly_flow(
    stats,
    partial_stats,
    top_names,
    anchor_date,
    filename="cve_monthly_stats_comparison_sankey_monthly.txt",
):
    """
    Generates a SankeyMatic-compatible input file showing the monthly flow
    of CVE contributions for top YTD CNAs, starting from December 2025,
    flowing through each month of 2026, and ending at 2026 YTD.
    """
    anchor_month_str = anchor_date[5:7]  # e.g., "06" for June

    # Get December 2025 data
    dec_2025_data = stats.get("12", {}).get("2025", {})

    # Build list of stages
    stages = []

    # Stage 0: December 2025
    stages.append({
        "label": "Dec 2025",
        "data": dec_2025_data
    })

    # Month abbreviation mapping
    months_abbrev = {
        "01": "Jan", "02": "Feb", "03": "Mar", "04": "Apr",
        "05": "May", "06": "Jun", "07": "Jul", "08": "Aug",
        "09": "Sep", "10": "Oct", "11": "Nov", "12": "Dec"
    }

    # Stages 1 to K: Jan to anchor_month (removed " 2026" from label to yield CNA - Mon format)
    for m_int in range(1, int(anchor_month_str) + 1):
        m_str = f"{m_int:02d}"
        m_label = months_abbrev[m_str]

        if m_str < anchor_month_str:
            # Full month
            m_data = stats.get(m_str, {}).get("2026", {})
        else:
            # Current (possibly incomplete) month
            m_data = partial_stats.get(m_str, {}).get("2026", {})

        stages.append({
            "label": m_label,
            "data": m_data
        })

    # Calculate 2026 totals for each top CNA to sort the flows by 2026 volume
    cna_totals_2026 = collections.Counter()
    for stage in stages[1:]:  # skip Dec 2025
        for cna, count in stage["data"].items():
            cna_totals_2026[cna] += count

    # Sort top_names by total 2026 volume descending
    sorted_top_names = sorted(top_names, key=lambda c: cna_totals_2026[c], reverse=True)

    sankey_lines = []

    # Build sequential flows from Stage i to Stage i+1 using "CNA - Mon" style labels
    for i in range(len(stages) - 1):
        curr_stage = stages[i]
        next_stage = stages[i + 1]

        curr_label = curr_stage["label"]
        next_label = next_stage["label"]

        curr_data = curr_stage["data"]
        next_data = next_stage["data"]

        # Calculate others for current stage
        curr_others_val = sum(v for k, v in curr_data.items() if k not in top_names)
        curr_others_count = sum(1 for k, v in curr_data.items() if k not in top_names and v > 0)
        curr_others_label = f"Others, {curr_others_count} - {curr_label}" if curr_others_count > 0 else f"Others - {curr_label}"

        next_others_count = sum(1 for k, v in next_data.items() if k not in top_names and v > 0)
        next_others_label = f"Others, {next_others_count} - {next_label}" if next_others_count > 0 else f"Others - {next_label}"

        # If this is the last transition (May -> June), we want the flow to represent June's actual volume
        # so that the June column in the Sankey diagram is sized by June's volume rather than May's,
        # without needing a final YTD column.
        is_last_transition = (i == len(stages) - 2)
        flow_data = next_data if is_last_transition else curr_data
        flow_others_val = sum(v for k, v in next_data.items() if k not in top_names) if is_last_transition else curr_others_val

        for cna in sorted_top_names:
            val = flow_data.get(cna, 0)
            val = max(1, val)  # Ensure a minimum value of 1 to keep flow lines continuous
            sankey_lines.append(f"{cna} - {curr_label} [{val}] {cna} - {next_label}")

        if flow_others_val > 0:
            sankey_lines.append(f"{curr_others_label} [{flow_others_val}] {next_others_label}")

    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(sankey_lines))

    saved_files_log.append(f"Saved monthly flow SankeyMatic input to {os.path.abspath(filename)}")



def monthly_flow_rank_order(stats, partial_stats, top_names, anchor_month_str, anchor_month_complete):
    """Rank ``top_names`` the way the monthly-flow Sankey stacks them.

    That stack order *is* the ranking the lane colors are keyed on, so it has to
    be computable without drawing the chart: the incomplete-month chart needs the
    same answer, and it is drawn first.
    """
    totals = collections.Counter()
    for m_int in range(1, int(anchor_month_str) + 1):
        m_str = f"{m_int:02d}"
        complete = m_str < anchor_month_str or anchor_month_complete
        month_data = (stats if complete else partial_stats).get(m_str, {}).get("2026", {})
        for cna, count in month_data.items():
            totals[cna] += count
    return sorted(top_names, key=lambda c: totals[c], reverse=True)


def sankey_rank_color_map(stats, partial_stats, ytd_2026, anchor_month_str, anchor_month_complete):
    """The dashboard's CNA→color mapping: rank in the monthly-flow Sankey.

    Every Sankey chart resolves its colors through this, so a CNA that leads the
    year is the same color wherever it appears.
    """
    top_names = [c for c, _ in ytd_2026.most_common(TOP_N)]
    return sankey_rank_colors(
        monthly_flow_rank_order(stats, partial_stats, top_names, anchor_month_str, anchor_month_complete)
    )


def _prep_sankey_flow(stats, partial_stats, top_names, anchor_date, anchor_month_complete=False,
                      rank_by="ytd"):
    """Everything ``plot_custom_sankey_flow`` draws, before any layout.

    Shared with the slide renderer (``monthly_slides``) so both pictures are cut
    from the very same numbers; nothing in here knows about inches or y units.

    ``rank_by`` picks which CNAs get lanes and in what order. "ytd" is the
    dashboard's own: the year's top CNAs ranked by the year's volume, which is
    the ranking every other Sankey and the colors are keyed on. "anchor_month"
    takes the last column's own top ``len(top_names)`` CNAs instead and ranks them
    by that month, so the newest month reads top-down in its own order. A CNA
    holding a year rank keeps that rank's color either way; a month leader
    outside the year's top borrows a rank color no lane on the chart is using.
    """
    anchor_month_str = anchor_date[5:7]  # e.g., "06" for June
    current_year = int(anchor_date[:4])  # display year, derived from the data anchor
    prev_year = current_year - 1
    dec_2025_data = stats.get("12", {}).get("2025", {})

    # Month abbreviation mapping
    months_abbrev = {
        "01": "Jan", "02": "Feb", "03": "Mar", "04": "Apr",
        "05": "May", "06": "Jun", "07": "Jul", "08": "Aug",
        "09": "Sep", "10": "Oct", "11": "Nov", "12": "Dec"
    }

    stages = []
    # Stage 0: December (previous year)
    stages.append({
        "label": f"Dec {prev_year}",
        "data": dec_2025_data
    })

    # Stages 1 to K: Jan 2026 to anchor_month 2026
    anchor_day = int(anchor_date[8:10])
    for m_int in range(1, int(anchor_month_str) + 1):
        m_str = f"{m_int:02d}"
        m_label = months_abbrev[m_str]

        if m_str < anchor_month_str or anchor_month_complete:
            m_data = stats.get(m_str, {}).get("2026", {})
        else:
            # Anchor month is incomplete — show its day range in the header.
            m_data = partial_stats.get(m_str, {}).get("2026", {})
            m_label = f"{m_label} 1-{anchor_day}"

        stages.append({
            "label": m_label,
            "data": m_data
        })

    # Sort top_names by total 2026 volume descending. This is the ranking the
    # lane colors are keyed on, so it comes from the shared helper.
    ytd_order = monthly_flow_rank_order(
        stats, partial_stats, top_names, anchor_month_str, anchor_month_complete
    )
    # The newest month's ranking: the year's names resorted by the last column
    # on the year chart, the month's own top N on the month chart. The callout
    # counts down this list whichever way the stack is drawn — "the top N CNAs
    # of this month" is a claim about the month, not about the stack.
    anchor_data = stages[-1]["data"]
    ytd_rank = {name: i for i, name in enumerate(ytd_order)}
    if rank_by == "anchor_month":
        # The newest month's own top N, not the year's top N resorted: a CNA
        # that leads this month without leading the year gets a lane, and a
        # year leader that has gone quiet drops into "Others". Ties fall back to
        # the year's order, then to the name.
        n_lanes = len(top_names)
        anchor_order = sorted(
            (c for c, v in anchor_data.items() if v > 0),
            key=lambda c: (-anchor_data[c], ytd_rank.get(c, len(ytd_rank)), c),
        )[:n_lanes]
        sorted_top_names = anchor_order
        order_note = (
            f"Top {len(anchor_order)} CNAs picked and ordered by "
            f"{months_abbrev[anchor_month_str]} {current_year} volume."
        )
    else:
        anchor_order = sorted(
            ytd_order, key=lambda c: (-anchor_data.get(c, 0), ytd_rank[c])
        )
        sorted_top_names = ytd_order
        order_note = f"Lanes ordered by total {current_year} volume."
    all_items = sorted_top_names + ["Others"]

    # Month headers
    stage_labels = [s["label"] for s in stages]

    # Per-stage volumes, exact. There is no minimum-height floor here on
    # purpose: with the columns hung from a common baseline the vertical axis
    # *is* the CVE axis, so padding a near-empty lane to keep it visible would
    # shift every boundary below it and break the one thing the layout is for.
    # Lanes too thin to see are handled at draw time instead (``_draw_span``),
    # which changes the ink without moving the boundaries.
    raw_data = []
    totals = []
    for stage in stages:
        stage_data = stage["data"]
        volumes = {cna: stage_data.get(cna, 0) for cna in sorted_top_names}
        volumes["Others"] = sum(
            v for k, v in stage_data.items() if k not in sorted_top_names
        )
        raw_data.append(volumes)
        totals.append(sum(volumes.values()))

    max_total = max(totals) if totals else 1

    # One color per rank, in the *year's* order — this chart defines the ranking
    # every other Sankey inherits, and a lane resorted by month keeps the color
    # that ranking gave it so it can still be followed across the charts.
    rank_colors = sankey_rank_colors(ytd_order)
    # A month leader outside the year's top N has no rank color of its own, and
    # gray would make its lane read as "Others". It takes a rank color that no
    # lane on this chart is wearing — one freed by a year leader that fell out
    # of the month's top N — so every lane stays distinct and every CNA that
    # does hold a year rank keeps its color.
    free = [c for c in SANKEY_RANK_COLORS
            if c not in {rank_colors[n] for n in sorted_top_names if n in rank_colors}]
    rank_colors = {n: rank_colors[n] for n in sorted_top_names if n in rank_colors}
    for n in sorted_top_names:
        if n not in rank_colors and free:
            rank_colors[n] = free.pop(0)
    colors = sankey_lane_colors(all_items, rank_colors)

    # ── The reference guide ──────────────────────────────────────────────────
    # One month's entire output, carried across every column at the depth it
    # reaches. The first month of the current year is the natural yardstick: the
    # dashed line leaves that column's own underside, so wherever it crosses a
    # later month it says "this many CNAs, and you have already matched it".
    ref_idx = 1 if len(stages) > 1 else None
    ref_total = totals[ref_idx] if ref_idx is not None else 0
    ref_label = stage_labels[ref_idx] if ref_idx is not None else ""
    # Only meaningful once a later month has grown clear of the yardstick.
    show_ref = (
        ref_idx is not None
        and len(stages) >= 4
        and ref_total > 0
        and totals[-1] >= 1.25 * ref_total
    )

    # ── The callout ──────────────────────────────────────────────────────────
    # How many of the newest month's top CNAs it takes to cover an entire
    # earlier month, read off the same numbers the chart is drawn from, so it
    # can never drift from what is on screen. It counts down ``anchor_order``,
    # the newest month's own ranking: the sentence names that month's top N, and
    # N is the count whose running sum lands nearest the yardstick — 92% from
    # five beats 85% from four, and 99% from six beats both. Counting down
    # a year-ranked stack instead answers a different question — how far into
    # *the year's* leaders you get — and overstates N whenever the month
    # disagrees with the year, which is why the paragraph is drawn on the
    # month-ordered chart, where the N it names is the N you can see.
    callout = None
    if show_ref:
        cum = 0
        n_cnas = 0
        running = 0
        for i, name in enumerate(anchor_order, 1):
            running += raw_data[-1][name]
            if n_cnas == 0 or abs(running - ref_total) < abs(cum - ref_total):
                cum, n_cnas = running, i
            if running >= ref_total:
                break
        ref_publishers = sum(1 for v in stages[ref_idx]["data"].values() if v > 0)
        pct = round(cum / ref_total * 100)
        verb = (
            "out-publish" if pct >= 102 else
            "match" if pct >= 98 else
            "nearly match"
        )
        callout = {
            "cum": cum, "n_cnas": n_cnas, "ref_publishers": ref_publishers,
            "pct": pct, "verb": verb,
        }

    return {
        "anchor_month_str": anchor_month_str,
        "rank_by": rank_by,
        "anchor_order": anchor_order,
        "current_year": current_year,
        "prev_year": prev_year,
        "months_abbrev": months_abbrev,
        "stages": stages,
        "stage_labels": stage_labels,
        "sorted_top_names": sorted_top_names,
        "all_items": all_items,
        "raw_data": raw_data,
        "totals": totals,
        "max_total": max_total,
        "colors": colors,
        "order_note": order_note,
        "ref_idx": ref_idx,
        "ref_total": ref_total,
        "ref_label": ref_label,
        "show_ref": show_ref,
        "callout": callout,
    }


def plot_custom_sankey_flow(
    stats,
    partial_stats,
    top_names,
    anchor_date,
    anchor_month_complete=False,
    output_filename="cve_monthly_stats_comparison_sankey_monthly.png",
    rank_by="ytd",
):
    """
    Plots a custom Sankey flow visualization of CVE contributions for top YTD
    CNAs, starting from December of the previous year, flowing through each
    month of the current year, and ending at the anchor month.

    Every column hangs from one shared baseline and is drawn to one scale, so a
    height means the same number of CVEs wherever it sits: a lane can be read
    against another lane, against the ruler on the right, and against a whole
    column of some other month. That last comparison is the reason for the
    layout. The columns used to be centered on one another with a fixed gap
    between lanes, and both of those broke it — a centered column has no shared
    origin to measure from, and 15 gaps of padding made a full column stand
    taller than the CVEs in it, by more the further down you counted. So the
    gaps are gone (the separation is now taken from *inside* each band, which
    costs no layout) and the counts are used unfloored. The dashed guide carries
    the first month of the year across the picture for exactly that comparison.

    The last column is the anchor month. It is normally partial, and its header
    carries the day range that says so; when ``anchor_month_complete`` it is a
    whole month and gets a plain month header, like every column before it.

    ``rank_by`` picks the lanes and their order — see ``_prep_sankey_flow``. The
    published chart uses the year's top CNAs; "anchor_month" uses the newest
    month's own top CNAs, which local runs save beside it as a variant.
    """
    p = _prep_sankey_flow(
        stats, partial_stats, top_names, anchor_date, anchor_month_complete,
        rank_by=rank_by,
    )
    anchor_month_str = p["anchor_month_str"]
    current_year = p["current_year"]
    prev_year = p["prev_year"]
    months_abbrev = p["months_abbrev"]
    stages = p["stages"]
    sorted_top_names = p["sorted_top_names"]
    all_items = p["all_items"]
    stage_labels = p["stage_labels"]
    raw_data = p["raw_data"]
    totals = p["totals"]
    max_total = p["max_total"]
    colors = p["colors"]
    # y-units per CVE — the scale of the whole picture, one number.
    unit = (_SANKEY_Y_TOP - _SANKEY_Y_FLOOR) / max(max_total, 1)

    # Stack every column downward from the same baseline.
    stage_positions = []
    for volumes in raw_data:
        pos = {}
        cursor = _SANKEY_Y_TOP
        for item in all_items:
            h = volumes[item] * unit
            pos[item] = (cursor - h, cursor)
            cursor -= h
        stage_positions.append(pos)

    def _draw_span(y0, y1):
        """The ink for a lane whose exact extent is ``y0..y1``.

        Bands are separated by shrinking them inward rather than by spacing them
        apart, so the separation costs no layout and the boundaries stay on the
        CVE scale. A lane thinner than the inset keeps a hairline instead of
        vanishing — the only place the drawing departs from the data, and it
        moves nothing.
        """
        h = y1 - y0
        if h <= 0:
            return y0, y1
        d = min(_SANKEY_BAND_INSET, max(0.0, (h - _SANKEY_MIN_BAND) / 2.0))
        return y0 + d, y1 - d

    # Plot
    plt.style.use("dark_background")
    fig, ax = plt.subplots(
        figsize=(_SANKEY_FIG_W, _SANKEY_FIG_H), facecolor="#1E1E1E"
    )
    ax.set_facecolor("#1E1E1E")
    # With the frame off there is nothing for the default subplot margins to hold,
    # and they only pushed the flows inward — roughly a tenth of the picture on the
    # left went to padding the logo sits in. Spanning the figure hands that width
    # back to the bands and the CNA names. It is done here, before anything is
    # drawn, because the axes' width in inches is what turns a text's size in
    # points into a width in data units, and the callout measures itself.
    fig.subplots_adjust(left=0, right=1, top=1, bottom=0)

    # Horizontal extent. The columns sit at x = 0 .. len(stages)-1; the only things
    # outside that span are text — CNA names in the left gutter, the last column's
    # values, the cumulative ruler and its header overhang on the right — and text
    # is sized in points, so it needs the same *inches* whatever the month count
    # is. Sizing the margins in data units instead (as a hardcoded -1.0 did)
    # silently overpays: in January, with two columns, one data unit is most of the
    # picture and the gutter swallows it. So reserve inches, then solve for the
    # data range that yields them:
    #   range = span + (gutter + values) * range / fig_w
    # Everything that centers on the picture centers on x_center — not on a constant
    # that only ever held for one particular month count.
    span = len(stages) - 1
    fig_w = fig.get_size_inches()[0]
    x_range = span / (1.0 - (_SANKEY_GUTTER_IN + _SANKEY_VALUES_IN) / fig_w)
    x_left = -_SANKEY_GUTTER_IN * x_range / fig_w
    x_right = span + _SANKEY_VALUES_IN * x_range / fig_w
    x_center = (x_left + x_right) / 2.0
    # The limits are those numbers, so they are set here rather than at the end:
    # until they are, ``ax.transData`` describes an autoscaled axis, and anything
    # that measures drawn text against the data (the callout's clearance test)
    # would be reading a picture that is not the one being saved.
    ax.set_xlim(x_left, x_right)
    ax.set_ylim(_SANKEY_Y_BOTTOM, 1120)
    ax.axis("off")
    # Everything placed *beside* a column — the node block, its value, the CNA
    # names and their leaders, the ruler — is text or text-sized furniture, so it
    # is offset in inches for the same reason the gutters are. Written in data
    # units it would grow with the month count: at two columns one data unit is
    # most of the picture, and a name offset that reads as a hair's breadth in
    # December pushes the label clean off the canvas in January.
    x_in = x_range / fig_w  # data units per inch

    def get_curve_points(x1, y1, x2, y2, num_points=100):
        cx1 = x1 + (x2 - x1) * 0.4
        cy1 = y1
        cx2 = x2 - (x2 - x1) * 0.4
        cy2 = y2
        t = np.linspace(0, 1, num_points)
        x = (1-t)**3 * x1 + 3*(1-t)**2*t * cx1 + 3*(1-t)*t**2 * cx2 + t**3 * x2
        y = (1-t)**3 * y1 + 3*(1-t)**2*t * cy1 + 3*(1-t)*t**2 * cy2 + t**3 * y2
        return x, y

    # ── The ruler ────────────────────────────────────────────────────────────
    # Depth below the baseline, in CVEs. It is what turns "that band looks about
    # as tall as that column" into a number, and it only reads because every
    # column starts at the same line.
    grid_x0, grid_x1 = -0.10 * x_in, span + 0.95 * x_in
    ax.plot(
        [grid_x0, grid_x1], [_SANKEY_Y_TOP] * 2,
        color="#FFFFFF", alpha=0.22, linewidth=1.4, zorder=0.5,
    )
    step = next(
        (s for s in (250, 500, 1000, 2000, 2500, 5000, 10000, 20000)
         if max_total / s <= 6),
        20000,
    )
    ruler_x = span + 1.03 * x_in
    for depth in range(0, int(max_total) + 1, step):
        y = _SANKEY_Y_TOP - depth * unit
        if depth:
            ax.plot(
                [grid_x0, grid_x1], [y] * 2,
                color="#FFFFFF", alpha=0.10, linewidth=1.0, zorder=0.5,
            )
        if step >= 1000 and depth:
            # 2,500 must read "2.5k", not "2k": integer division once turned a
            # 2,500-step ruler into 0, 2k, 5k, 7k, 10k.
            tick = f"{depth / 1000:g}k"
        else:
            tick = f"{depth:,}"
        ax.text(
            ruler_x, y, tick,
            ha="left", va="center", color="#6E7A88", fontsize=13,
        )
    ax.text(
        ruler_x, _SANKEY_Y_TOP + 14, "CVEs\ndeep",
        ha="left", va="bottom", color="#6E7A88", fontsize=12.5, style="italic",
        linespacing=1.15,
    )

    # Draw flow bands between stages
    for s in range(len(stages) - 1):
        x_s = s
        x_s1 = s + 1
        pos_s = stage_positions[s]
        pos_s1 = stage_positions[s + 1]

        for item in all_items:
            y_start_s, y_end_s = _draw_span(*pos_s[item])
            y_start_s1, y_end_s1 = _draw_span(*pos_s1[item])

            x_top, y_top = get_curve_points(x_s, y_end_s, x_s1, y_end_s1)
            x_bot, y_bot = get_curve_points(x_s, y_start_s, x_s1, y_start_s1)

            x_poly = np.concatenate([x_top, x_bot[::-1]])
            y_poly = np.concatenate([y_top, y_bot[::-1]])

            ax.fill(x_poly, y_poly, color=colors.get(item, "#747D8C"), alpha=0.38, edgecolor="none")

        # The underside of the last lane is the month total, so tracing it is
        # tracing the growth curve. Worth a line of its own.
        y_low_s = stage_positions[s][all_items[-1]][0]
        y_low_s1 = stage_positions[s + 1][all_items[-1]][0]
        cx, cy = get_curve_points(x_s, y_low_s, x_s1, y_low_s1)
        ax.plot(cx, cy, color="#FFFFFF", alpha=0.22, linewidth=1.2, zorder=2)

    # ── The reference guide ──────────────────────────────────────────────────
    # One month's entire output, carried across every column at the depth it
    # reaches. The first month of the current year is the natural yardstick: the
    # dashed line leaves that column's own underside, so wherever it crosses a
    # later column it says "this many CNAs, and you have already matched it".
    ref_idx, ref_total, ref_label = p["ref_idx"], p["ref_total"], p["ref_label"]
    show_ref = p["show_ref"]
    ref_y = _SANKEY_Y_TOP - ref_total * unit
    if show_ref:
        ax.plot(
            [grid_x0, span + 0.58 * x_in], [ref_y] * 2,
            color=C_YELLOW, alpha=0.55, linewidth=1.8,
            linestyle=(0, (7, 5)), zorder=2.2,
        )
        tag = ax.text(
            ref_idx + 0.13 * x_in, ref_y - 6, f"all of {ref_label} ({ref_total:,})",
            ha="left", va="top", color=C_YELLOW, fontsize=15,
            fontweight="bold", zorder=4,
        )
        tag.set_path_effects([
            path_effects.Stroke(linewidth=3, foreground="#1E1E1E"),
            path_effects.Normal(),
        ])

    # Draw stage blocks and labels
    last_s = len(stages) - 1
    for s, stage in enumerate(stages):
        x_pos = s
        pos = stage_positions[s]
        volumes = raw_data[s]
        stage_data = stage["data"]

        # The last column carries the numbers people actually read, so its
        # labels are nudged apart rather than dropped; elsewhere a value is
        # printed only where its own lane has the room, which keeps the small
        # lanes honest instead of padding them out to fit their text.
        spread = None
        if s == last_s:
            centers = [sum(pos[item]) / 2.0 for item in all_items]
            spread = _spread_label_ys(
                centers, 14.5, _SANKEY_Y_FLOOR - 18, _SANKEY_Y_TOP
            )

        for i, item in enumerate(all_items):
            y_start, y_end = pos[item]
            y_center = (y_start + y_end) / 2.0
            d_start, d_end = _draw_span(y_start, y_end)
            val = volumes[item]

            # Draw block
            if val > 0:
                rect = plt.Rectangle(
                    (x_pos - 0.077 * x_in, d_start), 0.154 * x_in, d_end - d_start,
                    facecolor=colors.get(item, "#747D8C"), edgecolor="none", zorder=3,
                )
                ax.add_patch(rect)

            # Label the monthly contribution value if there is one to show and
            # somewhere to put it.
            if val > 0 and (spread is not None or y_end - y_start >= _SANKEY_LABEL_MIN_H):
                if item == "Others":
                    cna_count = sum(
                        1 for k, v in stage_data.items()
                        if k not in sorted_top_names and v > 0
                    )
                    # Nudged apart, the labels get one line's worth of room
                    # each, so the last column's "Others" says its CNA count on
                    # the same line instead of overrunning the value above it.
                    label_text = (
                        f"{val} [{cna_count}]" if spread is not None
                        else f"{val}\n[{cna_count}]"
                    )
                else:
                    label_text = f"{val}"
                label_y = spread[i] if spread is not None else y_center
                label_x = x_pos + (0.20 if spread is not None else 0.115) * x_in
                if spread is not None and abs(label_y - y_center) > 5:
                    ax.plot(
                        [label_x - 0.02 * x_in, x_pos + 0.095 * x_in], [label_y, y_center],
                        color="#FFFFFF", alpha=0.35, linewidth=0.9, zorder=3.5,
                    )
                # Nudged apart, a value no longer sits against its own lane and
                # the leaders into this stack cross each other, so each value
                # carries a swatch of its lane colour the way the names do.
                text_x = label_x
                if spread is not None:
                    ax.plot(
                        [label_x + 0.075 * x_in], [label_y], marker="s", markersize=10,
                        linestyle="none",
                        markerfacecolor=colors.get(item, SANKEY_OTHERS_COLOR),
                        markeredgecolor="none", clip_on=False, zorder=4,
                    )
                    text_x = label_x + 0.19 * x_in
                txt = ax.text(
                    text_x,
                    label_y,
                    label_text,
                    ha="left",
                    va="center",
                    color="#FFFFFF",
                    fontsize=14,
                    fontweight="bold",
                    zorder=4
                )
                txt.set_path_effects([
                    path_effects.Stroke(linewidth=2, foreground='#1E1E1E'),
                    path_effects.Normal()
                ])

        # Label month header with month name and total count below it
        ax.text(s, 1040, stage_labels[s], ha="center", va="bottom", color="#FFFFFF", fontsize=22.5, fontweight="bold")
        ax.text(s, 1012, f"({totals[s]:,})", ha="center", va="bottom", color="#A4B0BE", fontsize=18, fontweight="normal")

    # CNA names, in the left gutter beside the first column. Drawn to scale the
    # tail lanes stack tighter than their own names, so the names are nudged
    # apart and a leader points back at the lane each one belongs to.
    first_pos = stage_positions[0]
    name_centers = [sum(first_pos[item]) / 2.0 for item in all_items]
    name_ys = _spread_label_ys(
        name_centers, 16.5,
        min(name_centers[-1], _SANKEY_Y_TOP - totals[0] * unit) - 30,
        _SANKEY_Y_TOP,
    )
    # Each name carries a swatch of its lane colour, so a lane too thin to show
    # its colour at the column can still be matched by the square beside its name.
    for item, center, label_y in zip(all_items, name_centers, name_ys):
        if abs(label_y - center) > 3:
            ax.plot(
                [-0.66 * x_in, -0.25 * x_in, -0.086 * x_in],
                [label_y, label_y, center],
                color="#FFFFFF", alpha=0.3, linewidth=0.9,
                solid_joinstyle="round", zorder=3.5,
            )
        ax.plot(
            [-0.73 * x_in], [label_y], marker="s", markersize=11, linestyle="none",
            markerfacecolor=colors.get(item, SANKEY_OTHERS_COLOR), markeredgecolor="none",
            clip_on=False, zorder=4,
        )
        ax.text(
            -0.86 * x_in,
            label_y,
            item,
            ha="right",
            va="center",
            color="#FFFFFF",
            fontsize=16.5,
            fontweight="bold",
        )

    # ── The callout ──────────────────────────────────────────────────────────
    # The picture's whole point, said once in words, in the space the growth
    # curve leaves empty. How many of the newest month's top CNAs it takes to
    # cover an entire earlier month is read off the same numbers the chart is
    # drawn from, so it can never drift from what is on screen.
    #
    # It belongs to the month-ordered chart. The count it names is the newest
    # month's top N, so it can only be *pointed at* where the stack is in that
    # month's order — on the year-ordered chart the N lanes it names are not the
    # N lanes at the top, and the reader has no way to check the sentence
    # against the picture. The number is the same either way (see
    # ``_prep_sankey_flow``); only the drawing moved.
    if show_ref and rank_by == "anchor_month":
        cum = p["callout"]["cum"]
        n_cnas = p["callout"]["n_cnas"]
        ref_publishers = p["callout"]["ref_publishers"]
        pct = p["callout"]["pct"]
        verb = p["callout"]["verb"]
        # The callout lives in the empty wedge under the growth curve. Early in
        # the year there is no wedge yet, and text dropped there would land on
        # the bands — so it is drawn only where the picture's own floor, the
        # underside of the last lane, clears the headline over the width the
        # headline actually occupies. Both halves of that used to be estimated:
        # ~0.2in per character for the width, then whole columns tested against
        # a fixed height. Between them a long verb ("out-publish" against
        # "match") pulled one more column into the test and dropped the
        # paragraph from a picture with room to spare. The headline is measured
        # where it stands, and the floor is the same curve drawn above, sampled.
        head = (
            f"{stage_labels[-1]}: the top {n_cnas} CNAs alone "
            f"{verb} all of {ref_label}"
        )
        head_txt = ax.text(
            0.04 * x_in, _SANKEY_CALLOUT_Y + 26, head,
            ha="left", va="bottom", color="#FFFFFF", fontsize=25,
            fontweight="bold",
        )
        fig.canvas.draw()
        bb = head_txt.get_window_extent(
            renderer=fig.canvas.get_renderer()
        ).transformed(ax.transData.inverted())
        # The body below the headline is no wider, and the floor only falls
        # further right, so clearing the headline clears the paragraph.
        floor_x, floor_y = [], []
        for c in range(len(stages) - 1):
            cx, cy = get_curve_points(
                c, stage_positions[c][all_items[-1]][0],
                c + 1, stage_positions[c + 1][all_items[-1]][0],
            )
            floor_x.append(cx)
            floor_y.append(cy)
        floor_x = np.concatenate(floor_x)
        floor_y = np.concatenate(floor_y)
        under = (floor_x >= bb.x0) & (floor_x <= bb.x1)
        room = bool(under.any()) and floor_y[under].min() > bb.y1 + _SANKEY_CALLOUT_CLEAR
        if room and cum >= _SANKEY_ALMOST * ref_total and n_cnas < len(sorted_top_names):
            body = (
                f"{cum:,} CVEs from {n_cnas} publishers, against {ref_total:,} "
                f"from {ref_publishers} in {ref_label} — {pct}% of the month.\n"
                f"The dashed line is {ref_label}'s entire month, carried across "
                f"every column — wherever it\ncrosses, everything above it is "
                f"one {ref_label} of CVEs."
            )
            ax.text(
                0.04 * x_in, _SANKEY_CALLOUT_Y + 6, body,
                ha="left", va="top", color="#A4B0BE", fontsize=17,
                linespacing=1.6,
            )
        else:
            head_txt.remove()

    # Title & Subtitle
    ax.text(
        x_center, 1090,
        f"Monthly CVE Contributions of Top CNAs (Dec {prev_year} - {months_abbrev[anchor_month_str]} {current_year})",
        ha="center",
        va="bottom",
        color="#FFFFFF",
        fontsize=27,
        fontweight="bold"
    )
    ax.text(
        x_center, 1065,
        "Every column hangs from the same baseline at one scale, so equal heights "
        f"mean equal CVE counts. {p['order_note']}",
        ha="center",
        va="bottom",
        color="#A4B0BE",
        fontsize=18.5,
        style="italic"
    )
    ax.text(
        x_center, _SANKEY_Y_BOTTOM + 8,
        f"{_stamp()} | Data Source: Vulners CVE Archive",
        ha="center", va="bottom", color="#747D8C", fontsize=14,
        style="italic", fontweight="bold",
    )

    _add_logo(fig)
    plt.savefig(
        output_filename,
        dpi=200,
        bbox_inches="tight",
        pad_inches=0,
        facecolor=fig.get_facecolor(),
        edgecolor="none"
    )
    plt.close()
    saved_files_log.append(f"Saved custom monthly flow Sankey chart to {os.path.abspath(output_filename)}")


def _prep_incomplete_sankey(
    data_2025_partial,
    data_2026_partial,
    prev_data_partial,
    top_names,
    range_label,
    prev_range_label,
    prev_year_str,
    anchor_date,
    center_is_complete=False,
    rank_colors=None,
):
    """Everything ``plot_incomplete_month_sankey`` draws, before any layout.

    Shared with the slide renderer (``monthly_slides``). ``raw_data`` carries
    the floored lane volumes the web chart sizes its bands by; ``exact_data``
    the unfloored counts, for a renderer that hangs its columns to scale.
    """
    current_year = int(anchor_date[:4])  # display year, derived from the data anchor
    prev_year = current_year - 1

    # Three stages: previous month (MoM) -> current year -> previous year (YoY).
    stages = [
        {"label": f"{prev_year_str} ({prev_range_label})", "data": prev_data_partial},
        {"label": f"{current_year} ({range_label})", "data": data_2026_partial},
        {"label": f"{prev_year} ({range_label})", "data": data_2025_partial},
    ]

    # Lanes: every CNA ``top_names`` names (the leaders of all three displayed
    # columns), sorted by current-month (pivot) volume. A CNA that leads a
    # flanking column but published nothing in the pivot range keeps its own
    # lane too, below the pivot publishers and ordered by its larger flank: its
    # lane pinches to nothing at the centre column, which is exactly what
    # happened. Folding it into "Others" instead (as this once did) hid a
    # previous-month leader — Oracle's 634 CVEs on Sep 1-15, say — inside the
    # left column's "Others" and made that bar look like one giant CNA.
    def flank(c):
        return max(prev_data_partial.get(c, 0), data_2025_partial.get(c, 0))

    sorted_top_names = sorted(
        (c for c in top_names if data_2026_partial.get(c, 0) > 0),
        key=lambda c: data_2026_partial.get(c, 0),
        reverse=True,
    ) + sorted(
        (c for c in top_names if data_2026_partial.get(c, 0) <= 0 and flank(c) > 0),
        key=flank,
        reverse=True,
    )
    all_items = sorted_top_names + ["Others"]

    stage_labels = [s["label"] for s in stages]

    # As in plot_custom_sankey_flow: the max(5, ...) floor sizes non-empty lanes
    # so a small positive lane stays visible, while a zero-count lane in any
    # column gets no floor and pinches to a point rather than drawing a phantom
    # bar where zero CVEs were published. The header always reports real data.
    raw_data = []
    exact_data = []
    totals = []
    display_totals = []
    for s_idx, stage in enumerate(stages):
        stage_data = stage["data"]
        volumes = {}
        exact = {}
        for cna in sorted_top_names:
            v = stage_data.get(cna, 0)
            volumes[cna] = 0 if v <= 0 else max(5, v)
            exact[cna] = v
        others_val = sum(v for k, v in stage_data.items() if k not in sorted_top_names)
        volumes["Others"] = 0 if others_val <= 0 else max(5, others_val)
        exact["Others"] = others_val

        raw_data.append(volumes)
        exact_data.append(exact)
        totals.append(sum(volumes.values()))
        display_totals.append(sum(stage_data.values()))

    max_total_vol = max(totals) if totals else 1.0

    # Inherited from the monthly-flow ranking, so a top-15 CNA is the same color
    # in both charts; the extra lanes this chart names stay gray.
    colors = sankey_lane_colors(all_items, rank_colors)

    title = f"CVE Contributions of Top CNAs ({range_label}) — MoM & YoY"
    if center_is_complete:
        subtitle = (
            f"Left: previous month, {prev_range_label} (MoM).  Center: {range_label}, "
            f"complete.  Right: {prev_year} same month (YoY).  "
            f"Sized by volume, sorted by {range_label} volume."
        )
    else:
        subtitle = (
            f"Left: previous month {prev_range_label} (MoM).  Center: current incomplete month.  "
            f"Right: {prev_year} same range (YoY).  Sized by volume, sorted by current-month volume."
        )

    return {
        "current_year": current_year,
        "prev_year": prev_year,
        "stages": stages,
        "stage_labels": stage_labels,
        "sorted_top_names": sorted_top_names,
        "all_items": all_items,
        "raw_data": raw_data,
        "exact_data": exact_data,
        "totals": totals,
        "display_totals": display_totals,
        "max_total_vol": max_total_vol,
        "colors": colors,
        "title": title,
        "subtitle": subtitle,
        "range_label": range_label,
        "prev_range_label": prev_range_label,
        "center_is_complete": center_is_complete,
    }


def plot_incomplete_month_sankey(
    data_2025_partial,
    data_2026_partial,
    prev_data_partial,
    top_names,
    range_label,
    prev_range_label,
    prev_year_str,
    anchor_date,
    output_filename="cve_monthly_stats_comparison_incomplete_month.png",
    center_is_complete=False,
    rank_colors=None,
):
    """
    Plots a custom Sankey flow visualization of the incomplete (current) month
    across three stops:
      1. previous month, same day-range (MoM)          — leftmost
      2. 2026, current incomplete month                — center (pivot)
      3. 2025, same day-range (YoY reference)          — rightmost

    ``center_is_complete`` flips the wording for a run where the pivot month has
    already ended (the 1st of the following month): the three columns are then
    whole months rather than matching slices of them.

    So the previous month flows into the current month, which is then compared to
    the same range in 2025. This mirrors the visual style of
    ``plot_custom_sankey_flow`` (stacked columns joined by tapering flow bands,
    sized by absolute volume). ``top_names`` should already include every top CNA
    of the previous month so that MoM contributors appear as their own lanes in
    all three stops rather than folded into "Others". ``rank_colors`` is the
    dashboard's CNA→color mapping (see ``sankey_rank_color_map``): a CNA in the
    year's top 15 wears the same color here as in the monthly-flow chart, and a
    lane named only for this chart gets the "Others" gray.
    """
    p = _prep_incomplete_sankey(
        data_2025_partial, data_2026_partial, prev_data_partial, top_names,
        range_label, prev_range_label, prev_year_str, anchor_date,
        center_is_complete=center_is_complete, rank_colors=rank_colors,
    )
    current_year = p["current_year"]
    prev_year = p["prev_year"]
    stages = p["stages"]
    sorted_top_names = p["sorted_top_names"]
    all_items = p["all_items"]
    stage_labels = p["stage_labels"]
    raw_data = p["raw_data"]
    totals = p["totals"]
    display_totals = p["display_totals"]
    max_total_vol = p["max_total_vol"]
    colors = p["colors"]

    # Compute stacked positions centered at y = 500, scaled by absolute volumes
    gap = 12
    num_items = len(all_items)
    max_avail_height = 1050 - (num_items - 1) * gap

    stage_positions = []
    for s, stage in enumerate(stages):
        volumes = raw_data[s]
        total_vol = totals[s]

        avail_height = (total_vol / max_total_vol) * max_avail_height if max_total_vol > 0 else 0.0
        stage_total_height = avail_height + (num_items - 1) * gap

        pos = {}
        curr_y = 475.0 + stage_total_height / 2.0
        for item in all_items:
            h = (volumes[item] / total_vol) * avail_height if total_vol > 0 else 0.0
            y_start = curr_y - h
            y_end = curr_y
            pos[item] = (y_start, y_end)
            curr_y = y_start - gap
        stage_positions.append(pos)

    # Plot. Width scales with the number of stops so columns sit far enough apart
    # for the (left-column) CNA name labels to clear the neighbouring column.
    plt.style.use("dark_background")
    fig_width = 9.0 + 4.5 * (len(stages) - 1)
    fig, ax = plt.subplots(figsize=(fig_width, 17.5), facecolor="#1E1E1E")
    ax.set_facecolor("#1E1E1E")

    def get_curve_points(x1, y1, x2, y2, num_points=100):
        cx1 = x1 + (x2 - x1) * 0.4
        cy1 = y1
        cx2 = x2 - (x2 - x1) * 0.4
        cy2 = y2
        t = np.linspace(0, 1, num_points)
        x = (1-t)**3 * x1 + 3*(1-t)**2*t * cx1 + 3*(1-t)*t**2 * cx2 + t**3 * x2
        y = (1-t)**3 * y1 + 3*(1-t)**2*t * cy1 + 3*(1-t)*t**2 * cy2 + t**3 * y2
        return x, y

    # Draw flow bands between stages
    for s in range(len(stages) - 1):
        x_s = s
        x_s1 = s + 1
        pos_s = stage_positions[s]
        pos_s1 = stage_positions[s + 1]

        for item in all_items:
            y_start_s, y_end_s = pos_s[item]
            y_start_s1, y_end_s1 = pos_s1[item]

            x_top, y_top = get_curve_points(x_s, y_end_s, x_s1, y_end_s1)
            x_bot, y_bot = get_curve_points(x_s, y_start_s, x_s1, y_start_s1)

            x_poly = np.concatenate([x_top, x_bot[::-1]])
            y_poly = np.concatenate([y_top, y_bot[::-1]])

            ax.fill(x_poly, y_poly, color=colors.get(item, "#747D8C"), alpha=0.35, edgecolor="none")

    # Draw stage blocks and labels.
    #
    # Only the right column's values carry a colour swatch: the left column's
    # numbers already have the names' own squares a swatch's width away, and the
    # centre column is the one every lane is sorted by, read as a stack.
    value_swatch_stage = len(stages) - 1
    # And a swatch only says something for a lane that holds a rank colour. A CNA
    # outside the top 15 wears the "Others" gray, so a gray square beside its
    # name or its value would claim a colour it has not got; those lanes keep the
    # text, at the same x, and drop the square. "Others" itself is the exception —
    # gray is its colour.
    has_swatch = {
        item: item == "Others" or colors.get(item) != SANKEY_OTHERS_COLOR
        for item in all_items
    }
    for s, stage in enumerate(stages):
        x_pos = s
        pos = stage_positions[s]
        stage_data = stage["data"]
        for item in all_items:
            y_start, y_end = pos[item]
            y_center = (y_start + y_end) / 2.0

            if item == "Others":
                val = sum(v for k, v in stage_data.items() if k not in sorted_top_names)
            else:
                val = stage_data.get(item, 0)

            if val > 0:
                rect = plt.Rectangle((x_pos - 0.04, y_start), 0.08, y_end - y_start, facecolor=colors.get(item, "#747D8C"), edgecolor="none", zorder=3)
                ax.add_patch(rect)
                if item == "Others":
                    cna_count = sum(1 for k, v in stage_data.items() if k not in sorted_top_names and v > 0)
                    label_text = f"{val}\n[{cna_count}]"
                else:
                    label_text = f"{val}"
                # The right column has no names beside it and its thinnest
                # lanes leave no visible colour at the node, so each of its
                # values gets a swatch of its lane colour.
                text_x = x_pos + 0.06
                if s == value_swatch_stage:
                    if has_swatch[item]:
                        ax.plot(
                            [x_pos + 0.075], [y_center], marker="s", markersize=10,
                            linestyle="none",
                            markerfacecolor=colors.get(item, SANKEY_OTHERS_COLOR),
                            markeredgecolor="none", clip_on=False, zorder=4,
                        )
                    text_x = x_pos + 0.105
                txt = ax.text(
                    text_x,
                    y_center,
                    label_text,
                    ha="left",
                    va="center",
                    color="#FFFFFF",
                    fontsize=14,
                    fontweight="bold",
                    zorder=4
                )
                txt.set_path_effects([
                    path_effects.Stroke(linewidth=2, foreground='#1E1E1E'),
                    path_effects.Normal()
                ])

        ax.text(s, 1040, stage_labels[s], ha="center", va="bottom", color="#FFFFFF", fontsize=22.5, fontweight="bold")
        ax.text(s, 1012, f"({display_totals[s]:,})", ha="center", va="bottom", color="#A4B0BE", fontsize=18, fontweight="normal")

    # Label each CNA once, in the left margin beside the first column. When the
    # first column has many zero-count or thin lanes, their centers pack tighter
    # than the text height; spread them symmetrically within the chart's vertical
    # bounds and connect each name back to its lane with a bent leader.
    first_pos = stage_positions[0]
    first_data = stages[0]["data"]
    name_centers = [sum(first_pos[item]) / 2.0 for item in all_items]
    label_lo, label_hi = -45.0, 995.0
    max_gap = (label_hi - label_lo) / max(1, len(all_items) - 1)
    name_min_gap = min(26.0, max_gap)
    name_fontsize = min(18.0, name_min_gap / 1.44)
    name_ys = _spread_label_ys_centered(name_centers, name_min_gap, label_lo, label_hi)
    needs_gutter = any(abs(ly - cy) > 3.0 for ly, cy in zip(name_ys, name_centers))
    swatch_x = -0.235 if needs_gutter else -0.075
    text_x = -0.265 if needs_gutter else -0.105
    elbow_x = -0.175
    for item, center, label_y in zip(all_items, name_centers, name_ys):
        if item == "Others":
            val = sum(v for k, v in first_data.items() if k not in sorted_top_names)
        else:
            val = first_data.get(item, 0)
        if needs_gutter:
            lead_x = swatch_x + 0.025 if has_swatch[item] else text_x + 0.022
            target_x = -0.052 if val > 0 else -0.012
            ax.plot(
                [lead_x, elbow_x, target_x],
                [label_y, label_y, center],
                color="#FFFFFF", alpha=0.30, linewidth=0.9,
                solid_joinstyle="round", zorder=3.5,
            )
        if has_swatch[item]:
            ax.plot(
                [swatch_x], [label_y], marker="s", markersize=10,
                linestyle="none",
                markerfacecolor=colors.get(item, SANKEY_OTHERS_COLOR),
                markeredgecolor="none", clip_on=False, zorder=4,
            )
        ax.text(
            text_x,
            label_y,
            item,
            ha="right",
            va="center",
            color="#FFFFFF",
            fontsize=name_fontsize,
            fontweight="bold",
        )

    # Title & Subtitle
    title_x = (len(stages) - 1) / 2.0
    ax.text(
        title_x, 1090,
        p["title"],
        ha="center",
        va="bottom",
        color="#FFFFFF",
        fontsize=26,
        fontweight="bold"
    )
    subtitle = p["subtitle"]
    ax.text(
        title_x, 1065,
        subtitle,
        ha="center",
        va="bottom",
        color="#A4B0BE",
        fontsize=15,
        style="italic"
    )

    ax.text(
        title_x, -68,
        f"{_stamp()} | Data Source: Vulners CVE Archive",
        ha="center", va="bottom", color="#747D8C", fontsize=14,
        style="italic", fontweight="bold",
    )

    ax.set_xlim(-1.1, len(stages) - 0.35)
    ax.set_ylim(-85, 1120)
    ax.axis("off")

    plt.tight_layout()
    _add_logo(fig)
    plt.savefig(
        output_filename,
        dpi=200,
        bbox_inches="tight",
        pad_inches=0,
        facecolor=fig.get_facecolor(),
        edgecolor="none"
    )
    plt.close()
    saved_files_log.append(f"Saved incomplete-month Sankey chart to {os.path.abspath(output_filename)}")


def _prep_ytd_growth(daily_counts_2025, daily_counts_2026, anchor_date_str, daily_counts=None):
    """Everything ``plot_ytd_growth`` draws, before any layout. Shared with the
    slide renderer (``monthly_slides``)."""
    current_year = int(anchor_date_str[:4])  # display year, derived from the data anchor
    prev_year = current_year - 1
    prev_prev_year = current_year - 2
    start_date = datetime(current_year, 1, 1)
    try:
        end_date = datetime.strptime(anchor_date_str, "%Y-%m-%d")
    except ValueError:
        end_date = datetime.strptime(anchor_date_str[:10], "%Y-%m-%d")

    dates_2026 = []
    curr = start_date
    while curr <= end_date:
        dates_2026.append(curr)
        curr += timedelta(days=1)

    cumulative_2025 = 0
    cumulative_2026 = 0

    ytd_values_2025 = []
    ytd_values_2026 = []
    ytd_growth_pct = []
    ytd_growth_abs = []
    date_series = []
    daily_values_2025 = []
    daily_values_2026 = []

    for dt in dates_2026:
        key = dt.strftime("%m-%d")
        count_25 = daily_counts_2025.get(key, 0)
        count_26 = daily_counts_2026.get(key, 0)

        cumulative_2025 += count_25
        cumulative_2026 += count_26

        ytd_values_2025.append(cumulative_2025)
        ytd_values_2026.append(cumulative_2026)

        growth_abs = cumulative_2026 - cumulative_2025
        ytd_growth_abs.append(growth_abs)

        # Use additive smoothing in the denominator (adding a prior of 100)
        # to prevent extreme outliers on the first few days of the year when cumulative counts are tiny.
        growth_pct = (growth_abs / (cumulative_2025 + 100)) * 100
        ytd_growth_pct.append(growth_pct)
        date_series.append(dt)

        daily_values_2025.append(count_25)
        daily_values_2026.append(count_26)

    # Compute true trailing 30-day moving averages (dt - 29 .. dt inclusive = 30
    # calendar days), reaching back into December of the preceding year in
    # January so New Year's Day does not drag the start of the curve toward 0.
    # Falls back to an expanding within-year window only when prior-December
    # counts are not available.
    by_year = {
        str(prev_year): daily_counts_2025,
        str(current_year): daily_counts_2026,
    }
    if daily_counts:
        prev_prev_counts = daily_counts.get(str(prev_prev_year))
        if prev_prev_counts:
            by_year[str(prev_prev_year)] = prev_prev_counts

    has_dec_prev = any(daily_counts_2025.get(f"12-{d:02d}", 0) for d in range(2, 32))
    prev_prev_map = by_year.get(str(prev_prev_year), {})
    has_dec_prev_prev = any(prev_prev_map.get(f"12-{d:02d}", 0) for d in range(2, 32))

    def _trailing_30(target_dt):
        total = 0
        for offset in range(30):
            d = target_dt - timedelta(days=offset)
            total += by_year.get(str(d.year), {}).get(d.strftime("%m-%d"), 0)
        return total / 30.0

    ma_2025 = []
    ma_2026 = []
    for i, dt in enumerate(dates_2026):
        start_idx = max(0, i - 29)
        window_size = i + 1 - start_idx
        if i < 29 and has_dec_prev_prev:
            try:
                dt_prev = datetime(prev_year, dt.month, dt.day)
            except ValueError:
                dt_prev = datetime(prev_year, 2, 28)
            ma_2025.append(_trailing_30(dt_prev))
        else:
            ma_2025.append(sum(daily_values_2025[start_idx : i + 1]) / window_size)
        if i < 29 and has_dec_prev:
            ma_2026.append(_trailing_30(dt))
        else:
            ma_2026.append(sum(daily_values_2026[start_idx : i + 1]) / window_size)

    # Compute overall YTD averages early to make them prominent in chart labels/lines
    days_count = len(dates_2026)
    final_speed_25 = cumulative_2025 / days_count if days_count > 0 else 0.0
    final_speed_26 = cumulative_2026 / days_count if days_count > 0 else 0.0

    return {
        "current_year": current_year,
        "prev_year": prev_year,
        "date_series": date_series,
        "ma_2025": ma_2025,
        "ma_2026": ma_2026,
        "ytd_values_2025": ytd_values_2025,
        "ytd_values_2026": ytd_values_2026,
        "cumulative_2025": cumulative_2025,
        "cumulative_2026": cumulative_2026,
        "final_speed_25": final_speed_25,
        "final_speed_26": final_speed_26,
    }


def plot_ytd_growth(daily_counts_2025, daily_counts_2026, anchor_date_str, output_filename="cve_monthly_stats_comparison_ytd_growth.png", daily_counts=None):
    """
    Plots YTD growth over the same date in 2025 for all days in 2026 up to anchor_date_str.
    """
    p = _prep_ytd_growth(daily_counts_2025, daily_counts_2026, anchor_date_str, daily_counts=daily_counts)
    current_year = p["current_year"]
    prev_year = p["prev_year"]
    date_series = p["date_series"]
    ma_2025 = p["ma_2025"]
    ma_2026 = p["ma_2026"]
    final_speed_25 = p["final_speed_25"]
    final_speed_26 = p["final_speed_26"]

    # The fastest curve sets the axis, and the axis sets the figure height — at a
    # scale that never changes until the picture is square. See _speed_layout.
    y_top, fig_h = _speed_layout(max(ma_2025 + ma_2026, default=0))

    plt.style.use("dark_background")
    fig, ax = plt.subplots(1, 1, figsize=(_SPEED_FIG_W, fig_h), facecolor="#1E1E1E")
    ax.set_facecolor("#1E1E1E")

    lbl_25 = (
        f"{prev_year} Daily Speed (30-day MA: {ma_2025[-1]:,.1f}/day)"
        if ma_2025 else f"{prev_year} Daily Speed (30-day MA)"
    )
    lbl_26 = (
        f"{current_year} Daily Speed (30-day MA: {ma_2026[-1]:,.1f}/day)"
        if ma_2026 else f"{current_year} Daily Speed (30-day MA)"
    )
    ax.plot(date_series, ma_2025, color=C_BLUE, label=lbl_25, linewidth=2.5, alpha=0.85)
    ax.plot(date_series, ma_2026, color="#FF4757", label=lbl_26, linewidth=3)
    ax.fill_between(date_series, ma_2025, color=C_BLUE, alpha=0.08)
    ax.fill_between(date_series, ma_2026, color="#FF4757", alpha=0.08)

    if date_series and ma_2026:
        end_x, end_y = date_series[-1], ma_2026[-1]
        ax.plot(
            end_x, end_y, marker="o", markersize=7, color="#FF4757",
            markeredgecolor="#1E1E1E", markeredgewidth=1.4, zorder=6,
        )
        # Keep the callout inside the axes so tight-cropping never widens the
        # figure past _SPEED_FIG_W; place left of the tip (the tip sits at the
        # right edge for any multi-day series).
        place_right = len(date_series) <= 1
        recent_hi = max(ma_2026[max(0, len(ma_2026) - 21):-1], default=end_y)
        lift = (not place_right) and recent_hi > end_y * 0.96 and end_y < y_top * 0.88
        ax.annotate(
            f"{end_y:,.1f}/day",
            xy=(end_x, end_y),
            xytext=(12, 0) if place_right else (-14, 18 if lift else 0),
            textcoords="offset points",
            ha="left" if place_right else "right",
            va="bottom" if lift else "center",
            fontsize=14,
            fontweight="bold",
            color="#FFFFFF",
            bbox=dict(boxstyle="round,pad=0.35", facecolor="#262626", edgecolor="#FF4757", linewidth=1.6, alpha=0.95),
            arrowprops=dict(arrowstyle="-", color="#FF4757", lw=1.4, shrinkA=0, shrinkB=5),
            zorder=7,
        )

    # Highlight 2026 YTD Avg Speed prominently on the chart
    ax.axhline(
        y=final_speed_26,
        color="#FF4757",
        linestyle="--",
        linewidth=2.5,
        alpha=0.9,
        label=f"{current_year} YTD Avg Speed ({final_speed_26:.1f}/day)"
    )
    # Highlight 2025 YTD Avg Speed less prominently for reference
    ax.axhline(
        y=final_speed_25,
        color=C_BLUE,
        linestyle=":",
        linewidth=1.5,
        alpha=0.6,
        label=f"{prev_year} YTD Avg Speed ({final_speed_25:.1f}/day)"
    )

    ax.legend(loc="upper left", facecolor="#262626", edgecolor="#444444", fontsize=13)

    ax.set_ylabel("Publishing Speed (CVEs/day)", fontsize=16, fontweight="bold", color="#FFFFFF")
    ax.set_title("CVE Publishing Speed YoY (30-Day Moving Average)", fontsize=18, fontweight="bold", color="#FFFFFF", pad=12)
    ax.grid(True, color="#444444", linestyle="--", alpha=0.5)

    # Explicit, not autoscaled: the figure height was computed from this exact
    # top, and letting matplotlib pick its own would break the two apart. The
    # bottom stays at 0 so no curve can read as a negative speed.
    ax.set_ylim(0, y_top)
    if date_series:
        pad_days = max(1, min(6, round(len(date_series) * 0.03)))
        ax.set_xlim(date_series[0], date_series[-1] + timedelta(days=pad_days))

    ax.xaxis.set_major_locator(mdates.MonthLocator())
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b"))
    plt.xticks(rotation=0)

    for spine in ["top", "right"]:
        ax.spines[spine].set_visible(False)
    for spine in ["left", "bottom"]:
        ax.spines[spine].set_color("#777777")
    ax.tick_params(colors="#CCCCCC", labelsize=13)

    plt.figtext(
        0.5,
        0.07 / fig_h,  # 0.07in off the bottom, wherever the bottom now is
        f"{_stamp()} | Data Source: Vulners CVE Archive",
        ha="center",
        fontsize=12,
        color="#747D8C",
        style="italic",
        fontweight="bold"
    )

    plt.tight_layout(rect=[0, 0.03, 1, 0.98])
    _pin_axes_height(fig, ax, _SPEED_AXES_TOP_IN, _SPEED_AXES_BOTTOM_IN)

    _add_logo(fig)
    plt.savefig(
        output_filename,
        bbox_inches="tight",
        pad_inches=0.1,
        dpi=200,
        facecolor=fig.get_facecolor(),
        edgecolor="none"
    )
    plt.close()
    saved_files_log.append(f"YTD growth comparison chart saved to {os.path.abspath(output_filename)}")


def _prep_yearly_cumulative(daily_counts, anchor_date_str):
    """Everything ``plot_yearly_cumulative`` draws, before any layout. Shared
    with the slide renderer (``monthly_slides``)."""
    # Construct reference dates for X-axis using a leap year (2024) to cover Feb 29
    start_ref = datetime(2024, 1, 1)
    ref_dates = []
    curr = start_ref
    while curr.year == 2024:
        ref_dates.append(curr)
        curr += timedelta(days=1)

    # Get anchor date in 2026
    try:
        anchor_date_2026 = datetime.strptime(anchor_date_str, "%Y-%m-%d")
    except ValueError:
        anchor_date_2026 = datetime.strptime(anchor_date_str[:10], "%Y-%m-%d")

    anchor_month = anchor_date_2026.month
    anchor_day = anchor_date_2026.day
    # Corresponding date in reference year 2024
    anchor_ref = datetime(2024, anchor_month, anchor_day)

    years = ["2022", "2023", "2024", "2025", "2026"]
    cumulative_series = {y: [] for y in years}
    dates_series = {y: [] for y in years}
    totals = {y: 0 for y in years}

    for y in years:
        cum = 0
        for ref_dt in ref_dates:
            # For 2026, we only plot up to the anchor ref date
            if y == "2026" and ref_dt > anchor_ref:
                break

            month_day_str = ref_dt.strftime("%m-%d")
            count_day = daily_counts[y].get(month_day_str, 0)
            cum += count_day
            cumulative_series[y].append(cum)
            dates_series[y].append(ref_dt)
        totals[y] = cum

    # Calculate daily speeds
    days_in_year = {
        "2022": 365,
        "2023": 365,
        "2024": 366,
        "2025": 365,
    }
    days_2026 = (anchor_date_2026 - datetime(2026, 1, 1)).days + 1

    avg_speeds = {}
    for y in ["2022", "2023", "2024", "2025"]:
        avg_speeds[y] = totals[y] / days_in_year[y] if days_in_year[y] > 0 else 0.0
    avg_speeds["2026"] = totals["2026"] / days_2026 if days_2026 > 0 else 0.0

    # Determine crossover moments when 2026 surpassed any previous year's total
    surpassed_info = []
    for prev_y in ["2022", "2023", "2024", "2025"]:
        prev_total = totals[prev_y]
        surpassed_idx = None
        for idx, val in enumerate(cumulative_series["2026"]):
            if val > prev_total:
                surpassed_idx = idx
                break
        if surpassed_idx is not None:
            surpassed_dt = dates_series["2026"][surpassed_idx]
            surpass_date_2026 = datetime(2026, surpassed_dt.month, surpassed_dt.day)
            # Interpolate the exact intersection (where the 2026 line meets the
            # guide at y = prev_total) so the star sits on the crossing point.
            cross_x = surpassed_dt
            if surpassed_idx > 0:
                v0 = cumulative_series["2026"][surpassed_idx - 1]
                v1 = cumulative_series["2026"][surpassed_idx]
                x0 = dates_series["2026"][surpassed_idx - 1]
                x1 = dates_series["2026"][surpassed_idx]
                if v1 != v0:
                    frac = min(max((prev_total - v0) / (v1 - v0), 0.0), 1.0)
                    cross_x = x0 + (x1 - x0) * frac
            surpassed_info.append({
                "prev_year": prev_y,
                "prev_total": prev_total,
                "ref_date": surpassed_dt,
                "cross_x": cross_x,
                "cross_y": prev_total,
                "date_str": surpass_date_2026.strftime("%B %d, %Y"),
                "short_date_str": surpass_date_2026.strftime("%b %d"),
                "cumulative_2026_val": cumulative_series["2026"][surpassed_idx]
            })

    # Horizontal guiding lines: any previous year whose full-year total 2026 has
    # already reached OR is within 95% of. Surpassed years additionally get a
    # star + "Surpassed ... on <date>" annotation below; approaching years
    # (95%-100%) show the guiding line only. The totals themselves live in the
    # legend, where every year has one — the guides only mark the few that are
    # in play, so labelling them on the right told a partial story twice.
    final_2026 = cumulative_series["2026"][-1] if cumulative_series["2026"] else 0
    guide_years = [
        y for y in ["2022", "2023", "2024", "2025"]
        if totals[y] > 0 and final_2026 >= 0.95 * totals[y]
    ]
    # End the guides at the "Jan" (next-year) tick rather than spanning the whole
    # axis / the label margin.
    guide_xmax = datetime(ref_dates[-1].year + 1, 1, 1)

    # The day the current year reaches the forecast and the 2× previous-year mark,
    # interpolated onto each line like the crossings above; None until it has.
    def _reached(level):
        cur_series = cumulative_series["2026"]
        for idx, val in enumerate(cur_series):
            if val >= level:
                hit_dt = dates_series["2026"][idx]
                cross_x = hit_dt
                if idx > 0 and val != cur_series[idx - 1]:
                    v0 = cur_series[idx - 1]
                    frac = min(max((level - v0) / (val - v0), 0.0), 1.0)
                    cross_x = dates_series["2026"][idx - 1] + (hit_dt - dates_series["2026"][idx - 1]) * frac
                hit_date = datetime(anchor_date_2026.year, hit_dt.month, hit_dt.day)
                return {
                    "cross_x": cross_x,
                    "cross_y": level,
                    "date_str": hit_date.strftime("%B %d, %Y"),
                    "short_date_str": hit_date.strftime("%b %d"),
                }
        return None
    forecast_info = _reached(FIRST_FORECAST_TOTAL)
    goal_total = CUMULATIVE_MARK_MULTIPLE * totals["2025"]
    goal_label = f"{CUMULATIVE_MARK_MULTIPLE}× 2025 total"
    goal_info = _reached(goal_total) if goal_total > 0 else None
    round_info = _reached(CUMULATIVE_ROUND_TOTAL)

    # "Full 2022 in one month" finish line: the cumulative 2026 level where a
    # single calendar month publishes as many CVEs as all of 2022. If an earlier
    # month already reached it, lock onto that first month; otherwise track the
    # current month's target and show it once 2026 YTD is within 95% of it.
    month_2022_total = None
    month_2022_label = None
    month_2022_month = None
    month_2022_show = False
    month_2022_info = None
    total_2022 = totals["2022"]
    if total_2022 > 0 and cumulative_series["2026"]:
        cum_before_month = 0
        for mo in range(1, anchor_month + 1):
            mo_end_cum = cum_before_month
            for ref_dt, val in zip(dates_series["2026"], cumulative_series["2026"]):
                if ref_dt.month == mo:
                    mo_end_cum = val
            target = cum_before_month + total_2022
            mo_abbr = datetime(2024, mo, 1).strftime("%b")
            if mo_end_cum >= target:
                month_2022_total = target
                month_2022_month = mo_abbr
                month_2022_label = f"Full 2022 in one month ({mo_abbr})"
                month_2022_show = True
                month_2022_info = _reached(target)
                break
            if mo == anchor_month:
                month_2022_total = target
                month_2022_month = mo_abbr
                month_2022_label = f"Full 2022 in one month ({mo_abbr})"
                month_2022_show = final_2026 >= 0.95 * target
                month_2022_info = _reached(target) if month_2022_show else None
            cum_before_month = mo_end_cum

    # The forecast finish line and the 2×, round-number, and active monthly
    # finish lines must stay in view, so the axis peaks at whichever is tallest.
    axis_peak = max(
        max(totals.values()) if totals else 0,
        FIRST_FORECAST_TOTAL,
        goal_total,
        CUMULATIVE_ROUND_TOTAL,
        month_2022_total if month_2022_show and month_2022_total else 0,
    )

    return {
        "ref_dates": ref_dates,
        "anchor_date_2026": anchor_date_2026,
        "years": years,
        "cumulative_series": cumulative_series,
        "dates_series": dates_series,
        "totals": totals,
        "avg_speeds": avg_speeds,
        "surpassed_info": surpassed_info,
        "final_2026": final_2026,
        "guide_years": guide_years,
        "guide_xmax": guide_xmax,
        "forecast_total": FIRST_FORECAST_TOTAL,
        "forecast_label": FIRST_FORECAST_LABEL,
        "goal_total": goal_total,
        "goal_label": goal_label,
        "goal_info": goal_info,
        "round_total": CUMULATIVE_ROUND_TOTAL,
        "round_info": round_info,
        "month_2022_total": month_2022_total,
        "month_2022_month": month_2022_month,
        "month_2022_label": month_2022_label,
        "month_2022_show": month_2022_show,
        "month_2022_info": month_2022_info,
        "forecast_info": forecast_info,
        "axis_peak": axis_peak,
    }


def plot_yearly_cumulative(daily_counts, anchor_date_str, output_filename="cve_monthly_stats_comparison_yearly_cumulative.png"):
    """
    Plots cumulative CVEs for each year from 2022 to 2025 (full year) and 2026 (YTD up to anchor_date_str).
    Includes the average daily speed in the legend and highlights the moment 2026 surpassed any previous years' totals.
    """
    p = _prep_yearly_cumulative(daily_counts, anchor_date_str)
    ref_dates = p["ref_dates"]
    cumulative_series = p["cumulative_series"]
    dates_series = p["dates_series"]
    totals = p["totals"]
    avg_speeds = p["avg_speeds"]
    surpassed_info = p["surpassed_info"]

    # The tallest curve sets the axis, and the axis sets the figure height — at a
    # scale that never changes until the picture is square. See _cumulative_layout.
    y_top, fig_h = _cumulative_layout(p["axis_peak"])

    plt.style.use("dark_background")
    fig, ax = plt.subplots(figsize=(_CUM_FIG_W, fig_h), facecolor="#1E1E1E")
    ax.set_facecolor("#1E1E1E")

    colors = {
        "2022": YEAR_COLORS["2022"],
        "2023": YEAR_COLORS["2023"],
        "2024": YEAR_COLORS["2024"],
        "2025": YEAR_COLORS["2025"],
        "2026": YEAR_COLORS["2026"]
    }

    # Plot 2022-2025 curves
    for y in ["2022", "2023", "2024", "2025"]:
        ax.plot(
            dates_series[y],
            cumulative_series[y],
            color=colors[y],
            linewidth=2.5,
            alpha=0.85,
            label=f"{y} (Total: {totals[y]:,} | Avg: {avg_speeds[y]:.1f}/day)"
        )

    # Plot 2026 curve
    year_complete = anchor_date_str[5:10] == "12-31"
    cur_label_prefix = f"{int(anchor_date_str[:4])}" if year_complete else f"{int(anchor_date_str[:4])} YTD"
    ax.plot(
        dates_series["2026"],
        cumulative_series["2026"],
        color=colors["2026"],
        linewidth=4.5,
        label=(
            f"{cur_label_prefix} "
            f"(Total: {totals['2026']:,} | Avg: {avg_speeds['2026']:.1f}/day)"
        )
    )

    # Horizontal guiding lines: any previous year whose full-year total 2026 has
    # already reached OR is within 95% of. Surpassed years additionally get a
    # star + "Surpassed ... on <date>" annotation below; approaching years
    # (95%-100%) show the guiding line only. The totals themselves live in the
    # legend, where every year has one — the guides only mark the few that are
    # in play, so labelling them on the right told a partial story twice.
    guide_years = p["guide_years"]
    guide_xmax = p["guide_xmax"]
    for prev_y in guide_years:
        prev_total = totals[prev_y]
        ax.hlines(
            y=prev_total,
            xmin=ref_dates[0],
            xmax=guide_xmax,
            color=colors[prev_y],
            linestyle="--",
            linewidth=1.5,
            alpha=0.6,
            zorder=1
        )

    # The FIRST mid-year forecast as a dashed finish line, labelled above its
    # right end where the top-right of the chart is clear until the current
    # year's curve gets there.
    forecast_total = p["forecast_total"]
    ax.hlines(
        y=forecast_total,
        xmin=ref_dates[0],
        xmax=guide_xmax,
        color="#FFFFFF",
        linestyle="--",
        linewidth=1.5,
        alpha=0.6,
        zorder=1
    )
    ax.annotate(
        f"{forecast_total:,}  {p['forecast_label']}",
        xy=(guide_xmax, forecast_total),
        xytext=(0, 6),
        textcoords="offset points",
        ha="right",
        va="bottom",
        fontsize=12,
        fontweight="bold",
        color="#FFFFFF",
        zorder=2
    )
    # Twice the previous year's total, labelled the same way.
    goal_total = p["goal_total"]
    ax.hlines(
        y=goal_total,
        xmin=ref_dates[0],
        xmax=guide_xmax,
        color="#FFFFFF",
        linestyle="--",
        linewidth=1.5,
        alpha=0.6,
        zorder=1
    )
    # Once the curve has crossed, it runs on through the label's place at the
    # right end, so the label moves to just left of the crossing star, above
    # the line, where the curve is still below it.
    goal_hit = p["goal_info"]
    ax.annotate(
        f"{goal_total:,}  {p['goal_label']}",
        xy=(goal_hit["cross_x"] if goal_hit else guide_xmax, goal_total),
        xytext=(-18 if goal_hit else 0, 6),
        textcoords="offset points",
        ha="right",
        va="bottom",
        fontsize=12,
        fontweight="bold",
        color="#FFFFFF",
        zorder=2
    )
    # The 100,000 tier, drawn and labelled the same way. The label is short
    # enough to stay at the right end: by December the curve is past it.
    round_total = p["round_total"]
    ax.hlines(
        y=round_total,
        xmin=ref_dates[0],
        xmax=guide_xmax,
        color="#FFFFFF",
        linestyle="--",
        linewidth=1.5,
        alpha=0.6,
        zorder=1
    )
    ax.annotate(
        f"{round_total:,}",
        xy=(guide_xmax, round_total),
        xytext=(0, 6),
        textcoords="offset points",
        ha="right",
        va="bottom",
        fontsize=12,
        fontweight="bold",
        color="#FFFFFF",
        zorder=2
    )
    # Full 2022 in one month finish line, shown once 2026 YTD is within 95% of it.
    month_2022_total = p["month_2022_total"]
    month_2022_info = p["month_2022_info"]
    if p["month_2022_show"] and month_2022_total:
        ax.hlines(
            y=month_2022_total,
            xmin=ref_dates[0],
            xmax=guide_xmax,
            color="#FFFFFF",
            linestyle="--",
            linewidth=1.5,
            alpha=0.6,
            zorder=1
        )
        ax.annotate(
            f"{month_2022_total:,}  {p['month_2022_label']}",
            xy=(month_2022_info["cross_x"] if month_2022_info else guide_xmax, month_2022_total),
            xytext=(-18 if month_2022_info else 0, 6),
            textcoords="offset points",
            ha="right",
            va="bottom",
            fontsize=12,
            fontweight="bold",
            color="#FFFFFF",
            zorder=2
        )

    ax.grid(True, color="#444444", linestyle="--", alpha=0.5)
    ax.set_ylabel("Cumulative CVE Count", fontsize=16, fontweight="bold", color="#FFFFFF")
    ax.set_title("Year-over-Year Cumulative CVE Publications Comparison", fontsize=18, fontweight="bold", color="#FFFFFF", pad=28)
    ax.get_yaxis().set_major_formatter(plt.FuncFormatter(lambda x, loc: f"{int(x):,}"))
    # Explicit, not autoscaled: the figure height was computed from this exact
    # top, and letting matplotlib pick its own would break the two apart.
    ax.set_ylim(0, y_top)

    # No right-margin labels any more, so only enough room for the "Jan" tick.
    ax.set_xlim(ref_dates[0], ref_dates[-1] + timedelta(days=6))

    # Format X-axis to show month names
    ax.xaxis.set_major_locator(mdates.MonthLocator())
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b"))
    plt.xticks(rotation=0)

    for spine in ["top", "right"]:
        ax.spines[spine].set_visible(False)
    for spine in ["left", "bottom"]:
        ax.spines[spine].set_color("#777777")
    ax.tick_params(colors="#CCCCCC", labelsize=13)

    # Add legend
    # Opaque, so the 2× line running under it does not show through.
    legend = ax.legend(loc="upper left", facecolor="#262626", edgecolor="#444444", fontsize=13, framealpha=1.0)

    # Crossover stars + annotations for years 2026 has actually surpassed. These
    # come last: the callouts are measured against the legend and the axes
    # transform, so both must already be final.
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    legend_bbox = legend.get_window_extent(renderer)
    for info in surpassed_info:
        prev_y = info["prev_year"]
        # Plot crossover star marker at the exact 2026 x guide intersection
        ax.plot(
            info["cross_x"],
            info["cross_y"],
            marker="*",
            color="#FFBB33",
            markersize=14,
            markeredgecolor="#FFFFFF",
            zorder=5
        )

        # Offset the callout up and to the left: a uniform offset keeps the arrow
        # lines parallel and prevents them from crossing. A high crossing lands
        # that box under the upper-left legend, so it flips to the clear space on
        # the right instead (mirroring the arc so the arrow still bows outward).
        ann = ax.annotate(
            f"Surpassed {prev_y} Total on {info['short_date_str']}",
            xy=(info["cross_x"], info["cross_y"]),
            xytext=(-50, 35),
            textcoords="offset points",
            ha="right",
            va="bottom",
            fontsize=12,
            fontweight="bold",
            color="#FFFFFF",
            bbox=dict(boxstyle="round,pad=0.4", fc="#262626", ec=colors[prev_y], alpha=0.9, lw=1.5),
            arrowprops=dict(arrowstyle="->", connectionstyle="arc3,rad=0.2", color=colors[prev_y], lw=1.5)
        )
        # Pad the measured text box to cover the rounded bbox drawn around it.
        if ann.get_window_extent(renderer).expanded(1.08, 1.25).overlaps(legend_bbox):
            ann.xyann = (50, 35)
            ann.set_horizontalalignment("left")
            ann.arrow_patch.set_connectionstyle("arc3,rad=-0.2")

    # The forecast passed: a star on its line and the date in a callout below
    # and to the right, clear of the line's label (above it) and of the
    # earlier years' callouts (above-left of their stars).
    forecast_info = p["forecast_info"]
    if forecast_info:
        ax.plot(
            forecast_info["cross_x"],
            forecast_info["cross_y"],
            marker="*",
            color=CUMULATIVE_MARK_STAR,
            markersize=18,
            markeredgecolor="#FFFFFF",
            zorder=6
        )
        ann = ax.annotate(
            f"Passed {forecast_total:,} forecast on {forecast_info['short_date_str']}",
            xy=(forecast_info["cross_x"], forecast_info["cross_y"]),
            xytext=(40, -45),
            textcoords="offset points",
            ha="left",
            va="top",
            fontsize=12,
            fontweight="bold",
            color="#FFFFFF",
            bbox=dict(boxstyle="round,pad=0.4", fc="#262626", ec="#FFFFFF", alpha=0.9, lw=1.5),
            arrowprops=dict(arrowstyle="->", connectionstyle="arc3,rad=0.2", color="#FFFFFF", lw=1.5),
            zorder=6
        )
        # A late crossing would push the box past the right edge (and widen the
        # saved figure); it then goes below-left instead.
        if ann.get_window_extent(renderer).x1 > ax.get_window_extent(renderer).x1:
            ann.xyann = (-40, -45)
            ann.set_horizontalalignment("right")
            ann.arrow_patch.set_connectionstyle("arc3,rad=-0.2")

    # 2× the previous year reached: a bigger star on the line and its date in a callout,
    # below the line so it never meets the line's own label above it.
    goal_info = p["goal_info"]
    if goal_info:
        ax.plot(
            goal_info["cross_x"],
            goal_info["cross_y"],
            marker="*",
            color=CUMULATIVE_MARK_STAR,
            markersize=22,
            markeredgecolor="#FFFFFF",
            zorder=6
        )
        ann = ax.annotate(
            f"Reached {p['goal_label']} on {goal_info['short_date_str']}",
            xy=(goal_info["cross_x"], goal_info["cross_y"]),
            xytext=(-50, -45),
            textcoords="offset points",
            ha="right",
            va="top",
            fontsize=12,
            fontweight="bold",
            color="#FFFFFF",
            bbox=dict(boxstyle="round,pad=0.4", fc="#262626", ec=CUMULATIVE_MARK_STAR, alpha=0.9, lw=1.5),
            arrowprops=dict(arrowstyle="->", connectionstyle="arc3,rad=-0.2", color=CUMULATIVE_MARK_STAR, lw=1.5),
            zorder=6
        )

    # 100,000 reached: the same star, its callout above-left, in the space
    # between the line and the top of the axes, clear of the 2× callout below.
    round_info = p["round_info"]
    if round_info:
        ax.plot(
            round_info["cross_x"],
            round_info["cross_y"],
            marker="*",
            color=CUMULATIVE_MARK_STAR,
            markersize=22,
            markeredgecolor="#FFFFFF",
            zorder=6
        )
        ax.annotate(
            f"Reached {round_total:,} on {round_info['short_date_str']}",
            xy=(round_info["cross_x"], round_info["cross_y"]),
            xytext=(-60, 10),
            textcoords="offset points",
            ha="right",
            va="bottom",
            fontsize=12,
            fontweight="bold",
            color="#FFFFFF",
            bbox=dict(boxstyle="round,pad=0.4", fc="#262626", ec=CUMULATIVE_MARK_STAR, alpha=0.9, lw=1.5),
            arrowprops=dict(arrowstyle="->", connectionstyle="arc3,rad=-0.2", color=CUMULATIVE_MARK_STAR, lw=1.5),
            zorder=6
        )

    # Full 2022 in one month reached: star on the line, callout below-left so it
    # stays clear of the line's label above and the 100,000 callout well below.
    if p["month_2022_show"] and month_2022_info:
        ax.plot(
            month_2022_info["cross_x"],
            month_2022_info["cross_y"],
            marker="*",
            color=CUMULATIVE_MARK_STAR,
            markersize=22,
            markeredgecolor="#FFFFFF",
            zorder=6
        )
        ax.annotate(
            f"Full 2022 in {p['month_2022_month']} on {month_2022_info['short_date_str']}",
            xy=(month_2022_info["cross_x"], month_2022_info["cross_y"]),
            xytext=(-50, -35),
            textcoords="offset points",
            ha="right",
            va="top",
            fontsize=12,
            fontweight="bold",
            color="#FFFFFF",
            bbox=dict(boxstyle="round,pad=0.4", fc="#262626", ec=CUMULATIVE_MARK_STAR, alpha=0.9, lw=1.5),
            arrowprops=dict(arrowstyle="->", connectionstyle="arc3,rad=-0.2", color=CUMULATIVE_MARK_STAR, lw=1.5),
            zorder=6
        )

    plt.figtext(
        0.5,
        0.09 / fig_h,  # 0.09in off the bottom, wherever the bottom now is
        f"{_stamp()} | Data Source: Vulners CVE Archive",
        ha="center",
        fontsize=12,
        color="#747D8C",
        style="italic",
        fontweight="bold"
    )

    plt.tight_layout(rect=[0, 0.03, 1, 0.98])
    _pin_axes_height(fig, ax, _CUM_AXES_TOP_IN, _CUM_AXES_BOTTOM_IN)
    _add_logo(fig)
    plt.savefig(
        output_filename,
        bbox_inches="tight",
        pad_inches=0.1,
        dpi=200,
        facecolor=fig.get_facecolor(),
        edgecolor="none"
    )
    plt.close()
    saved_files_log.append(f"Yearly cumulative comparison chart saved to {os.path.abspath(output_filename)}")


def _trailing_daily_ma(daily_counts, anchor_date, window_days=30):
    """Trailing ``window_days``-day moving average of daily CVE counts ending on
    ``anchor_date`` (reaches into December of the prior year in January)."""
    anchor_dt = datetime.strptime(anchor_date[:10], "%Y-%m-%d")
    total = 0
    for offset in range(window_days):
        dt = anchor_dt - timedelta(days=offset)
        total += daily_counts.get(str(dt.year), {}).get(dt.strftime("%m-%d"), 0)
    return total / window_days


def _current_month_projection_yoy(stats, partial_stats, daily_counts, current_month_str, anchor_date):
    """Return ``(yoy_growth, used_ma)`` for the running partial month.

    Starts from the same-slice partial YoY rate ``(p26 - p25) / p25``. When its
    implied full-month total ``g25 * (p26 / p25)`` falls below
    ``actual + 30d_MA * remaining_days`` (for instance when the tail of last
    year's month was unusually quiet, or actuals overtake the YoY projection),
    switches to ``actual + 30d_MA * remaining_days`` and returns that point's
    implied full-month YoY rate so both the current month and the OLS trend
    feeding subsequent months reflect it.
    """
    p25 = sum(partial_stats[current_month_str]["2025"].values()) if (
        partial_stats and current_month_str in partial_stats and "2025" in partial_stats[current_month_str]
    ) else 0
    p26 = sum(partial_stats[current_month_str]["2026"].values()) if (
        partial_stats and current_month_str in partial_stats and "2026" in partial_stats[current_month_str]
    ) else 0
    g25 = sum(stats[current_month_str]["2025"].values()) if (
        stats and current_month_str in stats and "2025" in stats[current_month_str]
    ) else 0
    actual_cur = sum(stats[current_month_str]["2026"].values()) if (
        stats and current_month_str in stats and "2026" in stats[current_month_str]
    ) else p26

    yoy_growth = (p26 - p25) / p25 if p25 > 0 else None
    yoy_proj = g25 * (1.0 + clamp_growth(yoy_growth)) if (yoy_growth is not None and g25 > 0) else None

    if anchor_date and daily_counts and g25 > 0:
        anchor_dt = datetime.strptime(anchor_date[:10], "%Y-%m-%d")
        days_in_month = calendar.monthrange(anchor_dt.year, anchor_dt.month)[1]
        remaining_days = max(0, days_in_month - anchor_dt.day)
        ma_daily = _trailing_daily_ma(daily_counts, anchor_date, window_days=30)
        ma_proj = actual_cur + ma_daily * remaining_days
        if yoy_proj is None or ma_proj > yoy_proj:
            return (ma_proj - g25) / g25, True

    return yoy_growth, False


def _prep_projections(stats, completed_month_strs, slope, intercept, partial_stats=None, current_month_str=None, current_month_yoy_growth=None, anchor_date=None, current_month_is_projected=False):
    """Everything ``plot_monthly_projections`` draws, before any layout. Shared
    with the slide renderer (``monthly_slides``)."""
    # Display years derived from the data anchor (falls back to the clock if unset).
    current_year = int(anchor_date[:4]) if anchor_date else datetime.now().year
    prev_year = current_year - 1
    months_list = [f"{i:02d}" for i in range(1, 13)]
    months_names = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

    n_comp = len(completed_month_strs)
    last_comp_idx = n_comp - 1
    y_2025 = []
    y_2026_actual = []

    for i in range(12):
        month_str = months_list[i]
        val_25 = sum(stats[month_str]["2025"].values()) if stats and month_str in stats else 0
        y_2025.append(val_25)
        if i <= last_comp_idx:
            val_26 = sum(stats[month_str]["2026"].values()) if stats and month_str in stats else 0
            y_2026_actual.append(val_26)
        else:
            y_2026_actual.append(None)

    # Calculate total actual 2026
    all_g26_real = sum(y_2026_actual[:n_comp])

    # ``cur_month_idx`` marks the running partial month — the one month past the
    # actuals whose rate is measured, not forecast. There is none when the anchor
    # month has closed (a run on the 1st): then every month after the last actual
    # is a pure projection and is starred as one.
    cur_month_idx = (
        int(current_month_str) - 1
        if (current_month_str and current_month_yoy_growth is not None)
        else -1
    )

    yoy_2026 = []
    # Calculate YoY for completed months
    for i in range(n_comp):
        v25 = y_2025[i]
        v26 = y_2026_actual[i]
        yoy_2026.append(((v26 - v25) / v25 * 100) if v25 > 0 else 0.0)

    # Calculate Run-rate projection using completed (full) months' data
    y_2026_runrate = list(y_2026_actual[:n_comp])
    yoy_2026_runrate = list(yoy_2026[:n_comp])
    for i in range(n_comp, 12):
        m_idx = i + 1
        # Use actual partial YoY for the current month
        if i == cur_month_idx and current_month_yoy_growth is not None:
            g_m = current_month_yoy_growth
        elif n_comp >= 2:
            g_m = slope * m_idx + intercept
        elif n_comp == 1:
            g_m = intercept
        else:
            g_m = 0.0
        g_m = clamp_growth(g_m)
        g25 = y_2025[i]
        g26_proj = int(round(g25 * (1 + g_m)))
        y_2026_runrate.append(g26_proj)
        yoy_2026_runrate.append(g_m * 100)

    # Keep y_2026_full monotonic (same actuals + run-rate; no forced 100k cap
    # that would turn December negative once YTD actuals pass 100,000).
    y_2026_full = list(y_2026_runrate)
    yoy_2026 = list(yoy_2026_runrate)

    # Convert to cumulative counts for plotting
    y_2025_cum = []
    cum = 0
    for val in y_2025:
        cum += val
        y_2025_cum.append(cum)

    y_2026_full_cum = []
    cum = 0
    for val in y_2026_full:
        cum += val
        y_2026_full_cum.append(cum)

    y_2026_runrate_cum = []
    cum = 0
    for val in y_2026_runrate:
        cum += val
        y_2026_runrate_cum.append(cum)

    y_2026_actual_cum = []
    y_2026_proj_cum = [None] * 12
    y_2026_runrate_proj_cum = []
    yoy_2026_green = list(yoy_2026)
    
    for i in range(12):
        if i <= last_comp_idx:
            y_2026_actual_cum.append(y_2026_full_cum[i])
            if i == last_comp_idx:
                y_2026_runrate_proj_cum.append(y_2026_runrate_cum[i])
            else:
                y_2026_runrate_proj_cum.append(None)
        else:
            y_2026_runrate_proj_cum.append(y_2026_runrate_cum[i])
            y_2026_actual_cum.append(None)

    start_proj_idx = min(_BASELINE_PROJ_IDX - 1, last_comp_idx)
    # The green curve rides the actuals up to the month before _BASELINE_PROJ_IDX,
    # then projects with REFERENCE_PREDICTIONS from there to December.
    for i in range(start_proj_idx, _BASELINE_PROJ_IDX):
        y_2026_proj_cum[i] = y_2026_full_cum[i]

    anchor_i = _BASELINE_PROJ_IDX - 1
    cum_proj = (
        y_2026_proj_cum[anchor_i]
        if y_2026_proj_cum[anchor_i] is not None
        else y_2026_full_cum[anchor_i]
    )
    for i in range(_BASELINE_PROJ_IDX, 12):
        month_str = months_list[i]
        pred_val = REFERENCE_PREDICTIONS.get(month_str, 0)
        cum_proj += pred_val
        y_2026_proj_cum[i] = cum_proj
        
        v25 = y_2025[i]
        yoy_2026_green[i] = ((pred_val - v25) / v25 * 100) if v25 > 0 else 0.0

    # Hardcode December value to land exactly on 100,000 baseline target and
    # keep December's YoY% consistent with that implied December increment.
    y_2026_proj_cum[11] = 100000
    if y_2026_proj_cum[10] is not None and y_2025[11] > 0:
        dec_implied = y_2026_proj_cum[11] - y_2026_proj_cum[10]
        yoy_2026_green[11] = (dec_implied - y_2025[11]) / y_2025[11] * 100


    return {
        "current_year": current_year,
        "prev_year": prev_year,
        "months_list": months_list,
        "months_names": months_names,
        "n_comp": n_comp,
        "last_comp_idx": last_comp_idx,
        "cur_month_idx": cur_month_idx,
        "cur_month_is_projected": current_month_is_projected,
        "start_proj_idx": start_proj_idx,
        "y_2025": y_2025,
        "y_2025_cum": y_2025_cum,
        "y_2026_actual_cum": y_2026_actual_cum,
        "y_2026_full_cum": y_2026_full_cum,
        "y_2026_runrate_cum": y_2026_runrate_cum,
        "y_2026_runrate_proj_cum": y_2026_runrate_proj_cum,
        "y_2026_proj_cum": y_2026_proj_cum,
        "yoy_2026": yoy_2026,
        "yoy_2026_runrate": yoy_2026_runrate,
        "yoy_2026_green": yoy_2026_green,
    }


def plot_monthly_projections(stats, completed_month_strs, slope, intercept, partial_stats=None, current_month_str=None, current_month_yoy_growth=None, anchor_date=None, output_filename="cve_monthly_stats_comparison_projection.png", current_month_is_projected=False):
    """
    Generates a cumulative monthly publication comparison chart for 2025 vs 2026,
    including trend projections for remaining 2026 months and MoM growth annotations.
    """
    p = _prep_projections(
        stats, completed_month_strs, slope, intercept,
        partial_stats=partial_stats, current_month_str=current_month_str,
        current_month_yoy_growth=current_month_yoy_growth, anchor_date=anchor_date,
        current_month_is_projected=current_month_is_projected,
    )
    current_year = p["current_year"]
    prev_year = p["prev_year"]
    months_list = p["months_list"]
    months_names = p["months_names"]
    n_comp = p["n_comp"]
    last_comp_idx = p["last_comp_idx"]
    cur_month_idx = p["cur_month_idx"]
    start_proj_idx = p["start_proj_idx"]
    y_2025_cum = p["y_2025_cum"]
    y_2026_actual_cum = p["y_2026_actual_cum"]
    y_2026_full_cum = p["y_2026_full_cum"]
    y_2026_runrate_cum = p["y_2026_runrate_cum"]
    y_2026_runrate_proj_cum = p["y_2026_runrate_proj_cum"]
    y_2026_proj_cum = p["y_2026_proj_cum"]
    yoy_2026 = p["yoy_2026"]
    yoy_2026_runrate = p["yoy_2026_runrate"]
    yoy_2026_green = p["yoy_2026_green"]

    # Plot
    plt.style.use("dark_background")
    fig, ax = plt.subplots(figsize=(20, 15), facecolor="#1E1E1E")
    ax.set_facecolor("#1E1E1E")

    # Plot 2025 as baseline
    ax.plot(months_names, y_2025_cum, color=C_BLUE, marker="o", linestyle="-", linewidth=3.0, alpha=0.7, zorder=2, label=f"{prev_year} Cumulative")
    
    # Plot 2026 Projected (100k Target Baseline) from May (or earlier if comp < May) onwards
    x_proj_green = months_names[start_proj_idx:]
    y_proj_green = y_2026_proj_cum[start_proj_idx:]
    
    ax.plot(x_proj_green, y_proj_green, color="#2ED573", marker="o", markerfacecolor="none", linestyle="--", linewidth=4.5, zorder=3, label=f"{current_year} Projected (100k Baseline)")

    # Plot 2026 Run-rate Projected
    x_proj_rr = months_names[last_comp_idx:]
    y_runrate_proj_plot = y_2026_runrate_proj_cum[last_comp_idx:]
    ax.plot(x_proj_rr, y_runrate_proj_plot, color="#FF4757", marker="o", markerfacecolor="none", linestyle="-.", linewidth=4.5, zorder=4, label=f"{current_year} Projected (Run-rate)")

    # Plot 2026 Actual (Z-order 5 to keep on top)
    x_actual = months_names[:n_comp]
    ax.plot(x_actual, y_2026_actual_cum[:n_comp], color="#FF4757", marker="o", linestyle="-", linewidth=4.5, zorder=5, label=f"{current_year} Cumulative (Actual)")

    # Annotate YoY percentages and values (keep handles for post-layout clearance;
    # zorder=6 keeps every label above the plotted curves at zorder=2..5).
    ann_25_by_month = {}
    ann_bsl_boxes = {}
    ann_act_pairs = {}
    val_stroke = [path_effects.Stroke(linewidth=3, foreground="#1E1E1E"), path_effects.Normal()]
    for i in range(12):
        is_proj = i > last_comp_idx
        
        if not is_proj:
            val = y_2026_actual_cum[i]
            yoy_val = yoy_2026[i]
            color = "#FF4757"
            
            month_str = months_list[i]
            ref_pred = REFERENCE_PREDICTIONS.get(month_str)
            
            # Adjust label offsets to prevent overlapping in early months
            if val >= y_2025_cum[i]:
                offset_25, va_25 = -18, "top"
                offset_yoy, va_yoy = 42, "bottom"
                offset_26, va_26 = 12, "bottom"
            else:
                offset_25, va_25 = 12, "bottom"
                offset_yoy, va_yoy = -48, "top"
                offset_26, va_26 = -18, "top"
            
            ann_yoy = ax.annotate(
                f"{yoy_val:+5.1f}%",
                xy=(i, val),
                xytext=(0, offset_yoy),
                textcoords="offset points",
                ha="center",
                va=va_yoy,
                fontsize=15,
                fontweight="bold",
                color=color,
                bbox=dict(boxstyle="round,pad=0.2", fc="#262626", ec=color, alpha=0.9, lw=1.5, linestyle="solid"),
                zorder=6,
            )
            
            # Also print cumulative values on top of points
            ann_val = ax.annotate(
                f"{val:,}",
                xy=(i, val),
                xytext=(0, offset_26),
                textcoords="offset points",
                ha="center",
                va=va_26,
                fontsize=15,
                color="#FFFFFF",
                path_effects=val_stroke,
                zorder=6,
            )
            ann_act_pairs[i] = (ann_val, ann_yoy)
            
            # Print 2025 cumulative values as small text
            ann_25_by_month[i] = ax.annotate(
                f"{y_2025_cum[i]:,}",
                xy=(i, y_2025_cum[i]),
                xytext=(0, offset_25),
                textcoords="offset points",
                ha="center",
                va=va_25,
                fontsize=13.5,
                color="#A0A0A0",
                path_effects=val_stroke,
                zorder=6,
            )

            # The baseline curve is a forecast for every month from
            # _BASELINE_PROJ_IDX on, including the ones the calendar has since
            # overtaken — that is the whole point of a fixed reference: you can
            # still see what it called for July once July has been and gone, and
            # how far the actual ran ahead of it. So each of those months keeps
            # its own label under the curve, not just the newest one.
            if i >= _BASELINE_PROJ_IDX:
                color_100k = "#2ED573"
                val_100k = y_2026_proj_cum[i]
                yoy_100k_val = yoy_2026_green[i]
                
                ann_bsl_boxes[i] = ax.annotate(
                    f"{yoy_100k_val:+5.1f}%*",
                    xy=(i, val_100k),
                    xytext=(0, -48),
                    textcoords="offset points",
                    ha="center",
                    va="top",
                    fontsize=15,
                    fontweight="bold",
                    color=color_100k,
                    bbox=dict(boxstyle="round,pad=0.2", fc="#262626", ec=color_100k, alpha=0.9, lw=1.5, linestyle="dashed"),
                    zorder=6,
                )
                
                ax.annotate(
                    f"{val_100k:,}*",
                    xy=(i, val_100k),
                    xytext=(0, -18),
                    textcoords="offset points",
                    ha="center",
                    va="top",
                    fontsize=15,
                    color="#FFFFFF",
                    path_effects=val_stroke,
                    zorder=6,
                )
        else:
            val_runrate = y_2026_runrate_cum[i]
            yoy_runrate = yoy_2026_runrate[i]
            val_100k = y_2026_proj_cum[i]
            
            month_str = months_list[i]
            ref_pred = REFERENCE_PREDICTIONS.get(month_str)

            # Print 2025 cumulative values as small text
            if val_runrate >= y_2025_cum[i]:
                offset_25, va_25 = -18, "top"
            else:
                offset_25, va_25 = 12, "bottom"
            ann_25_by_month[i] = ax.annotate(
                f"{y_2025_cum[i]:,}",
                xy=(i, y_2025_cum[i]),
                xytext=(0, offset_25),
                textcoords="offset points",
                ha="center",
                va=va_25,
                fontsize=13.5,
                color="#A0A0A0",
                path_effects=val_stroke,
                zorder=6,
            )

            # For projected months, annotate both Run-rate and Baseline labels centered above/below
            # Dynamically place the higher line's labels above, lower line's below
            yoy_100k_val = yoy_2026_green[i]
            color_rr = "#FF4757"
            color_100k = "#2ED573"

            # Both projected series ride the same steeply climbing segment, so a
            # label centred on its own point gets crossed by the curve arriving
            # from the lower left — and when the two curves nearly coincide their
            # four labels pile into one stack that says nothing about which line
            # owns which number. The two empty wedges around a rising point are
            # above-left and below-right: put the upper series' labels in the
            # first and the lower series' in the second. That clears the line and
            # separates the two series horizontally as well as vertically.
            LBL_DX = 12  # horizontal nudge, points
            if val_runrate >= val_100k:
                # Run-rate is higher (or equal) -> run-rate above-left, baseline below-right
                rr_dx, rr_ha = -LBL_DX, "right"
                rr_offset_yoy, rr_va_yoy = 42, "bottom"
                rr_offset_val, rr_va_val = 12, "bottom"
                bsl_dx, bsl_ha = LBL_DX, "left"
                bsl_offset_yoy, bsl_va_yoy = -48, "top"
                bsl_offset_val, bsl_va_val = -18, "top"
            else:
                # Baseline is higher -> baseline above-left, run-rate below-right
                bsl_dx, bsl_ha = -LBL_DX, "right"
                bsl_offset_yoy, bsl_va_yoy = 42, "bottom"
                bsl_offset_val, bsl_va_val = 12, "bottom"
                rr_dx, rr_ha = LBL_DX, "left"
                rr_offset_yoy, rr_va_yoy = -48, "top"
                rr_offset_val, rr_va_val = -18, "top"

            # Run-rate YoY% label. When the current month's rate is measured
            # directly against the same slice of last year, it is an incomplete
            # actual (keep the dotted frame, drop '*'). When it falls back to
            # actual + 30d MA * remaining days, keep '*' since the full-month
            # rate itself is projected.
            is_measured_cur = i == cur_month_idx and not p["cur_month_is_projected"]
            yoy_rr_text = f"{yoy_runrate:+5.1f}%" if is_measured_cur else f"{yoy_runrate:+5.1f}%*"
            ax.annotate(
                yoy_rr_text,
                xy=(i, val_runrate),
                xytext=(rr_dx, rr_offset_yoy),
                textcoords="offset points",
                ha=rr_ha,
                va=rr_va_yoy,
                fontsize=15,
                fontweight="bold",
                color=color_rr,
                bbox=dict(boxstyle="round,pad=0.2", fc="#262626", ec="#FF4757", alpha=0.9, lw=1.5, linestyle="dotted"),
                zorder=6,
            )

            # Run-rate value label
            ax.annotate(
                f"{val_runrate:,}*",
                xy=(i, val_runrate),
                xytext=(rr_dx, rr_offset_val),
                textcoords="offset points",
                ha=rr_ha,
                va=rr_va_val,
                fontsize=15,
                fontweight="bold" if i == 11 else "normal",
                color="#FFFFFF",
                path_effects=val_stroke,
                zorder=6,
            )

            # Baseline YoY% label
            ax.annotate(
                f"{yoy_100k_val:+5.1f}%*",
                xy=(i, val_100k),
                xytext=(bsl_dx, bsl_offset_yoy),
                textcoords="offset points",
                ha=bsl_ha,
                va=bsl_va_yoy,
                fontsize=15,
                fontweight="bold",
                color=color_100k,
                bbox=dict(boxstyle="round,pad=0.2", fc="#262626", ec=color_100k, alpha=0.9, lw=1.5, linestyle="dashed"),
                zorder=6,
            )

            # Baseline value label
            ax.annotate(
                f"{val_100k:,}*",
                xy=(i, val_100k),
                xytext=(bsl_dx, bsl_offset_val),
                textcoords="offset points",
                ha=bsl_ha,
                va=bsl_va_val,
                fontsize=15,
                color="#FFFFFF",
                path_effects=val_stroke,
                zorder=6,
            )

    ax.set_ylabel("Cumulative CVE Count", fontsize=22.5, fontweight="bold", color="#FFFFFF")  # 150% of 15
    ax.set_title(f"Cumulative Monthly CVE Publications: {prev_year} vs {current_year} Projections", fontsize=27, fontweight="bold", color="#FFFFFF", pad=20)
    ax.grid(True, color="#444444", linestyle="--", alpha=0.5)
    ax.legend(loc="upper left", facecolor="#262626", edgecolor="#444444", fontsize=18)  # 150% of 12
    ax.get_yaxis().set_major_formatter(plt.FuncFormatter(lambda x, loc: f"{int(x):,}"))
    
    # Increase the y-axis limit by 15% to leave headroom at the top for labels, preventing overlap with the title.
    # The baseline curve has to be in the max as well: while any month is still
    # projected the two agree at December, but once every month is actual (the
    # frozen full-year run) the baseline is the only line reaching 100k and would
    # otherwise be cropped out of the frame.
    max_val = max(
        [*y_2026_full_cum, *y_2026_runrate_cum]
        + [v for v in y_2026_proj_cum if v is not None]
    )
    ax.set_ylim(bottom=0, top=max_val * 1.15)
    # Tight x-axis limits to use the full width, with enough room on the right
    # for December's below-right labels to stay inside the plot rather than hang
    # off the edge (and quietly widen the saved canvas via bbox_inches="tight").
    ax.set_xlim(-0.3, 12.15)

    for spine in ["top", "right"]:
        ax.spines[spine].set_visible(False)
    for spine in ["left", "bottom"]:
        ax.spines[spine].set_color("#777777")
    ax.tick_params(colors="#CCCCCC", labelsize=18)  # 150% of 12

    # Two lines: the legend notes already fill the width at this font size, so
    # the date stamp gets its own line rather than overflowing the figure.
    footer_text = (
        f"* Dashed/dash-dotted lines and '*' values = projections | "
        f"YoY = Year-over-Year monthly growth\n"
        f"{_stamp()} | Data Source: Vulners CVE Archive"
    )
    fig.text(
        0.5, 0.01,
        footer_text,
        ha="center",
        va="bottom",
        fontsize=16.5,
        color="#747D8C",
        style="italic",
        fontweight="bold"
    )

    plt.tight_layout(rect=[0, 0.05, 1, 1])  # room for the two-line footer

    # Keep 2025 cumulative labels clear of the x-axis spine (e.g. Jan when the
    # y-axis is tall) and clear of the green baseline YoY box above them (Jun),
    # and nudge actual-month labels above-left whenever the outgoing steep red
    # segment would pass behind them (e.g. Nov -> Dec).
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    ax_bb = ax.get_window_extent(renderer)
    px_per_pt = fig.dpi / 72.0
    for i, (ann_val, ann_yoy) in ann_act_pairs.items():
        if i + 1 >= 12:
            continue
        p0 = ax.transData.transform((i, y_2026_runrate_cum[i]))
        p1 = ax.transData.transform((i + 1, y_2026_runrate_cum[i + 1]))
        ts = np.linspace(0.05, 0.95, 40)
        seg_x = p0[0] + (p1[0] - p0[0]) * ts
        seg_y = p0[1] + (p1[1] - p0[1]) * ts
        hits = any(
            ((seg_x >= bb.x0) & (seg_x <= bb.x1) & (seg_y >= bb.y0) & (seg_y <= bb.y1)).any()
            for bb in (
                ann_val.get_window_extent(renderer).padded(2),
                ann_yoy.get_window_extent(renderer).padded(2),
            )
        )
        if hits:
            for ann in (ann_val, ann_yoy):
                _, dy = ann.xyann
                ann.xyann = (-8, dy)
                ann.set_ha("right")
    for i, ann25 in ann_25_by_month.items():
        bb25 = ann25.get_window_extent(renderer)
        bsl = ann_bsl_boxes.get(i)
        if bsl is not None:
            bb_bsl = bsl.get_window_extent(renderer).padded(4)
            if bb25.overlaps(bb_bsl):
                drop_pt = (bb25.y1 - bb_bsl.y0) / px_per_pt + 4.0
                dx, dy = ann25.xyann
                ann25.xyann = (dx, dy - drop_pt)
                bb25 = ann25.get_window_extent(renderer)
        if bb25.y0 < ax_bb.y0 + 2:
            ann25.xyann = (14, -2)
            ann25.set_ha("left")
            ann25.set_va("center")

    _add_logo(fig)
    plt.savefig(
        output_filename,
        bbox_inches="tight",
        pad_inches=0.1,
        dpi=200,
        facecolor=fig.get_facecolor(),
        edgecolor="none"
    )
    plt.close()
    saved_files_log.append(f"Monthly projection chart saved to {os.path.abspath(output_filename)}")

def plot_cumulative_contribution_2026(daily_cna_counts_2026, anchor_date_str, output_filename="cve_monthly_stats_comparison_cna_cumulative.png"):
    """
    Generates a stacked area chart showing the cumulative contribution of the top 2026 CNAs
    to the total set of CVEs in 2026, with "Others" at the bottom.
    """
    start_date = datetime(2026, 1, 1)
    try:
        end_date = datetime.strptime(anchor_date_str, "%Y-%m-%d")
    except ValueError:
        end_date = datetime.strptime(anchor_date_str[:10], "%Y-%m-%d")

    dates_2026 = []
    curr = start_date
    while curr <= end_date:
        dates_2026.append(curr)
        curr += timedelta(days=1)

    # Determine top CNAs by total volume in 2026
    cna_totals = {}
    for cna, counts in daily_cna_counts_2026.items():
        cna_totals[cna] = sum(counts.values())

    # Sort in descending order of volume
    sorted_cnas = sorted(cna_totals.items(), key=lambda x: x[1], reverse=True)
    
    # We use the same TOP_N (15) as the rest of the script
    top_cnas = [cna for cna, total in sorted_cnas[:TOP_N]]

    # Initialize running cumulative counts
    cumulative_counts = {cna: 0 for cna in top_cnas}
    cumulative_others = 0

    y_data = {cna: [] for cna in top_cnas}
    y_others = []

    for dt in dates_2026:
        day_key = dt.strftime("%m-%d")
        
        # Cumulative for top CNAs
        for cna in top_cnas:
            cumulative_counts[cna] += daily_cna_counts_2026[cna].get(day_key, 0)
            y_data[cna].append(cumulative_counts[cna])
            
        # Cumulative for Others
        daily_others = 0
        for cna, counts in daily_cna_counts_2026.items():
            if cna not in top_cnas:
                daily_others += counts.get(day_key, 0)
        cumulative_others += daily_others
        y_others.append(cumulative_others)

    plt.style.use("dark_background")
    fig, ax = plt.subplots(figsize=(14, 8), facecolor="#1E1E1E")
    ax.set_facecolor("#1E1E1E")

    # Vibrant dark-theme friendly palette of 16 colors (Others + 15 top CNAs)
    colors = [
        "#57606F",  # Others (sleek dark grey at the bottom)
        "#FF4757",  # Red
        "#1E90FF",  # Blue
        "#2ED573",  # Green
        "#FFA502",  # Orange
        "#D980FA",  # Lavender
        "#12CBC4",  # Cyan
        "#FDA7DF",  # Pink
        "#ECCC68",  # Gold
        "#3742FA",  # Indigo
        "#70A1FF",  # Light Blue
        "#FA8231",  # Salmon
        "#A3CB38",  # Lime
        "#ED4C67",  # Magenta
        "#9B59B6",  # Amethyst Purple
        "#1abc9c",  # Turquoise
    ]

    # Stack layers: Others at the bottom, then top CNAs
    # To match stack order visually (bottom to top), we pass:
    # y_others, then y_data for each CNA in top_cnas
    stack_y = [y_others] + [y_data[cna] for cna in top_cnas]
    stack_labels = [f"Others ({cumulative_others:,})"] + [f"{cna} ({cumulative_counts[cna]:,})" for cna in top_cnas]

    ax.stackplot(
        dates_2026,
        stack_y,
        labels=stack_labels,
        colors=colors[:len(top_cnas) + 1],
        alpha=0.85
    )

    ax.set_ylabel("Cumulative CVE Count", fontsize=16, fontweight="bold", color="#FFFFFF")
    ax.set_title("2026 Cumulative Contribution of CNAs to Total CVEs", fontsize=18, fontweight="bold", color="#FFFFFF", pad=20)
    ax.grid(True, color="#444444", linestyle="--", alpha=0.5)

    # Place legend on the right side
    ax.legend(loc="upper left", bbox_to_anchor=(1.02, 1), facecolor="#262626", edgecolor="#444444", fontsize=11)
    
    # Format Y axis with commas
    ax.get_yaxis().set_major_formatter(plt.FuncFormatter(lambda x, loc: f"{int(x):,}"))
    ax.set_ylim(bottom=0)

    # X axis formatting (months)
    ax.xaxis.set_major_locator(mdates.MonthLocator())
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b"))
    plt.xticks(rotation=0)

    # Adjust spines
    for spine in ["top", "right"]:
        ax.spines[spine].set_visible(False)
    for spine in ["left", "bottom"]:
        ax.spines[spine].set_color("#777777")
    ax.tick_params(colors="#CCCCCC", labelsize=13)

    plt.figtext(
        0.5,
        0.01,
        f"{_stamp()} | Data Source: Vulners CVE Archive",
        ha="center",
        fontsize=12,
        color="#747D8C",
        style="italic",
        fontweight="bold"
    )

    plt.tight_layout(rect=[0, 0.03, 1, 0.98])
    _add_logo(fig)
    plt.savefig(
        output_filename,
        bbox_inches="tight",
        pad_inches=0.1,
        dpi=200,
        facecolor=fig.get_facecolor(),
        edgecolor="none"
    )
    plt.close()
    saved_files_log.append(f"Yearly cumulative contribution chart saved to {os.path.abspath(output_filename)}")


# ── NVD status charts ────────────────────────────────────────────────────────

def _prep_status_yearly(status_yearly, anchor_date):
    """Everything ``plot_status_yearly_bar`` draws, before any layout; ``None``
    when there is nothing to draw. Shared with the slide renderer."""
    years = sorted(int(y) for y in status_yearly if y.isdigit() and int(y) >= STATUS_START_YEAR)
    if not years:
        return None
    values = {
        s: [status_yearly[str(y)].get(s, 0) for y in years] for s in STATUS_BAR_ORDER
    }
    totals = [sum(values[s][i] for s in STATUS_BAR_ORDER) for i in range(len(years))]
    anchor_year = int(anchor_date[:4])
    # The last bar is a running total unless the anchor closed its year.
    year_complete = anchor_date[5:10] == "12-31"
    end_label = f"{years[-1]} YTD" if years[-1] == anchor_year and not year_complete else str(years[-1])
    return {
        "years": years,
        "values": values,
        "totals": totals,
        "start_year": years[0],
        "end_label": end_label,
        "anchor_year": anchor_year,
        "statuses": list(STATUS_BAR_ORDER),
        "colors": [STATUS_COLORS[s] for s in STATUS_BAR_ORDER],
    }


def _prep_status_weekly(status_weekly, anchor_date):
    """Everything ``plot_status_stacked_charts`` draws, before any layout;
    ``None`` when there is nothing to draw. Shared with the slide renderer.

    Weeks run Monday to Sunday. The picture starts on the first Monday on or
    after ``STATUS_WEEKLY_START`` and ends on the Sunday of the last week that
    is *entirely* on or before the anchor — a week still running is never drawn.
    """
    first = date.fromisoformat(STATUS_WEEKLY_START)
    first += timedelta(days=(7 - first.weekday()) % 7)      # first Monday on/after
    last_sunday = _last_full_week_sunday(anchor_date)
    last_start = last_sunday - timedelta(days=6)
    weeks = []
    w = first
    while w <= last_start:
        weeks.append(w)
        w += timedelta(days=7)
    if not weeks:
        return None

    counts = [status_weekly.get(w.isoformat(), {}) for w in weeks]
    y_absolute = [[c.get(s, 0) for c in counts] for s in STATUS_STACK_ORDER]
    week_totals = [sum(col) for col in zip(*y_absolute)]
    y_normalized = [
        [(v / t * 100.0) if t > 0 else 0.0 for v, t in zip(series, week_totals)]
        for series in y_absolute
    ]
    return {
        "weeks": weeks,
        "dates": [datetime(w.year, w.month, w.day) for w in weeks],
        "statuses": list(STATUS_STACK_ORDER),
        "colors": [STATUS_COLORS[s] for s in STATUS_STACK_ORDER],
        "y_absolute": y_absolute,
        "y_normalized": y_normalized,
        "week_totals": week_totals,
        "start_str": weeks[0].isoformat(),
        "end_str": (weeks[-1] + timedelta(days=6)).isoformat(),
    }


def _write_status_csvs(status_yearly, status_weekly):
    """Local-only CSV companions of the two status charts (all statuses, every
    week/year counted, the way the standalone script wrote them)."""
    all_statuses = sorted({s for c in status_yearly.values() for s in c} | {s for c in status_weekly.values() for s in c})
    with open("cve_monthly_stats_comparison_nvd_status_yearly_counts.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["year"] + all_statuses + ["total"])
        writer.writeheader()
        for year in sorted(status_yearly):
            counts = status_yearly[year]
            row = {"year": year, "total": sum(counts.values())}
            row.update({s: counts.get(s, 0) for s in all_statuses})
            writer.writerow(row)
    with open("cve_monthly_stats_comparison_nvd_status_weekly_counts.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["week_start"] + all_statuses + ["total"])
        writer.writeheader()
        for week in sorted(status_weekly):
            counts = status_weekly[week]
            row = {"week_start": week, "total": sum(counts.values())}
            row.update({s: counts.get(s, 0) for s in all_statuses})
            writer.writerow(row)
    saved_files_log.append(f"Saved status CSVs to {os.path.abspath('cve_monthly_stats_comparison_nvd_status_weekly_counts.csv')} and cve_monthly_stats_comparison_nvd_status_yearly_counts.csv")


def _write_fanout_csv(fanout_records, output_filename="cve_monthly_stats_comparison_fanout_downstream.csv"):
    """The shortlist's downstream counts, so the pick can be sanity-checked:
    one row per candidate with distinct records, issuers, and the top issuers."""
    prefetch_audit_cves([cid for cid in FANOUT_SHORTLIST if cid in fanout_records])
    rows = []
    for cve_id in FANOUT_SHORTLIST:
        rec = fanout_records.get(cve_id)
        if rec is None:
            rows.append({"cve": cve_id, "note": "not in archive"})
            continue
        groups = fanout_breakdown(rec["references"])
        counts = sorted(((g, len(ids)) for g, ids in groups.items()), key=lambda gc: (-gc[1], gc[0]))
        audit_rows, audit_totals = fanout_packages(fetch_audit_cve(cve_id))
        rows.append({
            "audit_package_updates": audit_totals["updates"] if audit_rows else "",
            "audit_products": audit_totals["products"] if audit_rows else "",
            "audit_releases": audit_totals["releases"] if audit_rows else "",
            "audit_advisories": audit_totals["advisories"] if audit_rows else "",
            "audit_top_products": "; ".join(f"{r['product']}={r['updates']}" for r in audit_rows[:6]),
            "cve": cve_id,
            "published": rec["published"],
            "reporter": rec["reporter"],
            "software": "; ".join(rec["software"][:3]),
            "kev_vulncheck": rec["kev"],
            "downstream_records": sum(c for _, c in counts),
            "issuers": len(counts),
            "raw_reference_ids": sum(len(r["idList"]) for r in rec["references"]),
            "top_issuers": "; ".join(f"{g}={c}" for g, c in counts[:8]),
            "picked": cve_id == FANOUT_CVE,
            "note": rec["short"][:120],
        })
    fields = ["cve", "published", "reporter", "software", "kev_vulncheck",
              "audit_package_updates", "audit_products", "audit_releases", "audit_advisories", "audit_top_products",
              "downstream_records", "issuers", "raw_reference_ids", "top_issuers", "picked", "note"]
    with open(output_filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fields})
    saved_files_log.append(f"Saved fan-out shortlist CSV to {os.path.abspath(output_filename)}")


def plot_status_yearly_bar(status_yearly, anchor_date, output_filename="cve_monthly_stats_comparison_nvd_status_yearly.png"):
    """Yearly stacked bar chart of NVD statuses, ``STATUS_START_YEAR`` through
    the anchor year. Ported from cve_status_stats.py; the years run to the
    anchor (the last full day) like every other chart here."""
    p = _prep_status_yearly(status_yearly, anchor_date)
    if p is None:
        return
    sorted_years, statuses, colors = p["years"], p["statuses"], p["colors"]

    plt.style.use("dark_background")
    fig, ax = plt.subplots(figsize=(15, 9.5), facecolor="#1E1E1E")
    ax.set_facecolor("#1E1E1E")

    x = np.arange(len(sorted_years))
    bar_width = 0.76

    bottoms = np.zeros(len(sorted_years))
    for status, color in zip(statuses, colors):
        vals = np.array(p["values"][status])
        ax.bar(
            x, vals, bar_width, bottom=bottoms, label=status, color=color,
            edgecolor="#1E1E1E", linewidth=1.2, alpha=0.92,
        )
        bottoms += vals

    # Annotate total counts above each bar
    for i, total in enumerate(bottoms):
        ax.annotate(
            f"{int(total):,}", xy=(x[i], total), xytext=(0, 8), textcoords="offset points",
            ha="center", va="bottom", fontsize=15.5, fontweight="bold", color="#FFFFFF",
        )

    ax.set_xticks(x)
    ax.set_xticklabels([str(y) for y in sorted_years], fontsize=16, fontweight="bold", color="#E0E0E0")
    ax.tick_params(colors="#CCCCCC", labelsize=14, pad=8)
    ax.get_yaxis().set_major_formatter(plt.FuncFormatter(lambda val, pos: f"{int(val):,}"))
    for label in ax.get_yticklabels():
        label.set_fontweight("bold")

    ax.set_ylabel("Number of CVEs", fontsize=17, fontweight="bold", color="#FFFFFF", labelpad=12)
    ax.set_title(
        f"CVE Publication Volume by NVD Status ({p['start_year']} – {p['end_label']})",
        fontsize=22, fontweight="bold", color="#FFFFFF", pad=20,
    )
    ax.grid(True, axis="y", color="#444444", linestyle="--", alpha=0.6, linewidth=0.9)
    ax.set_axisbelow(True)
    for spine in ["top", "right"]:
        ax.spines[spine].set_visible(False)
    for spine in ["left", "bottom"]:
        ax.spines[spine].set_color("#555555")

    # Legend across the bottom, starting right of the logo's corner.
    handles, labels = ax.get_legend_handles_labels()
    fig.legend(
        handles, labels, loc="lower center", bbox_to_anchor=(0.08, 0.045, 0.90, 0.05),
        mode="expand", ncol=6, facecolor="#262626", edgecolor="#444444", fontsize=16,
        handletextpad=0.6, borderpad=0.5, framealpha=0.95,
    )
    ax.set_ylim(0, max(bottoms) * 1.08)

    plt.figtext(
        0.5, 0.008, f"{_stamp()} | Data Source: Vulners CVE Archive",
        ha="center", fontsize=12, color="#747D8C", style="italic", fontweight="bold",
    )
    plt.tight_layout(rect=[0.01, 0.11, 0.99, 0.98])
    fig.subplots_adjust(bottom=0.16)
    _add_logo(fig)
    plt.savefig(output_filename, dpi=200, bbox_inches="tight", facecolor=fig.get_facecolor(), edgecolor="none")
    plt.close()
    saved_files_log.append(f"Yearly status bar chart saved to {os.path.abspath(output_filename)}")


def plot_status_stacked_charts(status_weekly, anchor_date, output_filename="cve_monthly_stats_comparison_nvd_status_weekly.png"):
    """Absolute and normalized weekly stacked-area charts of NVD statuses in one
    figure, sharing a legend. Ported from cve_status_stats.py; the weeks run
    from the first full week of ``STATUS_WEEKLY_START`` to the last full week
    before the anchor (see ``_prep_status_weekly``)."""
    p = _prep_status_weekly(status_weekly, anchor_date)
    if p is None:
        return
    dates, statuses, colors = p["dates"], p["statuses"], p["colors"]

    plt.style.use("dark_background")
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(16, 18), facecolor="#1E1E1E")
    ax1.set_facecolor("#1E1E1E")
    ax2.set_facecolor("#1E1E1E")

    def _style(ax):
        ax.grid(True, color="#444444", linestyle="--", alpha=0.5)
        ax.set_xlim(dates[0], dates[-1])
        ax.xaxis.set_major_locator(mdates.MonthLocator(bymonth=(1, 4, 7, 10)))
        ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %Y"))
        for label in ax.get_xticklabels():
            label.set_rotation(40)
            label.set_horizontalalignment("right")
            label.set_fontweight("bold")
        for label in ax.get_yticklabels():
            label.set_fontweight("bold")
        for spine in ["top", "right"]:
            ax.spines[spine].set_visible(False)
        for spine in ["left", "bottom"]:
            ax.spines[spine].set_color("#777777")
        ax.tick_params(colors="#CCCCCC", labelsize=16.5)

    # 1. Absolute Stacked Area Chart (Top Subplot)
    ax1.stackplot(dates, p["y_absolute"], labels=statuses, colors=colors, alpha=0.85, edgecolor="#1E1E1E", linewidth=0.5)
    ax1.set_title("Absolute Status Counts", fontsize=20, fontweight="bold", color="#FFFFFF", pad=15)
    ax1.set_ylabel("Number of CVEs", fontsize=21, fontweight="bold", color="#FFFFFF")
    ax1.get_yaxis().set_major_formatter(plt.FuncFormatter(lambda x, loc: f"{int(x):,}"))
    _style(ax1)

    # 2. Normalized Stacked Area Chart (Bottom Subplot)
    ax2.stackplot(dates, p["y_normalized"], labels=statuses, colors=colors, alpha=0.85, edgecolor="#1E1E1E", linewidth=0.5)
    ax2.set_title("Normalized Status Distribution", fontsize=20, fontweight="bold", color="#FFFFFF", pad=15)
    ax2.set_ylabel("Percentage (%)", fontsize=21, fontweight="bold", color="#FFFFFF")
    ax2.get_yaxis().set_major_formatter(plt.FuncFormatter(lambda x, loc: f"{int(x)}%"))
    ax2.set_ylim(0, 100)
    _style(ax2)

    fig.suptitle(
        f"CVE Weekly Status Analysis: Absolute vs. Normalized Stacked Trends\n({p['start_str']} to {p['end_str']})",
        fontsize=26, fontweight="bold", color="#FFFFFF", y=0.98,
    )

    # Shared legend at the bottom, nudged right of the logo's corner.
    handles, labels = ax1.get_legend_handles_labels()
    fig.legend(
        reversed(handles), reversed(labels), loc="lower center", ncol=6,
        facecolor="#262626", edgecolor="#444444", fontsize=17.5, bbox_to_anchor=(0.53, 0.025),
    )
    plt.figtext(
        0.5, 0.005, f"{_stamp()} | Data Source: Vulners CVE Archive",
        ha="center", fontsize=13, color="#747D8C", style="italic", fontweight="bold",
    )

    plt.tight_layout(rect=[0.01, 0.06, 0.99, 0.98])
    fig.subplots_adjust(top=0.89)
    _add_logo(fig)
    plt.savefig(output_filename, bbox_inches="tight", pad_inches=0.1, dpi=200, facecolor=fig.get_facecolor(), edgecolor="none")
    plt.close()
    saved_files_log.append(f"Combined stacked status chart saved to {os.path.abspath(output_filename)}")

def _prep_status_by_cna(status_cna, anchor_date):
    """Everything ``plot_status_by_cna`` draws, before any layout; ``None``
    when there is nothing to draw. Shared with the slide renderer.

    One pooled "Others" row first, then one row per CNA for the ``TOP_N``
    biggest publishers of the window (by CVEs carrying one of the six drawn
    statuses), biggest first. Each row carries its counts and its shares in
    percent; ``all_counts`` is the whole window's mix for the headline.
    """
    statuses = list(STATUS_CNA_ORDER)
    per_cna = []
    for cna, counts in status_cna.items():
        kept = {s: counts.get(s, 0) for s in statuses}
        total = sum(kept.values())
        if total > 0:
            per_cna.append((cna, total, kept))
    if not per_cna:
        return None
    per_cna.sort(key=lambda r: (-r[1], r[0]))
    named, tail = per_cna[:TOP_N], per_cna[TOP_N:]

    def row(name, total, counts, pooled=0):
        return {
            "name": name,
            "total": total,
            "counts": counts,
            "shares": {s: counts[s] / total * 100.0 for s in statuses},
            "pooled": pooled,
        }

    rows = [row(cna, total, counts) for cna, total, counts in named]
    if tail:
        pooled = {s: sum(c[s] for _, _, c in tail) for s in statuses}
        rows.insert(0, row(f"Others ({len(tail):,} CNAs)", sum(pooled.values()), pooled, pooled=len(tail)))
    all_counts = {s: sum(r["counts"][s] for r in rows) for s in statuses}
    all_total = sum(all_counts.values())
    return {
        "rows": rows,
        "statuses": statuses,
        "colors": [STATUS_COLORS[s] for s in statuses],
        "all_counts": all_counts,
        "all_total": all_total,
        "all_shares": {s: all_counts[s] / all_total * 100.0 for s in statuses},
        "named_total": sum(r["total"] for r in rows if not r["pooled"]),
        "x_max": max(r["total"] for r in rows),
        "start_str": STATUS_CNA_START,
        "end_str": _last_full_week_sunday(anchor_date).isoformat(),
    }


def _write_status_by_cna_csv(status_cna, output_filename="cve_monthly_stats_comparison_nvd_status_by_cna_counts.csv"):
    """Local-only CSV companion of the per-CNA status chart: every CNA of the
    window, every status it carries, biggest publisher first."""
    all_statuses = sorted({s for c in status_cna.values() for s in c})
    rows = sorted(status_cna.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))
    with open(output_filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["cna"] + all_statuses + ["total"])
        writer.writeheader()
        for cna, counts in rows:
            r = {"cna": cna, "total": sum(counts.values())}
            r.update({s: counts.get(s, 0) for s in all_statuses})
            writer.writerow(r)
    saved_files_log.append(f"Saved per-CNA status CSV to {os.path.abspath(output_filename)}")


def plot_status_by_cna(status_cna, anchor_date, output_filename="cve_monthly_stats_comparison_nvd_status_by_cna.png"):
    """Horizontal stacked bars in absolute counts: every CVE published
    ``STATUS_CNA_START`` through the last full week's Sunday by NVD status,
    one bar per top-``TOP_N`` CNA under a pooled "Others" bar on top. Each
    segment carries its share of the CNA's bar in percent. The companion of
    the weekly status chart — same statuses, same colors, same full-weeks
    cutoff, cut by publisher instead of by week."""
    p = _prep_status_by_cna(status_cna, anchor_date)
    if p is None:
        return
    rows, statuses, colors = p["rows"], p["statuses"], p["colors"]
    n = len(rows)

    plt.style.use("dark_background")
    fig, ax = plt.subplots(figsize=(16, 11), facecolor="#1E1E1E")
    ax.set_facecolor("#1E1E1E")

    y = np.arange(n)[::-1]            # first row (the pooled one) on top
    bar_height = 0.72
    x_max = p["x_max"]
    lefts = np.zeros(n)
    dark_text = {"Modified", "Undergoing Analysis", "Awaiting Analysis"}
    for status, color in zip(statuses, colors):
        vals = np.array([r["counts"][status] for r in rows], dtype=float)
        ax.barh(
            y, vals, bar_height, left=lefts, label=status, color=color,
            edgecolor="#1E1E1E", linewidth=1.2, alpha=0.92,
        )
        # The segment's share of its own bar, wherever the segment is wide
        # enough to hold the number.
        for i, r in enumerate(rows):
            if vals[i] >= 0.045 * x_max:
                ax.text(
                    lefts[i] + vals[i] / 2.0, y[i], f"{r['shares'][status]:.0f}%", ha="center", va="center",
                    fontsize=12.5, fontweight="bold",
                    color="#1E1E1E" if status in dark_text else "#FFFFFF",
                )
        lefts += vals

    for i, r in enumerate(rows):
        ax.text(
            r["total"] + 0.012 * x_max, y[i], f"{r['total']:,}", ha="left", va="center",
            fontsize=13.5, fontweight="bold", color="#E0E0E0",
        )

    ax.set_yticks(y)
    ax.set_yticklabels([r["name"] for r in rows], fontsize=14.5, fontweight="bold", color="#E0E0E0")
    if rows[0]["pooled"]:
        ax.get_yticklabels()[0].set_color("#A4B0BE")     # the pooled row, quieter
    ax.set_xlim(0, x_max * 1.12)
    ax.set_ylim(-0.6, n - 0.4)
    ax.xaxis.set_major_formatter(plt.FuncFormatter(lambda val, pos: f"{int(val):,}"))
    ax.tick_params(axis="x", colors="#CCCCCC", labelsize=13.5, pad=6)
    ax.tick_params(axis="y", length=0, pad=10)
    for label in ax.get_xticklabels():
        label.set_fontweight("bold")
    ax.set_xlabel("Number of CVEs (labels: share of the CNA's bar)", fontsize=16, fontweight="bold", color="#FFFFFF", labelpad=10)
    ax.grid(True, axis="x", color="#444444", linestyle="--", alpha=0.6, linewidth=0.9)
    ax.set_axisbelow(True)
    for spine in ["top", "right", "left"]:
        ax.spines[spine].set_visible(False)
    ax.spines["bottom"].set_color("#555555")

    ax.set_title(
        f"CVEs by CNA and NVD Status: Top {TOP_N} Publishers + Others ({p['start_str']} – {p['end_str']})",
        fontsize=22, fontweight="bold", color="#FFFFFF", pad=20,
    )

    handles, labels = ax.get_legend_handles_labels()
    fig.legend(
        handles, labels, loc="lower center", bbox_to_anchor=(0.08, 0.045, 0.90, 0.05),
        mode="expand", ncol=6, facecolor="#262626", edgecolor="#444444", fontsize=15,
        handletextpad=0.6, borderpad=0.5, framealpha=0.95,
    )
    plt.figtext(
        0.5, 0.008, f"{_stamp()} | Data Source: Vulners CVE Archive",
        ha="center", fontsize=12, color="#747D8C", style="italic", fontweight="bold",
    )
    plt.tight_layout(rect=[0.01, 0.11, 0.99, 0.98])
    fig.subplots_adjust(bottom=0.15)
    _add_logo(fig)
    plt.savefig(output_filename, dpi=200, bbox_inches="tight", facecolor=fig.get_facecolor(), edgecolor="none")
    plt.close()
    saved_files_log.append(f"Per-CNA status chart saved to {os.path.abspath(output_filename)}")


def _fmt_enrichment_pct(count, total):
    """Compact, honest percentage label: distinguishes true 0%/100% from <1%/>99%."""
    if total <= 0 or count <= 0:
        return "0%"
    if count >= total:
        return "100%"
    pct = count / total * 100.0
    if pct < 0.5:
        return "<1%"
    if pct >= 99.5:
        return ">99%"
    return f"{pct:.0f}%"


def _prep_unanalyzed_enrichment_by_cna(unanalyzed_enrichment_cna, anchor_date):
    """Everything ``plot_unanalyzed_enrichment_by_cna`` draws, before any layout;
    ``None`` when there is nothing to draw. Shared with the slide renderer.

    Ranks CNAs by volume of CVEs published ``STATUS_CNA_START`` through the
    Sunday ending the last full week on or before the anchor that are NOT in
    Analyzed or Modified status (excluding Rejected and Reserved/candidate
    records, matching ``status_by_cna``). The top ``TOP_N`` get a row of their
    own below a pooled "Others" row on top. For each row, computes the share of
    unanalyzed CVEs carrying CVSS, CWE, and CPE provided by either the CNA or
    an ADP (split into CNA-provided and ADP-only).
    """
    per_cna = []
    for cna, counts in unanalyzed_enrichment_cna.items():
        total = counts.get("total", 0)
        if total > 0:
            per_cna.append((cna, total, counts))
    if not per_cna:
        return None
    per_cna.sort(key=lambda r: (-r[1], r[0]))
    named, tail = per_cna[:TOP_N], per_cna[TOP_N:]

    metric_keys = [k for k, _, _, _ in UNANALYZED_ENRICHMENT_METRICS]

    def _build_row(name, counts, pooled=0):
        total = counts.get("total", 0)
        metrics = {}
        for k in metric_keys:
            any_n = counts.get(k, 0)
            cna_n = counts.get(f"{k}_cna", 0)
            adp_only_n = counts.get(f"{k}_adp_only", 0)
            metrics[k] = {
                "count": any_n,
                "cna_count": cna_n,
                "adp_only_count": adp_only_n,
                "pct": any_n / total * 100.0 if total else 0.0,
                "cna_pct": cna_n / total * 100.0 if total else 0.0,
                "adp_only_pct": adp_only_n / total * 100.0 if total else 0.0,
                "label": _fmt_enrichment_pct(any_n, total),
            }
        all_three_n = counts.get("all_three", 0)
        return {
            "name": name,
            "total": total,
            "pooled": pooled,
            "metrics": metrics,
            "all_three": all_three_n,
            "all_three_pct": all_three_n / total * 100.0 if total else 0.0,
        }

    rows = [_build_row(cna, counts) for cna, _, counts in named]
    if tail:
        pooled_counts = collections.Counter()
        for _, _, c in tail:
            pooled_counts.update(c)
        rows.insert(0, _build_row(f"Others ({len(tail):,} CNAs)", pooled_counts, pooled=len(tail)))

    all_counts = collections.Counter()
    for _, _, c in per_cna:
        all_counts.update(c)
    all_total = all_counts.get("total", 0)
    all_metrics = {}
    for k in metric_keys:
        any_n = all_counts.get(k, 0)
        cna_n = all_counts.get(f"{k}_cna", 0)
        adp_only_n = all_counts.get(f"{k}_adp_only", 0)
        all_metrics[k] = {
            "count": any_n,
            "cna_count": cna_n,
            "adp_only_count": adp_only_n,
            "pct": any_n / all_total * 100.0 if all_total else 0.0,
            "cna_pct": cna_n / all_total * 100.0 if all_total else 0.0,
            "adp_only_pct": adp_only_n / all_total * 100.0 if all_total else 0.0,
            "label": _fmt_enrichment_pct(any_n, all_total),
        }
    return {
        "rows": rows,
        "metrics_spec": list(UNANALYZED_ENRICHMENT_METRICS),
        "all_total": all_total,
        "all_metrics": all_metrics,
        "all_three_pct": all_counts.get("all_three", 0) / all_total * 100.0 if all_total else 0.0,
        "named_total": sum(r["total"] for r in rows if not r["pooled"]),
        "cna_count": len(per_cna),
        "start_str": STATUS_CNA_START,
        "end_str": _last_full_week_sunday(anchor_date).isoformat(),
    }


def _write_unanalyzed_enrichment_by_cna_csv(
    unanalyzed_enrichment_cna,
    output_filename="cve_monthly_stats_comparison_nvd_unanalyzed_enrichment_by_cna.csv",
):
    """Local-only CSV companion of the unanalyzed-enrichment chart: every CNA
    of the window with at least one non-Analyzed/non-Modified CVE."""
    rows = sorted(
        ((cna, c) for cna, c in unanalyzed_enrichment_cna.items() if c.get("total", 0) > 0),
        key=lambda kv: (-kv[1]["total"], kv[0]),
    )
    fieldnames = [
        "cna", "unanalyzed_total",
        "cvss_count", "cvss_pct", "cvss_cna_count", "cvss_adp_only_count",
        "cwe_count", "cwe_pct", "cwe_cna_count", "cwe_adp_only_count",
        "cpe_count", "cpe_pct", "cpe_cna_count", "cpe_adp_only_count",
        "all_three_count", "all_three_pct",
    ]
    with open(output_filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for cna, c in rows:
            t = c["total"]
            writer.writerow({
                "cna": cna,
                "unanalyzed_total": t,
                "cvss_count": c.get("cvss", 0),
                "cvss_pct": round(c.get("cvss", 0) / t * 100.0, 2),
                "cvss_cna_count": c.get("cvss_cna", 0),
                "cvss_adp_only_count": c.get("cvss_adp_only", 0),
                "cwe_count": c.get("cwe", 0),
                "cwe_pct": round(c.get("cwe", 0) / t * 100.0, 2),
                "cwe_cna_count": c.get("cwe_cna", 0),
                "cwe_adp_only_count": c.get("cwe_adp_only", 0),
                "cpe_count": c.get("cpe", 0),
                "cpe_pct": round(c.get("cpe", 0) / t * 100.0, 2),
                "cpe_cna_count": c.get("cpe_cna", 0),
                "cpe_adp_only_count": c.get("cpe_adp_only", 0),
                "all_three_count": c.get("all_three", 0),
                "all_three_pct": round(c.get("all_three", 0) / t * 100.0, 2),
            })
    saved_files_log.append(f"Saved per-CNA unanalyzed enrichment CSV to {os.path.abspath(output_filename)}")


def plot_unanalyzed_enrichment_by_cna(
    unanalyzed_enrichment_cna,
    anchor_date,
    output_filename="cve_monthly_stats_comparison_nvd_unanalyzed_enrichment_by_cna.png",
):
    """Three aligned horizontal-bar panels (CVSS, CWE, CPE): share of each
    CNA's NVD-unanalyzed CVEs (published ``STATUS_CNA_START`` through the
    Sunday ending the last full week on or before the anchor, not in Analyzed
    or Modified status) that carry each field from either the CNA (solid) or
    an ADP (hatched extension)."""
    p = _prep_unanalyzed_enrichment_by_cna(unanalyzed_enrichment_cna, anchor_date)
    if p is None:
        return
    rows = p["rows"]
    metrics_spec = p["metrics_spec"]
    n = len(rows)

    plt.style.use("dark_background")
    fig = plt.figure(figsize=(16, 11), facecolor="#1E1E1E")
    gs = fig.add_gridspec(
        1, 4,
        width_ratios=[0.30, 1.0, 1.0, 1.0],
        wspace=0.09,
        left=0.175, right=0.975, top=0.875, bottom=0.165,
    )
    ax_cnt = fig.add_subplot(gs[0, 0])
    axes = [fig.add_subplot(gs[0, i + 1], sharey=ax_cnt) for i in range(3)]

    y = np.arange(n)[::-1]  # pooled "Others" row on top, then top CNAs descending
    bar_h = 0.72
    has_pooled = bool(rows and rows[0]["pooled"])

    # Left metadata column: CNA names as y-tick labels + right-aligned unanalyzed counts
    ax_cnt.set_facecolor("#1E1E1E")
    ax_cnt.set_xlim(0, 1)
    ax_cnt.set_ylim(-0.6, n - 0.4)
    ax_cnt.set_yticks(y)
    ax_cnt.set_yticklabels([r["name"] for r in rows], fontsize=14.5, fontweight="bold", color="#E0E0E0")
    if has_pooled:
        ax_cnt.get_yticklabels()[0].set_color("#A4B0BE")
    ax_cnt.tick_params(axis="y", length=0, pad=10)
    ax_cnt.set_xticks([])
    for spine in ax_cnt.spines.values():
        spine.set_visible(False)
    for i, r in enumerate(rows):
        ax_cnt.text(
            0.90, y[i], f"{r['total']:,}", ha="right", va="center",
            fontsize=13.5, fontweight="bold",
            color="#A4B0BE" if r["pooled"] else "#E0E0E0",
        )
    ax_cnt.set_title(
        "Unanalyzed", fontsize=14.5, fontweight="bold", color="#A4B0BE",
        loc="right", pad=12,
    )

    for ax, (key, label, cna_color, adp_color) in zip(axes, metrics_spec):
        ax.set_facecolor("#1E1E1E")
        cna_vals = np.array([r["metrics"][key]["cna_pct"] for r in rows], dtype=float)
        adp_vals = np.array([r["metrics"][key]["adp_only_pct"] for r in rows], dtype=float)
        tot_vals = np.array([r["metrics"][key]["pct"] for r in rows], dtype=float)

        # Background 100% track so 0% rows stay visually aligned across columns
        ax.barh(y, np.full(n, 100.0), bar_h, color="#2A2A2A", edgecolor="none", zorder=1)
        # Solid bar: provided by CNA
        ax.barh(
            y, cna_vals, bar_h, color=cna_color,
            edgecolor="#1E1E1E", linewidth=1.2, alpha=0.92, zorder=3,
        )
        # Hatched extension: added by ADP where CNA omitted the field
        if np.any(adp_vals > 0):
            ax.barh(
                y, adp_vals, bar_h, left=cna_vals, color=adp_color,
                edgecolor="#1E1E1E", linewidth=1.2, hatch="////", alpha=0.92, zorder=3,
            )

        # Subtle vertical average rule across all unanalyzed CVEs
        all_pct = p["all_metrics"][key]["pct"]
        ax.axvline(all_pct, color="#E0E0E0", linestyle="--", linewidth=1.4, alpha=0.65, zorder=4)

        for i, r in enumerate(rows):
            m = r["metrics"][key]
            txt = ax.text(
                min(tot_vals[i], 100.0) + 2.5, y[i], m["label"],
                ha="left", va="center", fontsize=12.5, fontweight="bold",
                color="#747D8C" if m["count"] == 0 else "#E8E8E8",
                zorder=6,
            )
            txt.set_path_effects([path_effects.withStroke(linewidth=4.0, foreground="#1E1E1E")])

        ax.set_xlim(0, 126)
        ax.set_xticks([0, 50, 100])
        ax.set_xticklabels(["0%", "50%", "100%"], fontsize=13.5, fontweight="bold", color="#CCCCCC")
        ax.tick_params(axis="x", colors="#CCCCCC", pad=6)
        ax.tick_params(axis="y", left=False, labelleft=False)
        ax.grid(True, axis="x", color="#444444", linestyle="--", alpha=0.6, linewidth=0.9)
        ax.set_axisbelow(True)
        for spine in ("top", "right", "left"):
            ax.spines[spine].set_visible(False)
        ax.spines["bottom"].set_color("#555555")

        ax.set_title(
            f"{label} ({all_pct:.1f}% overall)",
            fontsize=16, fontweight="bold", color=cna_color, pad=12,
        )

    fig.suptitle(
        f"NVD-Unanalyzed CVE Enrichment: Top {TOP_N} CNAs + Others ({p['start_str']} – {p['end_str']})",
        fontsize=22, fontweight="bold", color="#FFFFFF", y=0.96,
    )
    fig.text(
        0.61, 0.112,
        f"Share of NVD-Unanalyzed CVEs with CNA or ADP Data ({p['all_total']:,} CVEs; {p['all_three_pct']:.1f}% carry all three)",
        ha="center", va="center", fontsize=15, fontweight="bold", color="#FFFFFF",
    )

    legend_handles = [
        matplotlib.patches.Patch(facecolor="#9EA8B3", edgecolor="#1E1E1E", label="Provided by CNA"),
        matplotlib.patches.Patch(facecolor="#CBD2D9", edgecolor="#1E1E1E", hatch="////", label="Added by ADP (no CNA value)"),
        matplotlib.lines.Line2D([0], [0], color="#E0E0E0", linestyle="--", linewidth=1.6, alpha=0.8, label="Overall average (all unanalyzed CVEs)"),
    ]
    fig.legend(
        handles=legend_handles, loc="lower center", bbox_to_anchor=(0.08, 0.045, 0.90, 0.05),
        mode="expand", ncol=3, facecolor="#262626", edgecolor="#444444", fontsize=14.5,
        handletextpad=0.6, borderpad=0.5, framealpha=0.95,
    )
    plt.figtext(
        0.5, 0.008, f"{_stamp()} | Data Source: Vulners CVE Archive",
        ha="center", fontsize=12, color="#747D8C", style="italic", fontweight="bold",
    )
    _add_logo(fig)
    plt.savefig(output_filename, dpi=200, bbox_inches="tight", facecolor=fig.get_facecolor(), edgecolor="none")
    plt.close()
    saved_files_log.append(f"Per-CNA unanalyzed enrichment chart saved to {os.path.abspath(output_filename)}")


def _prep_active_cnas(stats, anchor_date, anchor_month_complete=False):
    """Everything ``plot_active_cnas`` draws, before any layout; ``None`` when
    there is nothing to draw. Shared with the slide renderer.

    One row per month of the anchor year up to the anchor month: how many
    distinct CNAs published at least one CVE that month, how many of those were
    publishing for the first time this year, and the running count of distinct
    CNAs seen since January 1st. Counted over the same records the monthly
    charts count — candidates and rejected CVEs are already out of ``stats`` —
    so "active" means "published a CVE that counts on this page". The anchor
    month is a part month unless it has closed, and is marked as one.
    """
    year = anchor_date[:4]
    anchor_month = anchor_date[5:7]
    months = [m for m in sorted(stats) if m <= anchor_month and stats[m].get(year)]
    if not months:
        return None

    seen = set()
    rows = []
    for month in months:
        active = {cna for cna, n in stats[month][year].items() if n > 0}
        new = active - seen
        seen |= active
        rows.append({
            "month": month,
            "label": datetime.strptime(month, "%m").strftime("%b"),
            "active": len(active),
            "new": len(new),
            "returning": len(active) - len(new),
            "cumulative": len(seen),
            "cves": sum(stats[month][year].values()),
            "partial": month == anchor_month and not anchor_month_complete,
        })
    # The headline quotes whole months only, like every other part-month figure
    # here; a run inside January has nothing but the part month to quote.
    whole = [r for r in rows if not r["partial"]] or rows
    # The denominator: every CNA the CVE Program lists, tracked month by month
    # across the anchor year as a ladder — each month's opening count on the
    # 1st (equal to the prior month's closing count, from cve-website git
    # history via ``cna_roster_history_ym``) to its closing count on the last
    # day (or the current ``cna_roster()`` count for the incomplete anchor
    # month). When git history is unavailable, callers fall back to a flat line
    # at ``roster_total``; when the list itself could not be read, the roster
    # series is left off.
    roster = cna_roster()
    prior_ym = _prev_year_month(year, rows[0]["month"])
    closed_yms = [f"{year}-{r['month']}" for r in rows if not r["partial"]]
    needed_yms = [prior_ym] + closed_yms
    for prev_r, cur_r in zip(rows, rows[1:]):
        if int(cur_r["month"]) != int(prev_r["month"]) + 1:
            needed_yms.append(_prev_year_month(year, cur_r["month"]))
    history_details = cna_roster_history_details(needed_yms)
    history_ym = {ym: info["total"] for ym, info in history_details.items()}

    # Track which CNAs published in which months of the anchor year so each
    # month's newly onboarded CNAs can be checked for actual publication in
    # that month or later in the year.
    pub_by_month = collections.defaultdict(set)
    for month in months:
        for cna, n in stats[month][year].items():
            if n > 0:
                pub_by_month[cna].add(month)

    def _norm_cna(name):
        return re.sub(r"[^a-z0-9]", "", (name or "").lower())

    all_shortnames = set()
    for info in history_details.values():
        if isinstance(info.get("members"), dict):
            all_shortnames.update(info["members"])
    if roster and isinstance(roster.get("members"), dict):
        all_shortnames.update(roster["members"])
    # Only allow normalized/organizationName fallback against archive labels
    # that do NOT already match any cve.org shortName verbatim (prevents false
    # matches such as CSAI -> CSA or NCSC-UK -> NCSC, while catching exact
    # Vulners renamings like SNOW / Snowflake -> SNOWFLAKE).
    unmatched_norm = {}
    for cna in pub_by_month:
        if cna not in all_shortnames:
            unmatched_norm.setdefault(_norm_cna(cna), []).append(cna)

    def _resolve_pub_months(sn, org):
        if sn in pub_by_month:
            return pub_by_month[sn]
        for cand in (_norm_cna(sn), _norm_cna(org)):
            if cand and cand in unmatched_norm and len(unmatched_norm[cand]) == 1:
                return pub_by_month[unmatched_norm[cand][0]]
        return ()

    def _members_for_ym(ym):
        info = history_details.get(ym)
        return info.get("members") if info and isinstance(info.get("members"), dict) else None

    for i, r in enumerate(rows):
        ym = f"{year}-{r['month']}"
        if r["partial"]:
            r["listed"] = roster["total"] if roster else None
            cur_members = roster.get("members") if roster and isinstance(roster.get("members"), dict) else None
        else:
            r["listed"] = history_ym.get(ym)
            cur_members = _members_for_ym(ym)
        if i == 0:
            r["listed_start"] = history_ym.get(prior_ym)
            prev_members = _members_for_ym(prior_ym)
        elif int(r["month"]) == int(rows[i - 1]["month"]) + 1:
            r["listed_start"] = rows[i - 1]["listed"]
            prev_members = _members_for_ym(f"{year}-{rows[i - 1]['month']}")
        else:
            p_ym = _prev_year_month(year, r["month"])
            r["listed_start"] = history_ym.get(p_ym)
            prev_members = _members_for_ym(p_ym)
        r["listed_delta"] = (
            r["listed"] - r["listed_start"]
            if r["listed"] is not None and r["listed_start"] is not None
            else None
        )
        if prev_members is not None and cur_members is not None:
            added_sns = [sn for sn in cur_members if sn not in prev_members]
            removed_sns = [sn for sn in prev_members if sn not in cur_members]
            removed_cids = {prev_members[sn][0] for sn in removed_sns if prev_members[sn][0]}
            # Exclude shortName rebrands whose cnaID disappeared from prev_members
            # in the same month (e.g. NLOK -> GEN, PureStorage -> Everpure).
            renames = {sn for sn in added_sns if cur_members[sn][0] and cur_members[sn][0] in removed_cids}
            new_sns = [sn for sn in added_sns if sn not in renames]
            renamed_cids = {cur_members[sn][0] for sn in renames}
            truly_removed = [
                sn for sn in removed_sns
                if not (prev_members[sn][0] and prev_members[sn][0] in renamed_cids)
            ]
            pub_cnt = sum(
                1 for sn in new_sns
                if any(m >= r["month"] for m in _resolve_pub_months(sn, cur_members[sn][1]))
            )
            r["new_listed"] = len(new_sns)
            r["removed_listed"] = len(truly_removed)
            r["new_listed_published"] = pub_cnt
        else:
            r["new_listed"] = None
            r["removed_listed"] = None
            r["new_listed_published"] = None

    listed_rows = [r for r in rows if r["listed"] is not None]
    ladder_rows = [r for r in rows if r["listed"] is not None and r["listed_start"] is not None]
    roster_progression = bool(history_ym) and (bool(ladder_rows) or len(listed_rows) >= 2)
    roster_total = (
        rows[-1]["listed"]
        if rows[-1]["listed"] is not None
        else (roster["total"] if roster else None)
    )
    roster_start_row = (
        ladder_rows[0] if ladder_rows
        else (listed_rows[0] if roster_progression else None)
    )
    roster_start_is_first = bool(
        roster_start_row and roster_start_row["listed_start"] is not None
    )
    roster_start = (
        roster_start_row["listed_start"]
        if roster_start_is_first
        else (roster_start_row["listed"] if roster_start_row else None)
    )
    roster_delta = (
        (roster_total - roster_start)
        if roster_progression and roster_total is not None and roster_start is not None
        else None
    )
    new_rows = [r for r in rows if r["new_listed"] is not None]
    roster_new_total = sum(r["new_listed"] for r in new_rows) if new_rows else None
    roster_removed_total = sum(r["removed_listed"] for r in new_rows) if new_rows else None
    roster_new_published = sum(r["new_listed_published"] for r in new_rows) if new_rows else None
    roster_new_published_share = (
        (roster_new_published / roster_new_total * 100.0)
        if roster_new_total
        else None
    )
    return {
        "year": year,
        "rows": rows,
        "total_cnas": len(seen),
        "busiest": max(whole, key=lambda r: r["active"]),
        "anchor_date": anchor_date,
        "roster_total": roster_total,
        "roster_retrieved": roster["retrieved"] if roster else None,
        "roster_share": (len(seen) / roster_total * 100.0) if roster_total else None,
        "roster_progression": roster_progression,
        "roster_start": roster_start,
        "roster_start_label": roster_start_row["label"] if roster_start_row else None,
        "roster_start_is_first": roster_start_is_first,
        "roster_delta": roster_delta,
        "roster_new_total": roster_new_total,
        "roster_removed_total": roster_removed_total,
        "roster_new_published": roster_new_published,
        "roster_new_published_share": roster_new_published_share,
    }


def _write_active_cnas_csv(stats, anchor_date, anchor_month_complete=False,
                           output_filename="cve_monthly_stats_comparison_active_cnas.csv"):
    """Local-only CSV companion of the active-CNA chart: one row per month."""
    p = _prep_active_cnas(stats, anchor_date, anchor_month_complete)
    if p is None:
        return
    with open(output_filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["month", "active_cnas", "new_this_year", "returning",
                           "cumulative_cnas", "listed_cnas_start", "listed_cnas",
                           "new_listed_cnas", "new_listed_published",
                           "cves", "partial_month"],
        )
        writer.writeheader()
        for r in p["rows"]:
            writer.writerow({
                "month": f"{p['year']}-{r['month']}",
                "active_cnas": r["active"],
                "new_this_year": r["new"],
                "returning": r["returning"],
                "cumulative_cnas": r["cumulative"],
                "listed_cnas_start": "" if r["listed_start"] is None else r["listed_start"],
                "listed_cnas": "" if r["listed"] is None else r["listed"],
                "new_listed_cnas": "" if r["new_listed"] is None else r["new_listed"],
                "new_listed_published": "" if r["new_listed_published"] is None else r["new_listed_published"],
                "cves": r["cves"],
                "partial_month": "yes" if r["partial"] else "no",
            })
    saved_files_log.append(f"Saved active-CNA CSV to {os.path.abspath(output_filename)}")


def plot_active_cnas(stats, anchor_date, anchor_month_complete=False,
                     output_filename="cve_monthly_stats_comparison_active_cnas.png"):
    """How many CNAs actually published, month by month, against how many
    distinct ones the year has seen. Each bar is that month's active
    publishers, split into the ones already seen this year and the ones
    appearing for the first time; the line is the running distinct count, which
    rises by exactly the new segment of each bar. One shared axis: the line
    counts the same thing the bars count and always sits above them."""
    p = _prep_active_cnas(stats, anchor_date, anchor_month_complete)
    if p is None:
        return
    rows = p["rows"]

    plt.style.use("dark_background")
    fig, ax = plt.subplots(figsize=(max(13, len(rows) * 1.15 + 3.5), 13.5), facecolor="#1E1E1E")
    ax.set_facecolor("#1E1E1E")

    bar_w = 0.62
    x = np.arange(len(rows))
    returning = np.array([r["returning"] for r in rows], dtype=float)
    new = np.array([r["new"] for r in rows], dtype=float)
    cumulative = np.array([r["cumulative"] for r in rows], dtype=float)

    bars_returning = ax.bar(
        x, returning, bar_w, color=C_BLUE, edgecolor="#1E1E1E", linewidth=1.2, alpha=0.92,
        label="Active, seen earlier this year",
    )
    bars_new = ax.bar(
        x, new, bar_w, bottom=returning, color=C_GREEN, edgecolor="#1E1E1E", linewidth=1.2,
        alpha=0.92, label="Active, first time this year",
    )
    # A part month is drawn the way the rest of this project draws one: present,
    # but visibly unfinished — faded and dashed rather than solid, because its
    # days have not all happened yet and its bar is not comparable.
    for i, r in enumerate(rows):
        if not r["partial"]:
            continue
        for bar, color in ((bars_returning[i], C_BLUE), (bars_new[i], C_GREEN)):
            bar.set_alpha(0.38)
            bar.set_edgecolor(color)
            bar.set_linewidth(1.6)
            bar.set_linestyle((0, (3, 2)))

    closed_cum_idx = [i for i, r in enumerate(rows) if not r["partial"]]
    partial_cum_idx = [i for i, r in enumerate(rows) if r["partial"]]
    if closed_cum_idx:
        (red_handle,) = ax.plot(
            x[closed_cum_idx], cumulative[closed_cum_idx], color=C_RED, linewidth=3.2,
            marker="o", markersize=9, markerfacecolor=C_RED, markeredgecolor="#1E1E1E",
            markeredgewidth=1.6, zorder=5,
            label="Distinct CNAs since Jan 1 (running total)",
        )
        if partial_cum_idx:
            tail_idx = [closed_cum_idx[-1]] + partial_cum_idx
            ax.plot(
                x[tail_idx], cumulative[tail_idx], color=C_RED, linestyle=(0, (5, 3)),
                linewidth=3.2, zorder=4,
            )
            ax.plot(
                x[partial_cum_idx], cumulative[partial_cum_idx], linestyle="none",
                marker="o", markersize=9, markerfacecolor="#1E1E1E",
                markeredgecolor=C_RED, markeredgewidth=2.2, zorder=6,
            )
    else:
        (red_handle,) = ax.plot(
            x, cumulative, color=C_RED, linestyle=(0, (5, 3)), linewidth=3.2,
            marker="o", markersize=9, markerfacecolor="#1E1E1E", markeredgecolor=C_RED,
            markeredgewidth=2.2, zorder=5,
            label="Distinct CNAs since Jan 1 (running total)",
        )

    has_new_pub = p.get("roster_new_total") is not None
    listed_vals = [
        v for r in rows
        for v in (r["listed"], r["listed_start"])
        if v is not None
    ]
    listed_peak = max(listed_vals, default=p["roster_total"] or 0)
    y_top = max(
        cumulative.max() * 1.16,
        listed_peak * (1.16 if (p["roster_progression"] and has_new_pub) else (1.12 if p["roster_progression"] else 1.07)),
    )

    year_complete = p["anchor_date"][5:10] == "12-31"
    roster_handle = None
    roster_pub_handle = None
    # Every CNA the CVE Program lists, drawn as a grey ladder of floating bars:
    # each month's bar rises from the 1st-of-month count (previous month-end) to
    # the last-day count, with thin step connectors showing the next month starts
    # where the previous one ended. When member diffs are available, the left
    # green portion of each bar and the n/m label above it show how many of that
    # month's newly onboarded CNAs published a CVE in the anchor year.
    if p["roster_progression"]:
        last = rows[-1]
        listed_idx = [i for i, r in enumerate(rows) if r["listed"] is not None]
        roster_legend = (
            f"Listed CNAs on cve.org (1st \u2192 month-end; current {p['roster_retrieved']} for {last['label']})"
            if last["partial"] and p["roster_retrieved"]
            else "Listed CNAs on cve.org (1st \u2192 month-end)"
        )
        roster_handle = matplotlib.patches.Patch(
            facecolor="#8F9BA8", edgecolor="#D5DDE5", alpha=0.82, linewidth=1.1,
            label=roster_legend,
        )
        if has_new_pub:
            roster_pub_handle = matplotlib.patches.Patch(
                facecolor=C_GREEN, edgecolor="#D5DDE5", alpha=0.78, linewidth=1.1,
                label=f"New CNAs that published in {p['year']} (green fill & n/m above bar)",
            )
        for i in listed_idx:
            r = rows[i]
            y1 = float(r["listed"])
            y0 = float(r["listed_start"]) if r["listed_start"] is not None else y1
            lo, hi = min(y0, y1), max(y0, y1)
            h = hi - lo
            new_n = r.get("new_listed")
            pub_n = r.get("new_listed_published")
            pub_frac = (
                min(1.0, max(0.0, pub_n / new_n))
                if new_n and pub_n is not None
                else 0.0
            )
            if h > 0:
                fill_alpha = 0.35 if r["partial"] else 0.80
                ax.bar(
                    x[i], h, bar_w, bottom=lo,
                    color="#8F9BA8", alpha=fill_alpha, edgecolor="none", zorder=4,
                )
                if pub_frac > 0:
                    ax.bar(
                        x[i] - bar_w / 2, h, bar_w * pub_frac, bottom=lo, align="edge",
                        color=C_GREEN, alpha=0.38 if r["partial"] else 0.78,
                        edgecolor="none", zorder=4.2,
                    )
                ax.bar(
                    x[i], h, bar_w, bottom=lo,
                    facecolor="none",
                    edgecolor="#A4B0BE" if r["partial"] else "#D5DDE5",
                    linewidth=1.3 if r["partial"] else 1.1,
                    linestyle=(0, (3, 2)) if r["partial"] else "-",
                    zorder=4.5,
                )
            else:
                ax.plot(
                    [x[i] - bar_w / 2, x[i] + bar_w / 2], [y1, y1],
                    color="#A4B0BE", linewidth=2.4,
                    linestyle=(0, (3, 2)) if r["partial"] else "-",
                    zorder=4,
                )
        # Step connectors linking month-end of bar a to 1st-of-month of bar b.
        for a, b in zip(listed_idx, listed_idx[1:]):
            if b != a + 1:
                continue
            ya = float(rows[a]["listed"])
            yb_start = rows[b]["listed_start"]
            if yb_start is None:
                continue
            ax.plot(
                [x[a] + bar_w / 2, x[b] - bar_w / 2], [ya, float(yb_start)],
                color="#A4B0BE", linestyle=(0, (3, 2)), linewidth=1.4, alpha=0.75, zorder=3,
            )
        for i in listed_idx:
            r = rows[i]
            y1 = float(r["listed"])
            has_start = r["listed_start"] is not None
            y0 = float(r["listed_start"]) if has_start else y1
            lo, hi = min(y0, y1), max(y0, y1)
            h = hi - lo
            near_red_top = (hi - r["cumulative"]) < 0.06 * y_top
            top_val = int(y1) if y1 >= y0 else int(y0)
            top_color = "#D5DDE5" if y1 >= y0 else "#8C99A8"
            top_size = 13.5 if y1 >= y0 else 11.5
            top_off = 26 if near_red_top else 7
            ax.annotate(
                f"{top_val:,}", xy=(x[i], hi),
                xytext=(0, top_off),
                textcoords="offset points", ha="center", va="bottom",
                fontsize=top_size, fontweight="bold", color=top_color, zorder=6,
            )
            new_n = r.get("new_listed")
            pub_n = r.get("new_listed_published")
            if new_n and pub_n is not None:
                ax.annotate(
                    f"{pub_n}/{new_n}", xy=(x[i], hi),
                    xytext=(0, top_off + 17),
                    textcoords="offset points", ha="center", va="bottom",
                    fontsize=11.5, fontweight="bold",
                    color="#58D68D" if pub_n > 0 else "#7F8C8D", zorder=6,
                )
            if has_start and h > 0 and (lo - r["cumulative"]) >= 0.085 * y_top:
                bot_val = int(y0) if y1 >= y0 else int(y1)
                bot_color = "#8C99A8" if y1 >= y0 else "#D5DDE5"
                bot_size = 11.5 if y1 >= y0 else 13.5
                ax.annotate(
                    f"{bot_val:,}", xy=(x[i], lo),
                    xytext=(0, -7),
                    textcoords="offset points", ha="center", va="top",
                    fontsize=bot_size, fontweight="bold", color=bot_color, zorder=6,
                )
        if p["roster_total"]:
            published_in_year = (
                f"published in {p['year']}" if year_complete
                else f"have published in {p['year']}"
            )
            since_phrase = (
                f"since {p['roster_start_label']} 1"
                if p.get("roster_start_is_first")
                else f"since end of {p['roster_start_label']}"
            )
            if (
                p["roster_start"] is not None
                and p["roster_delta"] is not None
                and p.get("roster_new_total") is not None
                and p.get("roster_removed_total")
            ):
                growth_note = (
                    f"{p['roster_start']:,} \u2192 {p['roster_total']:,} listed "
                    f"({p['roster_delta']:+,} net: +{p['roster_new_total']:,} new, "
                    f"\u2212{p['roster_removed_total']:,} removed)"
                )
            elif p["roster_start"] is not None and p["roster_delta"] is not None:
                growth_note = (
                    f"{p['roster_start']:,} \u2192 {p['roster_total']:,} listed CNAs "
                    f"({p['roster_delta']:+,} {since_phrase})"
                )
            else:
                growth_note = f"{p['roster_total']:,} CNAs listed by cve.org"
            summary_lines = [growth_note]
            if p.get("roster_new_total") and p.get("roster_new_published") is not None:
                summary_lines.append(
                    f"{p['roster_new_published']:,} of {p['roster_new_total']:,} new CNAs "
                    f"({p['roster_new_published_share']:.0f}%) published in {p['year']}"
                )
            summary_lines.append(
                f"{p['total_cnas']:,} of {p['roster_total']:,} ({p['roster_share']:.0f}%) {published_in_year}"
            )
            # Place the summary in the open gap between the grey ladder's bottom
            # labels and the red cumulative line across the rightmost months.
            tail_idx = listed_idx[max(0, len(listed_idx) - 4):]
            tail_lows = [
                min(r["listed"], r["listed_start"])
                if r["listed_start"] is not None else r["listed"]
                for r in (rows[j] for j in tail_idx)
            ]
            gap_top = float(min(tail_lows)) - 0.055 * y_top
            gap_bot = float(max(rows[j]["cumulative"] for j in tail_idx)) + 0.065 * y_top
            gap_y = 0.48 * gap_top + 0.52 * gap_bot
            ax.annotate(
                "\n".join(summary_lines),
                xy=(x[listed_idx[-1]] + bar_w / 2, gap_y), xytext=(0, 0), textcoords="offset points",
                ha="right", va="center", fontsize=13.0, fontweight="bold", color="#A4B0BE",
                linespacing=1.42, zorder=6,
            )
    elif p["roster_total"]:
        ax.axhline(p["roster_total"], color="#A4B0BE", linestyle=(0, (7, 5)), linewidth=2.0, zorder=4)
        ax.annotate(
            f"{p['roster_total']:,} CNAs listed by cve.org, retrieved {p['roster_retrieved']}\n"
            f"{p['total_cnas']:,} of them ({p['roster_share']:.0f}%) have published in {p['year']}",
            xy=(len(rows) - 0.4, p["roster_total"]), xytext=(0, -10), textcoords="offset points",
            ha="right", va="top", fontsize=13.5, fontweight="bold", color="#A4B0BE",
            linespacing=1.4, zorder=6,
        )
    for i, r in enumerate(rows):
        ax.annotate(
            f"{r['active']:,}", xy=(x[i], r["active"]), xytext=(0, 7),
            textcoords="offset points", ha="center", va="bottom",
            fontsize=15, fontweight="bold", color="#FFFFFF",
        )
        # The new arrivals inside their own segment, where it is tall enough.
        if r["new"] >= 12:
            ax.annotate(
                f"+{r['new']}", xy=(x[i], r["returning"] + r["new"] / 2.0),
                xytext=(0, 0), textcoords="offset points", ha="center", va="center",
                fontsize=12, fontweight="bold",
                color=C_GREEN if r["partial"] else "#1E1E1E",
            )
        # January's running total sits exactly on its own bar (nobody has been
        # seen before), so that one label is lifted clear of the bar's.
        clear = (r["cumulative"] - r["active"]) < 0.06 * y_top
        ax.annotate(
            f"{r['cumulative']:,}", xy=(x[i], r["cumulative"]), xytext=(0, 32 if clear else 13),
            textcoords="offset points", ha="center", va="bottom",
            fontsize=14.5, fontweight="bold", color=C_RED, zorder=6,
        )

    labels = [
        f"{r['label']}\n(1–{int(p['anchor_date'][8:10])})" if r["partial"] else r["label"]
        for r in rows
    ]
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=16, fontweight="bold", color="#E0E0E0")
    ax.tick_params(colors="#CCCCCC", labelsize=14, pad=8)
    ax.get_yaxis().set_major_formatter(plt.FuncFormatter(lambda val, pos: f"{int(val):,}"))
    for label in ax.get_yticklabels():
        label.set_fontweight("bold")
    ax.set_ylabel("Number of CNAs", fontsize=17, fontweight="bold", color="#FFFFFF", labelpad=12)
    ax.set_ylim(0, y_top)
    ax.set_xlim(-0.7, len(rows) - 0.3)

    published_phrase = "published this year" if year_complete else "have published so far this year"
    distinct_phrase = "distinct CNAs this year" if year_complete else "distinct CNAs so far this year"
    headline = (
        f"{p['total_cnas']:,} of the {p['roster_total']:,} listed CNAs {published_phrase}  ·  "
        f"{p['busiest']['active']:,} active in the busiest month"
        if p["roster_total"] else
        f"{p['total_cnas']:,} {distinct_phrase}  ·  "
        f"{p['busiest']['active']:,} active in the busiest month"
    )
    ax.set_title(
        f"Active CNAs Month by Month ({p['year']})\n{headline}",
        fontsize=21, fontweight="bold", color="#FFFFFF", pad=20,
    )
    ax.grid(True, axis="y", color="#444444", linestyle="--", alpha=0.6, linewidth=0.9)
    ax.set_axisbelow(True)
    for spine in ["top", "right"]:
        ax.spines[spine].set_visible(False)
    for spine in ["left", "bottom"]:
        ax.spines[spine].set_color("#555555")

    if roster_handle is not None:
        handles = [red_handle, roster_handle]
        if roster_pub_handle is not None:
            handles.append(roster_pub_handle)
        handles.extend([bars_returning, bars_new])
        legend_labels = [h.get_label() for h in handles]
    else:
        handles, legend_labels = ax.get_legend_handles_labels()
    if len(handles) >= 5:
        fig.legend(
            handles, legend_labels, loc="lower center", bbox_to_anchor=(0.10, 0.028, 0.86, 0.095),
            mode="expand", ncol=2, facecolor="#262626", edgecolor="#444444", fontsize=13.0,
            handletextpad=0.6, borderpad=0.5, framealpha=0.95,
        )
        bottom_pad = 0.172
    elif len(handles) >= 4:
        fig.legend(
            handles, legend_labels, loc="lower center", bbox_to_anchor=(0.10, 0.030, 0.86, 0.068),
            mode="expand", ncol=2, facecolor="#262626", edgecolor="#444444", fontsize=13.5,
            handletextpad=0.6, borderpad=0.5, framealpha=0.95,
        )
        bottom_pad = 0.145
    else:
        fig.legend(
            handles, legend_labels, loc="lower center", bbox_to_anchor=(0.10, 0.034, 0.86, 0.04),
            mode="expand", ncol=3, facecolor="#262626", edgecolor="#444444", fontsize=14,
            handletextpad=0.6, borderpad=0.5, framealpha=0.95,
        )
        bottom_pad = 0.135
    plt.figtext(
        0.5, 0.008,
        f"{_stamp()} | Data Sources: Vulners CVE Archive, cve.org partner list",
        ha="center", fontsize=12, color="#747D8C", style="italic", fontweight="bold",
    )
    plt.tight_layout(rect=[0.01, bottom_pad - 0.035, 0.99, 0.985])
    fig.subplots_adjust(bottom=bottom_pad)
    _add_logo(fig)
    plt.savefig(output_filename, dpi=200, bbox_inches="tight", facecolor=fig.get_facecolor(), edgecolor="none")
    plt.close()
    saved_files_log.append(f"Saved active-CNA chart to {os.path.abspath(output_filename)}")


def _prep_daily_by_month(daily_counts, anchor_date, anchor_month_complete=False):
    """Everything ``plot_daily_by_month`` draws, before any layout; ``None`` when
    there is nothing to draw. Shared with the slide renderer.

    One panel per month of the anchor year up to the anchor month, each holding
    that month's CVEs published per calendar day (``daily_counts``, the same
    records the monthly charts count). Days after the anchor are not data yet
    and are flagged ``future``, never drawn as zeros. The headline compares
    medians of whole months only, like every other part-month figure here.
    """
    year = anchor_date[:4]
    anchor = date.fromisoformat(anchor_date[:10])
    counts = daily_counts.get(year, {})
    panels = []
    for mo in range(1, anchor.month + 1):
        first = date(int(year), mo, 1)
        n_days = ((first.replace(day=28) + timedelta(days=4)).replace(day=1) - first).days
        days = []
        for d in range(1, n_days + 1):
            cur = first.replace(day=d)
            days.append({
                "day": d,
                "date": cur,
                "count": counts.get(cur.strftime("%m-%d"), 0),
                "weekend": cur.weekday() >= 5,
                "future": cur > anchor,
            })
        seen = [x for x in days if not x["future"]]
        values = [x["count"] for x in seen]
        peak = max(seen, key=lambda x: x["count"])
        panels.append({
            "month": f"{mo:02d}",
            "label": first.strftime("%B"),
            "short": first.strftime("%b"),
            "days": days,
            "total": sum(values),
            "median": float(np.median(values)),
            "weekday_median": float(np.median([x["count"] for x in seen if not x["weekend"]] or [0])),
            "weekend_median": float(np.median([x["count"] for x in seen if x["weekend"]] or [0])),
            "peak": peak,
            "partial": mo == anchor.month and not anchor_month_complete,
            "days_seen": len(seen),
        })
    if not any(p["total"] for p in panels):
        return None
    whole = [p for p in panels if not p["partial"]] or panels
    busiest = max((x for p in panels for x in p["days"] if not x["future"]), key=lambda x: x["count"])
    return {
        "year": year,
        "panels": panels,
        "first_whole": whole[0],
        "last_whole": whole[-1],
        "busiest": busiest,
        "y_max": max(busiest["count"], 1),
        "anchor_date": anchor_date,
    }


def _write_daily_by_month_csv(daily_counts, anchor_date, anchor_month_complete=False,
                              output_filename="cve_monthly_stats_comparison_daily_by_month.csv"):
    """Local-only CSV companion of the per-day chart: one row per elapsed day."""
    p = _prep_daily_by_month(daily_counts, anchor_date, anchor_month_complete)
    if p is None:
        return
    with open(output_filename, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["date", "weekday", "cves"])
        for panel in p["panels"]:
            for x in panel["days"]:
                if not x["future"]:
                    writer.writerow([x["date"].isoformat(), x["date"].strftime("%a"), x["count"]])
    saved_files_log.append(f"Saved per-day CSV to {os.path.abspath(output_filename)}")


def plot_daily_by_month(daily_counts, anchor_date, anchor_month_complete=False,
                        output_filename="cve_monthly_stats_comparison_daily_by_month.png"):
    """CVEs published per day, one small panel per month of the anchor year.

    Every panel shares one y axis, so a bar is the same height for the same
    count in any month and the year's climb reads straight across the grid.
    Weekends are drawn in gray (they are the quiet days, and without telling
    them apart the dips look like noise); the dashed line is the month's
    median day and the tallest bar carries its count. Days of the running month
    that have not happened yet are left empty under a faint band.
    """
    p = _prep_daily_by_month(daily_counts, anchor_date, anchor_month_complete)
    if p is None:
        return
    panels = p["panels"]
    n = len(panels)
    ncols = n if n <= 4 else -(-n // 2)
    nrows = -(-n // ncols)

    # 50% taller than the original (4.6 * nrows + 2.6), capped so the
    # tight-cropped PNG never exceeds square (height <= width).
    fig_w = max(13, ncols * 3.6 + 1.5)
    fig_h = min((4.6 * nrows + 2.6) * 1.5, fig_w - 0.4)

    plt.style.use("dark_background")
    fig, axes = plt.subplots(
        nrows, ncols, figsize=(fig_w, fig_h),
        sharey=True, squeeze=False, facecolor="#1E1E1E",
    )
    y_top = p["y_max"] * 1.16

    for i, ax in enumerate(axes.flat):
        if i >= n:
            ax.set_visible(False)
            continue
        panel = panels[i]
        ax.set_facecolor("#1E1E1E")
        days = [x for x in panel["days"] if not x["future"]]
        ax.bar(
            [x["day"] for x in days], [x["count"] for x in days], 0.78,
            color=[C_RED if x is p["busiest"] else C_GRAY if x["weekend"] else C_BLUE for x in days],
            zorder=3,
        )
        future = [x["day"] for x in panel["days"] if x["future"]]
        if future:
            ax.axvspan(future[0] - 0.5, future[-1] + 0.5, color="#FFFFFF", alpha=0.05, zorder=1)
            ax.text(
                (future[0] + future[-1]) / 2.0, y_top * 0.5, "not yet",
                ha="center", va="center", fontsize=12, color="#747D8C", style="italic",
                rotation=90 if len(future) < 6 else 0,
            )
        ax.plot(
            [0.5, days[-1]["day"] + 0.5], [panel["median"]] * 2, color=C_YELLOW,
            linewidth=2.0, linestyle=(0, (5, 3)), zorder=4,
        )
        t = ax.annotate(
            f"{panel['median']:,.0f}", xy=(days[-1]["day"] + 0.5, panel["median"]), xytext=(4, 0),
            textcoords="offset points", ha="left", va="center", fontsize=12,
            fontweight="bold", color=C_YELLOW, zorder=6,
        )
        t.set_path_effects([path_effects.Stroke(linewidth=3, foreground="#1E1E1E"), path_effects.Normal()])
        pk = panel["peak"]
        t = ax.annotate(
            f"{pk['count']:,}", xy=(pk["day"], pk["count"]), xytext=(0, 5),
            textcoords="offset points", ha="center", va="bottom", fontsize=12.5,
            fontweight="bold", color=C_RED if pk is p["busiest"] else "#FFFFFF", zorder=6,
        )
        t.set_path_effects([path_effects.Stroke(linewidth=3, foreground="#1E1E1E"), path_effects.Normal()])

        span = f" (1–{panel['days_seen']})" if panel["partial"] else ""
        ax.set_title(
            f"{panel['label']}{span}\n{panel['total']:,} CVEs",
            fontsize=15, fontweight="bold", color="#FFFFFF", pad=10, linespacing=1.35,
        )
        ax.set_xlim(0.3, 31.7)
        ax.set_ylim(0, y_top)
        ax.set_xticks([1, 8, 15, 22, 29])
        ax.tick_params(colors="#CCCCCC", labelsize=12, length=0, pad=6)
        ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, pos: f"{int(v):,}"))
        for label in ax.get_xticklabels() + ax.get_yticklabels():
            label.set_fontweight("bold")
        ax.grid(True, axis="y", color="#444444", linestyle="--", alpha=0.6, linewidth=0.9)
        ax.set_axisbelow(True)
        for spine in ["top", "right"]:
            ax.spines[spine].set_visible(False)
        for spine in ["left", "bottom"]:
            ax.spines[spine].set_color("#555555")
        if i % ncols == 0:
            ax.set_ylabel("CVEs per day", fontsize=15, fontweight="bold", color="#FFFFFF", labelpad=10)
        if i // ncols == nrows - 1 or i + ncols >= n:
            ax.set_xlabel("Day of month", fontsize=13, color="#A4B0BE", labelpad=6)

    a, b, busiest = p["first_whole"], p["last_whole"], p["busiest"]
    if a is b:
        headline = f"Median day: {a['median']:,.0f} CVEs in {a['label']}"
    else:
        ratio = b["median"] / a["median"] if a["median"] else 0
        headline = (
            f"Median day: {a['median']:,.0f} CVEs in {a['label']}, {b['median']:,.0f} in {b['label']}"
            + (f" ({ratio:.1f}×)" if ratio else "")
        )
    busiest_lbl = "busiest day" if p["anchor_date"][5:10] == "12-31" else "busiest day so far"
    headline += f"  ·  {busiest_lbl}: {busiest['date'].strftime('%b')} {busiest['date'].day}, {busiest['count']:,} CVEs"
    fig.suptitle(
        f"CVEs Published per Day, Month by Month ({p['year']})\n{headline}",
        fontsize=21, fontweight="bold", color="#FFFFFF", y=1.0 - 0.06 / fig_h,
    )

    from matplotlib.lines import Line2D
    from matplotlib.patches import Patch
    handles = [
        Patch(color=C_BLUE, label="Weekday"),
        Patch(color=C_GRAY, label="Saturday / Sunday"),
        Line2D([], [], color=C_YELLOW, linewidth=2.0, linestyle=(0, (5, 3)), label="Median day of the month"),
        Patch(color=C_RED, label="Busiest day of the year (count in red)"),
    ]
    fig.legend(
        handles=handles, loc="lower center", bbox_to_anchor=(0.10, 0.42 / fig_h, 0.80, 0.58 / fig_h),
        mode="expand", ncol=4, facecolor="#262626", edgecolor="#444444", fontsize=14,
        handletextpad=0.6, borderpad=0.5, framealpha=0.95,
    )
    plt.figtext(
        0.5, 0.10 / fig_h, f"{_stamp()} | Data Source: Vulners CVE Archive",
        ha="center", fontsize=12, color="#747D8C", style="italic", fontweight="bold",
    )
    plt.tight_layout(rect=[0.01, 1.18 / fig_h, 0.99, 1.0 - 0.72 / fig_h], h_pad=2.5, w_pad=1.2)
    _add_logo(fig)
    plt.savefig(output_filename, dpi=200, bbox_inches="tight", facecolor=fig.get_facecolor(), edgecolor="none")
    plt.close()
    saved_files_log.append(f"Saved per-day chart to {os.path.abspath(output_filename)}")


def _exploitation_corridor_text(d, unit="KEV additions", name_outliers=True):
    """``(title clause, band label)`` for the exploitation corridor. The band is
    the complete months' range through ``EXPLOIT_CORRIDOR_THROUGH``; complete
    months after it that leave the band are named as outliers, and a running
    month that has already left it is said too. ``unit`` names the series in
    the band label; ``name_outliers=False`` only counts them (the slide title
    has no room, and each one is labelled at its own point anyway)."""
    (k_lo, k_hi), part, out = d["band"], d["partial"], d["outliers"]
    named = [f"{mo.strftime('%b %Y')} ({v})" for mo, _, v in out]
    if part and not k_lo <= part["kev"] <= k_hi:
        named.append(f"{part['month'].strftime('%b')} so far ({part['kev']} in {part['through'].day} days)")
    if named:
        n = len(named)
        count = {1: "one outlier", 2: "two outliers", 3: "three outliers"}.get(n, f"{n} outliers")
        clause = f"{k_lo}–{k_hi} a month, {count} so far" + (f": {', '.join(named)}" if name_outliers else "")
    else:
        clause = f"never outside {k_lo}–{k_hi} a month"
    if d["band_last_lbl"] != d["last_lbl"]:
        band = f"{d['first_lbl']} – {d['band_last_lbl']}: {k_lo}–{k_hi} {unit} a month"
    else:
        band = f"every month since {d['first_lbl']}: {k_lo}–{k_hi} {unit}"
    return clause, band


def _exploitation_outlier_notes(ax, d, x, fontsize, color, stroke):
    """Label each complete month outside the corridor at its own marker."""
    lo, hi = d["band"]
    for mo, k, v in d["outliers"]:
        i = d["keys"].index(k)
        above = v > hi
        t = ax.annotate(f"{mo.strftime('%b %Y')}: {v}\noutside the band", xy=(x[i], v),
                        xytext=(-10, 2 if above else -2), textcoords="offset points",
                        ha="right", va="bottom" if above else "top", fontsize=fontsize,
                        fontweight="bold", color=color, linespacing=1.2, zorder=6)
        stroke(t)


def plot_exploitation_vs_volume(stats, anchor_date, anchor_month_complete=False,
                                output_filename="cve_monthly_stats_comparison_exploitation_vs_volume.png"):
    """The web version of the exploitation-vs-volume slide: CVE publications per
    month on the left axis, CISA KEV additions on the right with their whole
    min–max range shaded as a corridor. The right axis is scaled so the two
    series meet in the first month; a running anchor month is a dashed tail kept
    out of every quoted figure. Nothing drawn when the KEV catalog is missing."""
    d = _prep_exploitation(stats, anchor_date, anchor_month_complete)
    if d is None:
        return
    x, pubs, kev = d["x"], d["pubs"], d["kev"]
    k_lo, k_hi = d["band"]
    k_avg = sum(kev) / len(kev)
    ratio_p = pubs[-1] / pubs[0] if pubs[0] else float("nan")
    ratio_k = kev[-1] / kev[0] if kev[0] else float("nan")
    part = d["partial"]
    title_clause, band_lbl = _exploitation_corridor_text(d)

    plt.style.use("dark_background")
    fig, ax = plt.subplots(figsize=(16, 9), facecolor="#1E1E1E")
    ax.set_facecolor("#1E1E1E")
    ax2 = ax.twinx()
    ax2.set_facecolor("none")

    p_top = max(pubs + ([part["pub"]] if part else [])) * 1.12
    ax.set_ylim(0, p_top)
    # Same height = same multiple of the first month, on either axis.
    ax2.set_ylim(0, p_top * kev[0] / pubs[0] if pubs[0] and kev[0] else max(kev) * 1.12)

    ax2.axhspan(k_lo, k_hi, color=C_YELLOW, alpha=0.12, zorder=1)
    for y in (k_lo, k_hi):
        ax2.axhline(y, color=C_YELLOW, linestyle=(0, (6, 4)), linewidth=1.2, alpha=0.6, zorder=1.5)
    t = ax2.text(
        x[-1], k_lo + 0.04 * (k_hi - k_lo),
        band_lbl,
        ha="right", va="bottom", fontsize=14, fontweight="bold", color=C_YELLOW, style="italic", zorder=5,
    )
    t.set_path_effects([path_effects.withStroke(linewidth=3, foreground="#1E1E1E")])

    ax.plot(x, pubs, color=C_RED, linewidth=3.4, marker="o", markersize=6, zorder=4,
            label=f"CVE publications per month (left axis): {pubs[0]:,} → {pubs[-1]:,}")
    ax2.plot(x, kev, color=C_YELLOW, linewidth=2.6, marker="o", markersize=6, zorder=4,
             label=f"CISA KEV additions per month (right axis): {kev[0]} → {kev[-1]}, average {k_avg:.0f}")
    _exploitation_outlier_notes(
        ax2, d, x, 13, C_YELLOW,
        lambda t: t.set_path_effects([path_effects.withStroke(linewidth=3, foreground="#1E1E1E")]),
    )

    if part:
        dash = (0, (4, 3))
        ax.plot([x[-1], part["x"]], [pubs[-1], part["pub"]], color=C_RED, linewidth=3.4,
                linestyle=dash, marker="o", markersize=8, markevery=[1], markerfacecolor="#1E1E1E",
                markeredgewidth=2, zorder=4)
        ax2.plot([x[-1], part["x"]], [kev[-1], part["kev"]], color=C_YELLOW, linewidth=2.6,
                 linestyle=dash, marker="o", markersize=8, markevery=[1], markerfacecolor="#1E1E1E",
                 markeredgewidth=2, zorder=4)
        t = ax2.annotate(
            f"{part['lbl']} (incomplete)\n{part['pub']:,} CVEs · {part['kev']} KEV",
            xy=(part["x"], k_lo), xytext=(4, -8), textcoords="offset points",
            ha="right", va="top", fontsize=13, color="#CCCCCC", style="italic", linespacing=1.3, zorder=5,
        )
        t.set_path_effects([path_effects.withStroke(linewidth=3, foreground="#1E1E1E")])
        pm = part["month"]
        x_end = (datetime(pm.year, pm.month, 1) + timedelta(days=32)).replace(day=1) - timedelta(days=1)
    else:
        x_end = datetime(d["last"].year, d["last"].month, 1) + timedelta(days=31)
    ax.set_xlim(datetime(d["months"][0].year, d["months"][0].month, 1), x_end)
    ax.xaxis.set_major_locator(mdates.MonthLocator(bymonth=(1, 4, 7, 10), bymonthday=15))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %Y"))

    ax.tick_params(colors="#CCCCCC", labelsize=14, pad=8)
    ax2.tick_params(axis="y", colors=C_YELLOW, labelsize=14, pad=8)
    ax.get_yaxis().set_major_formatter(plt.FuncFormatter(lambda val, pos: f"{int(val):,}"))
    for label in ax.get_xticklabels() + ax.get_yticklabels() + ax2.get_yticklabels():
        label.set_fontweight("bold")
    ax.set_ylabel("CVE publications per month", fontsize=17, fontweight="bold", color="#FFFFFF", labelpad=12)
    ax2.set_ylabel("CISA KEV additions per month", fontsize=17, fontweight="bold", color=C_YELLOW, labelpad=12)

    ax.set_title(
        f"CVE Publications vs CISA KEV Additions ({d['first_lbl']} – {d['last_lbl']})\n"
        f"Publications ×{ratio_p:.1f}  ·  KEV additions ×{ratio_k:.1f}, {title_clause}",
        fontsize=21, fontweight="bold", color="#FFFFFF", pad=20,
    )
    ax.grid(True, axis="y", color="#444444", linestyle="--", alpha=0.6, linewidth=0.9)
    ax.set_axisbelow(True)
    for a in (ax, ax2):
        for spine in ["top", "left", "right", "bottom"]:
            a.spines[spine].set_visible(False)
    ax.spines["left"].set_visible(True)
    ax.spines["bottom"].set_visible(True)
    ax.spines["left"].set_color("#555555")
    ax.spines["bottom"].set_color("#555555")
    ax2.spines["right"].set_visible(True)
    ax2.spines["right"].set_color(C_YELLOW)

    handles = ax.get_legend_handles_labels()[0] + ax2.get_legend_handles_labels()[0]
    labels = ax.get_legend_handles_labels()[1] + ax2.get_legend_handles_labels()[1]
    fig.legend(
        handles, labels, loc="lower center", bbox_to_anchor=(0.08, 0.045, 0.84, 0.05),
        mode="expand", ncol=2, facecolor="#262626", edgecolor="#444444", fontsize=14,
        handletextpad=0.6, borderpad=0.5, framealpha=0.95,
    )
    released = f" (catalog released {d['kev_released']})" if d.get("kev_released") else ""
    plt.figtext(
        0.5, 0.008,
        f"{_stamp()} | Data Sources: Vulners CVE Archive, CISA KEV catalog{released}",
        ha="center", fontsize=12, color="#747D8C", style="italic", fontweight="bold",
    )
    plt.tight_layout(rect=[0.01, 0.13, 0.99, 0.98])
    fig.subplots_adjust(bottom=0.19)
    _add_logo(fig)
    plt.savefig(output_filename, dpi=200, bbox_inches="tight", facecolor=fig.get_facecolor(), edgecolor="none")
    plt.close()
    saved_files_log.append(f"Saved exploitation-vs-volume chart to {os.path.abspath(output_filename)}")


# Top sources (by overall reach, or by the last month's reach when the pooled
# tail outweighs every one of them) shown as rows in the candidate heatmap; the
# long tail is aggregated into an "other sources" row so nothing is dropped.
_CAND_TOP_SOURCES = 15


def _prep_candidate_track(candidate_stats, anchor_date=None, anchor_month_complete=False):
    """Everything ``plot_candidate_track`` draws, before any layout; ``None``
    when there is nothing to draw. Shared with the slide renderer
    (``monthly_slides``)."""
    months = sorted(candidate_stats.keys())
    if not months:
        return None

    partial_month = None
    partial_day = None
    if anchor_date and not anchor_month_complete and months[-1] == anchor_date[:7]:
        partial_month = months[-1]
        partial_day = int(anchor_date[8:10])

    totals = {m: candidate_stats[m]["active"] + candidate_stats[m]["rejected"] for m in months}
    grand_total = sum(totals.values())
    overall = collections.Counter()
    for m in months:
        overall.update(candidate_stats[m]["ref_types"])

    def tail_per_month(top_set):
        # Distinct CVEs touched by at least one source outside the top rows --
        # not the sum of the tail sources' cells, which counts a CVE once per
        # tail source and can exceed the month's total.
        return {
            m: sum(n for srcs, n in candidate_stats[m]["source_sets"].items() if srcs - top_set)
            for m in months
        }

    top_sources = [s for s, _ in overall.most_common(_CAND_TOP_SOURCES)]
    other_per_month = tail_per_month(set(top_sources))
    # When the pooled tail outweighs every source shown by yearly total, the
    # yearly ranking is hiding where the backlog comes from now: rank the rows
    # by the last complete month's cells instead (yearly total breaks ties).
    ranked_by = "year"
    ranked_month = None
    if top_sources and sum(other_per_month.values()) > max(overall[s] for s in top_sources):
        rank_m = months[-2] if (partial_month and len(months) >= 2) else months[-1]
        last = candidate_stats[rank_m]["ref_types"]
        top_sources = sorted(overall, key=lambda s: (-last.get(s, 0), -overall[s], s))[:_CAND_TOP_SOURCES]
        other_per_month = tail_per_month(set(top_sources))
        ranked_by = "last_month"
        ranked_month = rank_m
    rows = list(top_sources)
    if any(other_per_month.values()):
        rows.append("other sources")

    def cell(source, m):
        return other_per_month[m] if source == "other sources" else candidate_stats[m]["ref_types"].get(source, 0)

    mat = np.array([[cell(s, m) for m in months] for s in rows], dtype=float)
    # Anchor the colour scale to individual top sources (not the aggregated
    # "other" row) so one big residual doesn't wash everything else out.
    vmax = max(1.0, mat[:len(top_sources)].max() if top_sources else mat.max())

    return {
        "months": months,
        "totals": totals,
        "grand_total": grand_total,
        "top_sources": top_sources,
        "rows": rows,
        "mat": mat,
        "vmax": vmax,
        "year": months[0][:4],
        "ranked_by": ranked_by,
        "ranked_month": ranked_month,
        "partial_month": partial_month,
        "partial_day": partial_day,
    }


def plot_candidate_track(candidate_stats, output_filename="cve_monthly_stats_comparison_candidate_track.png",
                         anchor_date=None, anchor_month_complete=False):
    """Heatmap of the hidden reserved/candidate CVE backlog. Rows are the top
    sources feeding it (ranked by how many reserved CVEs each touches overall),
    columns are months, and each cell is the reserved CVEs that source touches
    that month. A new source shows up as a row that stays dark until it lights up.
    Scales to any number of months (each month is one more column)."""
    p = _prep_candidate_track(candidate_stats, anchor_date=anchor_date,
                              anchor_month_complete=anchor_month_complete)
    if p is None:
        return
    months = p["months"]
    totals = p["totals"]
    grand_total = p["grand_total"]
    rows = p["rows"]
    mat = p["mat"]
    vmax = p["vmax"]

    plt.style.use("dark_background")
    fig, ax = plt.subplots(
        figsize=(max(13, len(months) * 1.35 + 3.5), len(rows) * 0.52 + 3.2),
        facecolor="#1E1E1E",
    )
    ax.set_facecolor("#1E1E1E")
    ax.imshow(mat, aspect="auto", cmap="inferno", vmin=0, vmax=vmax)

    mlabels = [
        (f"{datetime.strptime(m, '%Y-%m').strftime('%b')} 1–{p['partial_day']}\n{totals[m]:,} CVEs"
         if m == p["partial_month"]
         else f"{datetime.strptime(m, '%Y-%m').strftime('%b')}\n{totals[m]:,} CVEs")
        for m in months
    ]
    ax.set_xticks(range(len(months)))
    ax.set_xticklabels(mlabels, fontsize=14, fontweight="bold", color="#FFFFFF")
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels(rows, fontsize=12, fontweight="bold", color="#FFFFFF")
    # Months and monthly totals across the top of the chart.
    ax.xaxis.set_ticks_position("top")
    ax.tick_params(axis="x", labeltop=True, labelbottom=False, length=0)
    ax.tick_params(axis="y", length=0)

    for i in range(len(rows)):
        for j in range(len(months)):
            v = int(mat[i, j])
            if v > 0:
                ax.text(
                    j, i, f"{v}", ha="center", va="center", fontsize=14, fontweight="bold",
                    color="#111111" if mat[i, j] > vmax * 0.5 else "#EAEAEA",
                )

    year = p["year"]
    rank_m = p["ranked_month"] or months[-1]
    ax.set_title(
        f"Hidden Volume: Who Feeds the Reserved (Candidate) Backlog  ·  {grand_total:,} CVEs in {year}\n"
        "cell = reserved CVEs each source touches that month"
        + (f"  ·  rows ranked by {datetime.strptime(rank_m, '%Y-%m').strftime('%b')}"
           if p["ranked_by"] == "last_month" else ""),
        color="#FFFFFF", fontsize=18, fontweight="bold", pad=64,
    )
    for s in ("top", "right", "left", "bottom"):
        ax.spines[s].set_visible(False)
    ax.set_xticks(np.arange(-0.5, len(months), 1), minor=True)
    ax.set_yticks(np.arange(-0.5, len(rows), 1), minor=True)
    ax.grid(which="minor", color="#1E1E1E", linewidth=3)
    ax.tick_params(which="minor", length=0)

    plt.figtext(
        0.5, 0.02,
        f"{_stamp()} | Data Source: Vulners CVE Archive",
        ha="center", fontsize=12, color="#747D8C", style="italic", fontweight="bold",
    )
    plt.tight_layout(rect=[0, 0.07, 1, 1])
    _add_logo(fig)
    plt.savefig(output_filename, dpi=200, bbox_inches="tight", facecolor=fig.get_facecolor(), edgecolor="none")
    plt.close()
    saved_files_log.append(f"Saved candidate track chart to {os.path.abspath(output_filename)}")


def generate(archive_path, out_dir):
    """Run the monthly analysis and build its charts + report.

    Reads the already-downloaded ``archive_path`` (never downloads), writes the
    six chart PNGs into ``out_dir``, captures the aligned-table report to a
    string, and returns a :class:`DashboardResult`. No CSV/TXT/Sankey-text files
    and no data acquisition happen here — those are the orchestrator's job.
    """
    archive_path = os.path.abspath(archive_path)
    os.makedirs(out_dir, exist_ok=True)

    # Fetch the small CNA roster (~700 KB) and closed-month roster history
    # concurrently while scanning the multi-GB archive so their network
    # latency is hidden behind the scan.
    def _warm_cna_feeds():
        download_cna_list()
        ref = date.fromisoformat(CUT_OFF_DATE[:10]) if CUT_OFF_DATE else date.today()
        closed = [f"{ref.year:04d}-{mo:02d}" for mo in range(1, ref.month)]
        if CUT_OFF_DATE and ref.day == calendar.monthrange(ref.year, ref.month)[1]:
            closed.append(f"{ref.year:04d}-{ref.month:02d}")
        yms = [_prev_year_month(ref.year, 1)] + closed
        cna_roster_history_ym(yms)

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as bg_ex:
        cna_fut = bg_ex.submit(_warm_cna_feeds)
        try:
            results = count_monthly_cves(archive_path, cut_off_date=CUT_OFF_DATE)
        finally:
            try:
                cna_fut.result()
            except Exception:  # noqa: BLE001 - download_cna_list/cna_roster_history handle their own errors
                pass
    if not results:
        return None

    report_buf = io.StringIO()
    prev_cwd = os.getcwd()
    os.chdir(out_dir)  # charts use relative filenames -> land in out_dir
    try:
        _run_monthly(results, report_buf)
    finally:
        os.chdir(prev_cwd)

    captions = dict(CHART_CAPTIONS)
    if results.get("anchor_month_complete"):
        captions["cve_monthly_stats_comparison_incomplete_month.png"] = COMPLETE_MONTH_CAPTION

    charts = [
        {
            "file": os.path.join(out_dir, name),
            "caption": captions.get(name, ""),
            "anchor": CHART_LINKS.get(name, ("", ""))[0],
            "label": CHART_LINKS.get(name, ("", ""))[1],
            "group": CHART_GROUPS.get(name, ""),
        }
        for name in CHART_FILES
        if os.path.exists(os.path.join(out_dir, name))
    ]
    return DashboardResult(
        slug="monthly",
        title="Monthly CVE Statistics by CNA",
        blurb=MONTHLY_BLURB,
        charts=charts,
        report_text=report_buf.getvalue(),
    )


class MonthlyDashboard(Dashboard):
    slug = "monthly"
    title = "Monthly CVE Statistics by CNA"

    def generate(self, archive_path, out_dir):
        return generate(archive_path, out_dir)


def _run_monthly(results, report_buf):
    """The original main() body: builds data, prints tables (captured into
    ``report_buf``), and generates the six charts into the current directory."""
    stats = results["stats"]
    partial_stats = results["partial_stats"]
    current_month_str = results["current_month"]
    current_day = results["current_day"]
    anchor_date = results["anchor_date"]
    anchor_month_complete = results.get("anchor_month_complete", False)
    daily_counts_2025 = results["daily_counts_2025"]
    daily_counts_2026 = results["daily_counts_2026"]
    daily_counts = results["daily_counts"]

    # Month names mapping
    months_map = {
        "01": "January",
        "02": "February",
        "03": "March",
        "04": "April",
        "05": "May",
        "06": "June",
        "07": "July",
        "08": "August",
        "09": "September",
        "10": "October",
        "11": "November",
        "12": "December",
    }

    # Track YTD progress
    ytd_2025 = collections.Counter()
    ytd_2026 = collections.Counter()
    incomplete_month_print_fn = None

    anchor_month_str = anchor_date[5:7]  # e.g. "02" when anchor is Feb 28

    full_month_data = []  # collects (month_str, month_name, data_2025, data_2026)
    # The arguments every chart below is drawn from, kept so the slide renderer
    # can redraw the same pictures from the same inputs (local runs only).
    slide_inputs = {}

    # The anchor month is the running (partial) month only while it still has
    # days left. When the anchor is its last day — a run on the 1st, or the
    # pinned year-end cut-off — it is a finished month like any other, so it
    # counts as fact in the YTD totals, the tables and the projection.
    incomplete_month_str = None if anchor_month_complete else anchor_month_str

    sorted_months = sorted(stats.keys())
    incomplete_sankey_call = None

    for month_str in sorted_months:
        # Nothing after the anchor month is in play: the anchor is the last full
        # day, so on the 1st the new month has no data to show yet.
        if month_str > anchor_month_str:
            continue

        month_name = months_map.get(month_str, month_str)

        if month_str != incomplete_month_str:
            # Full month — collect data and accumulate YTD
            data_2025 = stats[month_str].get("2025", {})
            data_2026 = stats[month_str].get("2026", {})

            for cna, count in data_2025.items():
                ytd_2025[cna] += count
            for cna, count in data_2026.items():
                ytd_2026[cna] += count

            full_month_data.append((month_str, month_name, data_2025, data_2026))
        else:
            # Current (incomplete) month
            data_2025_full = stats[month_str].get("2025", {})
            data_2025_partial = partial_stats[month_str].get("2025", {})
            data_2026_partial = partial_stats[month_str].get("2026", {})

            curr_ytd_2025 = ytd_2025.copy()
            curr_ytd_2026 = ytd_2026.copy()

            for cna, count in data_2025_partial.items():
                curr_ytd_2025[cna] += count
            for cna, count in data_2026_partial.items():
                curr_ytd_2026[cna] += count

            range_label = (
                f"Feb 1-{current_day}"
                if month_str == "02"
                else f"{month_name[:3]} 1-{current_day}"
            )

            prev_month_int = int(month_str) - 1
            if prev_month_int < 1:
                prev_month_str = "12"
                prev_year_str = "2025"
            else:
                prev_month_str = f"{prev_month_int:02d}"
                prev_year_str = "2026"

            # Use partial_stats for MoM: compare same date range (day 1-N) of the previous month
            # If the previous month has fewer days than current_day, partial_stats
            # naturally includes all its records (equivalent to full month on its last day)
            prev_data_2026_partial = partial_stats.get(prev_month_str, {}).get(prev_year_str, {})
            # Calculate the actual "Others" count for the previous month (category-to-category comparison)
            prev_others_count = 0
            prev_month_top_names = set()
            if prev_data_2026_partial:
                prev_data_2025_full = stats.get(prev_month_str, {}).get("2025", {})
                prev_month_cnas = set(prev_data_2025_full.keys()) | set(prev_data_2026_partial.keys())
                prev_month_rows = []
                for cna in prev_month_cnas:
                    prev_month_rows.append({
                        "name": cna,
                        "v25": prev_data_2025_full.get(cna, 0),
                        "v26": prev_data_2026_partial.get(cna, 0)
                    })
                prev_top_25 = sorted(prev_month_rows, key=lambda x: x["v25"], reverse=True)[:TOP_N]
                prev_top_26 = sorted(prev_month_rows, key=lambda x: x["v26"], reverse=True)[:TOP_N]
                prev_month_top_names = set()
                prev_month_top_names |= {r["name"] for r in prev_top_25 if r["v25"] > 0}
                prev_month_top_names |= {r["name"] for r in prev_top_26 if r["v26"] > 0}
                prev_others_count = sum(prev_data_2026_partial.get(cna, 0) for cna in prev_month_cnas if cna not in prev_month_top_names)

            top_names = print_combined_incomplete_month_table(
                f"Combined Stats for {month_name} (Incomplete)",
                data_2025_full,
                data_2025_partial,
                data_2026_partial,
                curr_ytd_2025,
                curr_ytd_2026,
                f"{month_name} '25",
                f"2025 ({range_label})",
                f"2026 ({range_label})",
                anchor_date,
                print_table=False,
                prev_data_2026_full=prev_data_2026_partial,
                prev_others_count=prev_others_count,
            )

            # Generate printing callback to be called later
            incomplete_month_print_fn = make_incomplete_month_printer(
                month_name=month_name,
                data_2025_full=data_2025_full,
                data_2025_partial=data_2025_partial,
                data_2026_partial=data_2026_partial,
                curr_ytd_2025=curr_ytd_2025,
                curr_ytd_2026=curr_ytd_2026,
                range_label=range_label,
                anchor_date=anchor_date,
                prev_data_2026_full=prev_data_2026_partial,
                prev_others_count=prev_others_count,
            )

            # Generate the incomplete-month Sankey chart (PNG). It shows exactly
            # three partial periods: previous month (left), current month (center)
            # and last year's same range (right). Name a CNA only if it is a top-N
            # contributor in one of those THREE DISPLAYED periods. `top_names`
            # already covers the current-month and last-year columns; add the top
            # CNAs of the displayed previous-month column (this year, same range).
            # Do NOT use prev_month_top_names here — it includes the previous
            # month's *full prior-year* leaders, which the chart never shows.
            prev_month_name = months_map.get(prev_month_str, prev_month_str)
            prev_end_day = min(current_day, calendar.monthrange(int(prev_year_str), int(prev_month_str))[1])
            prev_range_label = f"{prev_month_name[:3]} 1-{prev_end_day}"
            prev_shown_top = _top_n_names(prev_data_2026_partial, (data_2026_partial, data_2025_partial))
            sankey_named_cnas = list(set(top_names) | prev_shown_top)
            slide_inputs["incomplete_month"] = dict(
                data_2025_partial=data_2025_partial,
                data_2026_partial=data_2026_partial,
                prev_data_partial=prev_data_2026_partial,
                top_names=sankey_named_cnas,
                range_label=range_label,
                prev_range_label=prev_range_label,
                prev_year_str=prev_year_str,
                anchor_date=anchor_date,
                rank_colors=sankey_rank_color_map(
                    stats, partial_stats, curr_ytd_2026,
                    anchor_month_str, anchor_month_complete,
                ),
            )
            incomplete_sankey_call = (
                "monthly",
                "plot_incomplete_month_sankey",
                (
                    data_2025_partial,
                    data_2026_partial,
                    prev_data_2026_partial,
                    sankey_named_cnas,
                    range_label,
                    prev_range_label,
                    prev_year_str,
                    anchor_date,
                ),
                {
                    "output_filename": "cve_monthly_stats_comparison_incomplete_month.png",
                    "rank_colors": slide_inputs["incomplete_month"]["rank_colors"],
                },
                False,
                "incomplete_month",
            )

    # A finished anchor month still gets the same three-column comparison chart —
    # it is just no longer a slice of anybody's month: every column is a whole
    # month (previous month | this month | the same month a year ago), so nothing
    # has to be cut back to a shared day range.
    if anchor_month_complete and anchor_month_str in stats:
        month_name = months_map.get(anchor_month_str, anchor_month_str)
        anchor_year_str = anchor_date[:4]
        prev_display_year_str = str(int(anchor_year_str) - 1)

        data_2025_full = stats[anchor_month_str].get(prev_display_year_str, {})
        data_2026_full = stats[anchor_month_str].get(anchor_year_str, {})

        prev_month_int = int(anchor_month_str) - 1
        if prev_month_int < 1:
            prev_month_str = "12"
            prev_year_str = prev_display_year_str
        else:
            prev_month_str = f"{prev_month_int:02d}"
            prev_year_str = anchor_year_str
        prev_month_name = months_map.get(prev_month_str, prev_month_str)
        prev_data_full = stats.get(prev_month_str, {}).get(prev_year_str, {})

        # Same top-N union rule as the partial-month path: name a CNA if it leads
        # any of the three columns actually drawn.
        top_names = print_combined_incomplete_month_table(
            f"Combined Stats for {month_name}",
            data_2025_full,
            data_2025_full,
            data_2026_full,
            ytd_2025,
            ytd_2026,
            f"{month_name[:3]} ’25",
            f"{prev_display_year_str} ({month_name})",
            f"{anchor_year_str} ({month_name})",
            anchor_date,
            print_table=False,
            prev_data_2026_full=prev_data_full,
        )
        prev_shown_top = _top_n_names(prev_data_full, (data_2026_full, data_2025_full))
        sankey_named_cnas_full = list(set(top_names) | prev_shown_top)
        slide_inputs["incomplete_month"] = dict(
            data_2025_partial=data_2025_full,
            data_2026_partial=data_2026_full,
            prev_data_partial=prev_data_full,
            top_names=sankey_named_cnas_full,
            range_label=month_name,
            prev_range_label=prev_month_name,
            prev_year_str=prev_year_str,
            anchor_date=anchor_date,
            center_is_complete=True,
            rank_colors=sankey_rank_color_map(
                stats, partial_stats, ytd_2026,
                anchor_month_str, anchor_month_complete,
            ),
        )
        incomplete_sankey_call = (
            "monthly",
            "plot_incomplete_month_sankey",
            (
                data_2025_full,
                data_2026_full,
                prev_data_full,
                sankey_named_cnas_full,
                month_name,
                prev_month_name,
                prev_year_str,
                anchor_date,
            ),
            {
                "output_filename": "cve_monthly_stats_comparison_incomplete_month.png",
                "center_is_complete": True,
                "rank_colors": slide_inputs["incomplete_month"]["rank_colors"],
            },
            False,
            "incomplete_month",
        )

    # Resolve the final cumulative YTD dictionary to use
    target_ytd_2025 = curr_ytd_2025 if "curr_ytd_2025" in locals() else ytd_2025
    target_ytd_2026 = curr_ytd_2026 if "curr_ytd_2026" in locals() else ytd_2026

    # Ensure global YTD top CNAs are strictly the top 15 from 2026 YTD
    ytd_top_cnas = [c for c, _ in collections.Counter(target_ytd_2026).most_common(TOP_N)]

    # Fit the run-rate YoY regression ONCE so both the summary table and the
    # projections chart use the exact same slope, intercept, and current-month rate.
    completed_month_strs = [m[0] for m in full_month_data]
    x_coords = []
    y_coords = []
    for idx, month_str in enumerate(completed_month_strs, 1):
        g25 = sum(stats[month_str]["2025"].values()) if month_str in stats else 0
        g26 = sum(stats[month_str]["2026"].values()) if month_str in stats else 0
        x_coords.append(idx)
        y_coords.append((g26 - g25) / g25 if g25 > 0 else 0.0)

    # If the current month has partial data, compute its YoY factor (upgraded
    # to ``actual + 30d MA * remaining days`` whenever that exceeds the partial
    # YoY projection) and include that point in the trend-line regression so
    # subsequent months' predictions follow it — unless the anchor month has
    # closed, in which case it is already one of the completed months above.
    current_month_yoy_growth = None
    current_month_is_projected = False
    current_month_has_data_for_chart = (
        not anchor_month_complete
        and current_month_str and stats
        and current_month_str in stats
        and "2026" in stats[current_month_str]
        and sum(stats[current_month_str]["2026"].values()) > 0
    )
    if current_month_has_data_for_chart and partial_stats:
        current_month_yoy_growth, current_month_is_projected = _current_month_projection_yoy(
            stats, partial_stats, daily_counts, current_month_str, anchor_date
        )
        if current_month_yoy_growth is not None:
            # Add to regression data points so next months' predictions use it
            x_coords.append(int(current_month_str))
            y_coords.append(current_month_yoy_growth)

    n_reg = len(x_coords)
    slope = 0.0
    intercept = 0.0
    if n_reg >= 2:
        mean_x = sum(x_coords) / n_reg
        mean_y = sum(y_coords) / n_reg
        num = sum((x_coords[i] - mean_x) * (y_coords[i] - mean_y) for i in range(n_reg))
        den = sum((x_coords[i] - mean_x) ** 2 for i in range(n_reg))
        if den != 0:
            slope = num / den
            intercept = mean_y - slope * mean_x
        else:
            intercept = mean_y
    elif n_reg == 1:
        intercept = y_coords[0]

    # Print the tables into the report buffer (this text is what the tables page
    # shows verbatim — the same content the old console report produced).
    with redirect_stdout(report_buf):
        if full_month_data:
            print_all_months_table(
                full_month_data,
                anchor_date,
                stats,
                partial_stats,
                current_month_str,
                incomplete_month_print_fn=incomplete_month_print_fn,
                current_month_is_partial=not anchor_month_complete,
                slope=slope,
                intercept=intercept,
                current_month_yoy_growth=current_month_yoy_growth,
            )

        # Final Summary
        print(f"\n{'=' * 30} FINAL YEAR-TO-DATE SUMMARY {'=' * 30}")
        print_summary_table(
            "Cumulative YTD Stats (Top CNAs from 2025 and 2026 YTD)",
            target_ytd_2025,
            target_ytd_2026,
            ytd_top_cnas,
            anchor_date,
        )

    render_batches = []
    if incomplete_sankey_call is not None:
        render_batches.append([incomplete_sankey_call])

    def _queue_web(fn_name, *args, **kwargs):
        render_batches.append([("monthly", fn_name, args, kwargs, False, fn_name)])

    # Every Chrome release of the year with its CVE count, for the fan-in slide (local only).
    slide_inputs["fanin_chrome"] = dict(chrome_cves=results.get("chrome_cves", []), anchor_date=anchor_date)
    # Every Android security bulletin of the year by CWE (local only).
    slide_inputs["cwe_android"] = dict(android_cves=results.get("android_cves", []), anchor_date=anchor_date)
    # EPSS recency penalty and recall (local only).
    slide_inputs["epss"] = dict(epss_rows=results.get("epss_rows", []), anchor_date=anchor_date)
    # Kernel bug-fix discovery against CVE publishing (local only).
    slide_inputs["kernel_fixes"] = dict(daily_counts_kernel=results.get("daily_counts_kernel", {}), anchor_date=anchor_date)
    # Exploitation signals against publication volume (slides). Its web chart
    # left the page for the trends chart below and is drawn on local runs only.
    slide_inputs["exploitation_vs_volume"] = dict(
        stats=stats, anchor_date=anchor_date, anchor_month_complete=anchor_month_complete,
    )
    if _SLIDES:
        _queue_web("plot_exploitation_vs_volume", stats, anchor_date, anchor_month_complete=anchor_month_complete)
    # The same slide with Vulners' wildExploited flag in place of KEV (local only).
    slide_inputs["exploitation_wild"] = dict(
        stats=stats, anchor_date=anchor_date, anchor_month_complete=anchor_month_complete,
        wild_first_seen=results.get("wild_first_seen", {}), wild_sources=results.get("wild_sources", {}),
    )
    # Publications, CISA KEV and wildExploited with robust growth trends: the
    # page's exploitation chart (#monthly-exploitation), and its slide. The
    # one-start (indexed) variant is local only.
    slide_inputs["exploitation_trends"] = dict(
        stats=stats, anchor_date=anchor_date, anchor_month_complete=anchor_month_complete,
        wild_cve_first_seen=results.get("wild_cve_first_seen", {}),
    )
    _queue_web(
        "plot_exploitation_trends",
        stats, anchor_date, anchor_month_complete=anchor_month_complete,
        wild_cve_first_seen=results.get("wild_cve_first_seen", {}),
    )
    if _SLIDES:
        _queue_web(
            "plot_exploitation_trends_indexed",
            stats, anchor_date, anchor_month_complete=anchor_month_complete,
            wild_cve_first_seen=results.get("wild_cve_first_seen", {}),
        )
        _queue_web(
            "plot_exploitation_trends",
            stats, anchor_date, anchor_month_complete=anchor_month_complete,
            wild_cve_first_seen=results.get("wild_cve_first_seen", {}),
            output_filename="cve_monthly_stats_comparison_exploitation_trends_24m.png",
            months_back=EXPLOIT_TRENDS_MONTHS_SHORT,
        )
        # The same chart with the KEV and exploited CVEs also counted by their
        # own publication month (local only).
        _queue_web(
            "plot_exploitation_trends",
            stats, anchor_date, anchor_month_complete=anchor_month_complete,
            wild_cve_first_seen=results.get("wild_cve_first_seen", {}),
            output_filename="cve_monthly_stats_comparison_exploitation_trends_published.png",
            months_back=EXPLOIT_TRENDS_MONTHS_PUBLISHED,
            cve_published=results.get("exploited_cve_published", {}),
        )
    # The year's KEV additions and newly exploited CVEs, by when they were
    # published: the page chart after the trends (#monthly-exploitation-age).
    _queue_web(
        "plot_exploitation_publication_sankey",
        anchor_date, anchor_month_complete=anchor_month_complete,
        wild_cve_first_seen=results.get("wild_cve_first_seen", {}),
        cve_published=results.get("exploited_cve_published", {}),
        cve_candidate=results.get("exploited_cve_candidate", set()),
    )
    # One CVE's downstream advisories, for the fan-out slide (local only).
    fanout_records = results.get("fanout_records", {})
    slide_inputs["fanout_downstream"] = dict(record=fanout_records.get(FANOUT_CVE))
    slide_inputs["fanout_downstream_extra"] = dict(records=[fanout_records.get(c) for c in FANOUT_EXTRA_CVES])
    # Which affected releases have FIXSTATUS_CVE's fix (hand snapshot, local only).
    slide_inputs["fanout_status"] = dict(record=fanout_records.get(FIXSTATUS_CVE))
    if _WRITE_CSV:
        _write_fanout_csv(fanout_records)

    # Generate custom monthly flow Sankey chart
    slide_inputs["sankey_flow"] = dict(
        stats=stats,
        partial_stats=partial_stats,
        top_names=ytd_top_cnas,
        anchor_date=anchor_date,
        anchor_month_complete=anchor_month_complete,
    )
    _queue_web(
        "plot_custom_sankey_flow",
        stats,
        partial_stats,
        ytd_top_cnas,
        anchor_date,
        anchor_month_complete=anchor_month_complete,
    )
    # The same picture, lanes resorted by the newest month's volume (local only).
    if _SANKEY_MONTH_ORDER:
        _queue_web(
            "plot_custom_sankey_flow",
            stats,
            partial_stats,
            ytd_top_cnas,
            anchor_date,
            anchor_month_complete=anchor_month_complete,
            output_filename="cve_monthly_stats_comparison_sankey_monthly_by_month.png",
            rank_by="anchor_month",
        )

    # How many CNAs were actually active, month by month, and how many distinct
    # ones the year has seen (the headcount behind the Sankey's ribbons).
    slide_inputs["active_cnas"] = dict(
        stats=stats, anchor_date=anchor_date, anchor_month_complete=anchor_month_complete,
    )
    _queue_web("plot_active_cnas", stats, anchor_date, anchor_month_complete=anchor_month_complete)
    if _WRITE_CSV:
        _write_active_cnas_csv(stats, anchor_date, anchor_month_complete=anchor_month_complete)

    # Generate YTD growth chart
    slide_inputs["ytd_growth"] = dict(
        daily_counts_2025=daily_counts_2025,
        daily_counts_2026=daily_counts_2026,
        anchor_date_str=anchor_date,
        daily_counts=daily_counts,
    )
    _queue_web("plot_ytd_growth", daily_counts_2025, daily_counts_2026, anchor_date, daily_counts=daily_counts)

    # CVEs per day, one small panel per month of the anchor year.
    slide_inputs["daily_by_month"] = dict(
        daily_counts=daily_counts, anchor_date=anchor_date, anchor_month_complete=anchor_month_complete,
    )
    _queue_web("plot_daily_by_month", daily_counts, anchor_date, anchor_month_complete=anchor_month_complete)
    if _WRITE_CSV:
        _write_daily_by_month_csv(daily_counts, anchor_date, anchor_month_complete=anchor_month_complete)

    # Generate Yearly Cumulative YoY comparison chart (2022-2025 full year, 2026 YTD)
    slide_inputs["yearly_cumulative"] = dict(daily_counts=daily_counts, anchor_date_str=anchor_date)
    _queue_web("plot_yearly_cumulative", daily_counts, anchor_date)

    # Generate Monthly Projections comparison chart (reuses slope/intercept computed above)
    slide_inputs["projections"] = dict(
        stats=stats,
        completed_month_strs=completed_month_strs,
        slope=slope,
        intercept=intercept,
        partial_stats=partial_stats,
        current_month_str=current_month_str,
        current_month_yoy_growth=current_month_yoy_growth,
        anchor_date=anchor_date,
        current_month_is_projected=current_month_is_projected,
    )
    _queue_web(
        "plot_monthly_projections",
        stats,
        completed_month_strs,
        slope,
        intercept,
        partial_stats=partial_stats,
        current_month_str=current_month_str,
        current_month_yoy_growth=current_month_yoy_growth,
        anchor_date=anchor_date,
        current_month_is_projected=current_month_is_projected,
    )

    # NVD status of what was published: by year, then by week.
    status_yearly = results.get("status_yearly", {})
    status_weekly = results.get("status_weekly", {})
    slide_inputs["status_yearly"] = dict(status_yearly=status_yearly, anchor_date=anchor_date)
    slide_inputs["status_weekly"] = dict(status_weekly=status_weekly, anchor_date=anchor_date)
    status_cna = results.get("status_cna", {})
    unanalyzed_enrichment_cna = results.get("unanalyzed_enrichment_cna", {})
    slide_inputs["status_by_cna"] = dict(status_cna=status_cna, anchor_date=anchor_date)
    slide_inputs["unanalyzed_enrichment_by_cna"] = dict(
        unanalyzed_enrichment_cna=unanalyzed_enrichment_cna, anchor_date=anchor_date,
    )
    _queue_web("plot_status_yearly_bar", status_yearly, anchor_date)
    _queue_web("plot_status_stacked_charts", status_weekly, anchor_date)
    _queue_web("plot_status_by_cna", status_cna, anchor_date)
    _queue_web("plot_unanalyzed_enrichment_by_cna", unanalyzed_enrichment_cna, anchor_date)
    if _WRITE_CSV:
        _write_status_csvs(status_yearly, status_weekly)
        _write_status_by_cna_csv(status_cna)
        _write_unanalyzed_enrichment_by_cna_csv(unanalyzed_enrichment_cna)

    # Hidden volume: reserved/candidate CVEs (last chart on the dashboard).
    slide_inputs["candidate_track"] = dict(
        candidate_stats=results.get("candidate_stats", {}),
        anchor_date=anchor_date,
        anchor_month_complete=anchor_month_complete,
    )
    _queue_web(
        "plot_candidate_track",
        results.get("candidate_stats", {}),
        anchor_date=anchor_date,
        anchor_month_complete=anchor_month_complete,
    )

    # The presentation slides share the same render pool on local runs.
    if _SLIDES:
        from . import monthly_slides
        render_batches.extend(monthly_slides.build_render_batches(slide_inputs))

    # Ensure shared feeds are warm on disk before parallel workers read them.
    download_cisa_kev()
    download_cna_list()
    _warm_active_cna_roster_history(stats, anchor_date, anchor_month_complete)

    n_cpus = os.cpu_count() or 1
    use_mp = (
        n_cpus >= 2
        and len(render_batches) > 2
        and not os.getenv("VULN_STATS_SERIAL")
    )
    if use_mp:
        from . import _render_worker
        worker_state = {
            "out_dir": os.getcwd(),
            "local": _LOCAL,
            "write_csv": _WRITE_CSV,
            "slides": _SLIDES,
            "sankey_month_order": _SANKEY_MONTH_ORDER,
            "data_through": _DATA_THROUGH,
            "cut_off_date": CUT_OFF_DATE,
            "load_slides": _SLIDES,
        }
        max_workers = min(n_cpus, 6 if _SLIDES else 4, len(render_batches))
        mp_ctx = multiprocessing.get_context("spawn")
        with concurrent.futures.ProcessPoolExecutor(
            max_workers=max_workers,
            mp_context=mp_ctx,
            initializer=_render_worker.init_render_worker,
            initargs=(worker_state,),
        ) as ex:
            batch_results = list(ex.map(_render_worker.run_render_batch, render_batches))
        for out_text, new_logs, fatal_tb in batch_results:
            if out_text:
                print(out_text, end="")
            saved_files_log.extend(new_logs)
            if fatal_tb is not None:
                raise RuntimeError(f"Chart rendering failed:\n{fatal_tb}")
    else:
        import traceback
        mods = {"monthly": globals()}
        if _SLIDES:
            from . import monthly_slides
            mods["monthly_slides"] = monthly_slides
        for batch in render_batches:
            for mod_name, fn_name, args, kwargs, isolate, label in batch:
                fn = mods[mod_name][fn_name] if mod_name == "monthly" else getattr(mods[mod_name], fn_name)
                if isolate:
                    try:
                        fn(*args, **kwargs)
                    except Exception:  # noqa: BLE001
                        print(f"Slide '{label}' failed; skipping:\n{traceback.format_exc()}")
                else:
                    fn(*args, **kwargs)
