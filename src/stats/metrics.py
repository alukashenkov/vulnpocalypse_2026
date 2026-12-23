"""Year-agnostic CVE statistical & time-series calculations.

No Matplotlib dependency — pure calculation helpers shared across dashboard
editions (2026, 2027, ...).
"""
import calendar
import collections
from datetime import date, datetime, timedelta

import numpy as np


def resolve_anchor_date(cut_off_date=None, freeze_date=None, today=None):
    """Resolve the analysis anchor day and month-completion status.

    Parameters
    ----------
    cut_off_date : str | None
        Explicit ``"YYYY-MM-DD"`` override (e.g. from ``CVE_CUT_OFF_DATE``).
    freeze_date : str | None
        Optional hard upper cap (``"YYYY-MM-DD"``) when ``cut_off_date`` is not
        set — e.g. ``"2026-12-31"`` for the frozen 2026 dashboard so post-year-end
        rebuilds automatically lock onto the full-year snapshot.
    today : datetime | None
        Clock override for testing; defaults to ``datetime.now()``.

    Returns
    -------
    dict with keys:
        ``anchor_dt`` (datetime), ``anchor_date`` (YYYY-MM-DD),
        ``anchor_year`` (YYYY), ``current_month`` (MM), ``current_day`` (int),
        ``anchor_month_complete`` (bool), ``is_frozen`` (bool), ``source`` (str).
    """
    if cut_off_date:
        anchor_dt = datetime.strptime(cut_off_date[:10], "%Y-%m-%d")
        current_month_str = f"{anchor_dt.month:02d}"
        current_day = anchor_dt.day
        is_frozen = bool(freeze_date and anchor_dt.strftime("%Y-%m-%d") >= freeze_date[:10])
        source = "cut_off"
    else:
        now_today = today or datetime.now()
        last_full = now_today - timedelta(days=1)
        freeze_dt = datetime.strptime(freeze_date[:10], "%Y-%m-%d") if freeze_date else None
        if freeze_dt is not None and last_full >= freeze_dt:
            anchor_dt = freeze_dt
            current_month_str = f"{anchor_dt.month:02d}"
            current_day = anchor_dt.day
            is_frozen = True
            source = "frozen"
        else:
            anchor_dt = last_full
            current_month_str = f"{now_today.month:02d}"
            current_day = anchor_dt.day
            is_frozen = False
            source = "last_full_day"

    anchor_date_str = anchor_dt.strftime("%Y-%m-%d")
    anchor_month_complete = (anchor_dt + timedelta(days=1)).month != anchor_dt.month
    return {
        "anchor_dt": anchor_dt,
        "anchor_date": anchor_date_str,
        "anchor_year": anchor_date_str[:4],
        "current_month": current_month_str,
        "current_day": current_day,
        "anchor_month_complete": anchor_month_complete,
        "is_frozen": is_frozen,
        "source": source,
    }


def last_full_week_sunday(anchor_date):
    """Sunday ending the last complete Mon–Sun week on or before ``anchor_date``."""
    anchor = date.fromisoformat(anchor_date[:10])
    return anchor - timedelta(days=(anchor.weekday() + 1) % 7)


def months_between(first, last):
    """Month-start dates from ``first`` ("YYYY-MM") to ``last`` inclusive."""
    cur = datetime.strptime(first, "%Y-%m").date()
    end = datetime.strptime(last, "%Y-%m").date()
    out = []
    while cur <= end:
        out.append(cur)
        cur = (cur + timedelta(days=32)).replace(day=1)
    return out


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


def clamp_growth(g_m):
    """Bound a projected YoY growth factor at the physical floor (-100%)."""
    return max(-1.0, g_m)


def trailing_daily_ma(daily_counts, anchor_date, window_days=30):
    """Trailing ``window_days``-day moving average of daily CVE counts ending on
    ``anchor_date`` (reaches into December of the prior year in January)."""
    anchor_dt = datetime.strptime(anchor_date[:10], "%Y-%m-%d")
    total = 0
    for offset in range(window_days):
        dt = anchor_dt - timedelta(days=offset)
        total += daily_counts.get(str(dt.year), {}).get(dt.strftime("%m-%d"), 0)
    return total / window_days


def current_month_projection_yoy(
    stats,
    partial_stats,
    daily_counts,
    current_month_str,
    anchor_date,
    current_year=None,
    prev_year=None,
):
    """Return ``(yoy_growth, used_ma)`` for the running partial month.

    Starts from the same-slice partial YoY rate ``(p_cur - p_prev) / p_prev``.
    When its implied full-month total falls below
    ``actual + 30d_MA * remaining_days``, switches to that MA floor and returns
    its implied full-month YoY rate so both the current month and the OLS trend
    feeding subsequent months reflect it.
    """
    cur_yr = str(current_year or (anchor_date[:4] if anchor_date else "2026"))
    prv_yr = str(prev_year or (int(cur_yr) - 1))

    p_prev = sum(partial_stats[current_month_str][prv_yr].values()) if (
        partial_stats and current_month_str in partial_stats and prv_yr in partial_stats[current_month_str]
    ) else 0
    p_cur = sum(partial_stats[current_month_str][cur_yr].values()) if (
        partial_stats and current_month_str in partial_stats and cur_yr in partial_stats[current_month_str]
    ) else 0
    g_prev = sum(stats[current_month_str][prv_yr].values()) if (
        stats and current_month_str in stats and prv_yr in stats[current_month_str]
    ) else 0
    actual_cur = sum(stats[current_month_str][cur_yr].values()) if (
        stats and current_month_str in stats and cur_yr in stats[current_month_str]
    ) else p_cur

    yoy_growth = (p_cur - p_prev) / p_prev if p_prev > 0 else None
    yoy_proj = g_prev * (1.0 + clamp_growth(yoy_growth)) if (yoy_growth is not None and g_prev > 0) else None

    if anchor_date and daily_counts and g_prev > 0:
        anchor_dt = datetime.strptime(anchor_date[:10], "%Y-%m-%d")
        days_in_month = calendar.monthrange(anchor_dt.year, anchor_dt.month)[1]
        remaining_days = max(0, days_in_month - anchor_dt.day)
        ma_daily = trailing_daily_ma(daily_counts, anchor_date, window_days=30)
        ma_proj = actual_cur + ma_daily * remaining_days
        if yoy_proj is None or ma_proj > yoy_proj:
            return (ma_proj - g_prev) / g_prev, True

    return yoy_growth, False


def fit_yoy_regression(
    stats,
    completed_month_strs,
    current_year="2026",
    prev_year="2025",
    partial_stats=None,
    daily_counts=None,
    current_month_str=None,
    anchor_date=None,
    anchor_month_complete=False,
):
    """Fit the OLS YoY growth trend line across completed months (plus the
    running partial month when it has data).

    Returns ``(slope, intercept, current_month_yoy_growth, current_month_is_projected)``.
    """
    cur_yr = str(current_year)
    prv_yr = str(prev_year)

    x_coords = []
    y_coords = []
    for idx, month_str in enumerate(completed_month_strs, 1):
        g_prev = sum(stats[month_str][prv_yr].values()) if month_str in stats else 0
        g_cur = sum(stats[month_str][cur_yr].values()) if month_str in stats else 0
        x_coords.append(idx)
        y_coords.append((g_cur - g_prev) / g_prev if g_prev > 0 else 0.0)

    current_month_yoy_growth = None
    current_month_is_projected = False
    current_month_has_data = (
        not anchor_month_complete
        and current_month_str
        and stats
        and current_month_str in stats
        and cur_yr in stats[current_month_str]
        and sum(stats[current_month_str][cur_yr].values()) > 0
    )
    if current_month_has_data and partial_stats:
        current_month_yoy_growth, current_month_is_projected = current_month_projection_yoy(
            stats, partial_stats, daily_counts, current_month_str, anchor_date,
            current_year=cur_yr, prev_year=prv_yr,
        )
        if current_month_yoy_growth is not None:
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

    return slope, intercept, current_month_yoy_growth, current_month_is_projected


def wild_exploited_by_month(wild_first_seen, anchor_date):
    """``{"YYYY-MM": CVEs}`` from the archive pass's ``wild_first_seen`` (day ->
    CVEs first flagged wildExploited that day), days after the anchor dropped."""
    counts = collections.Counter()
    for day, n in (wild_first_seen or {}).items():
        if day <= anchor_date[:10]:
            counts[day[:7]] += n
    return dict(counts)


def robust_log_trend(values):
    """A steady-growth trend for a noisy monthly count, robust to spikes.

    Fits ``log(count) = a + b * month`` by Theil–Sen (median pairwise slope and
    median intercept). The band is ``trend * exp(±2 * sigma)`` where ``sigma``
    is the MAD-scaled residual spread. Returns ``None`` for fewer than six
    months or any non-positive count.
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
        "annual": float(np.exp(12 * b)),
        "sigma": sigma,
        "outliers": [k for k in range(len(y)) if not lo[k] <= y[k] <= hi[k]],
    }


def top_n_names(primary, others=(), top_n=15):
    """The ``top_n`` CNAs of ``primary`` (CNA -> count) that published anything.

    A tie at the cut is broken by the CNAs' combined count in ``others`` (the
    comparison's other periods), then by name.
    """
    others = [d for d in others if d]

    def key(cna):
        return (-primary.get(cna, 0), -sum(d.get(cna, 0) for d in others), cna)

    return {c for c in sorted(primary, key=key)[:top_n] if primary.get(c, 0) > 0}


def monthly_flow_rank_order(stats, partial_stats, top_names, anchor_month_str, anchor_month_complete, year="2026"):
    """Rank ``top_names`` the way the monthly-flow Sankey stacks them."""
    yr = str(year)
    totals = collections.Counter()
    for m_int in range(1, int(anchor_month_str) + 1):
        m_str = f"{m_int:02d}"
        complete = m_str < anchor_month_str or anchor_month_complete
        month_data = (stats if complete else partial_stats).get(m_str, {}).get(yr, {})
        for cna, count in month_data.items():
            totals[cna] += count
    return sorted(top_names, key=lambda c: totals[c], reverse=True)
