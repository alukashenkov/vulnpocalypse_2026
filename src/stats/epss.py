"""EPSS daily feed downloaders and cohort aging / recall calculations.

Local-only data sources: every network fetcher enforces :func:`require_local_mode`.
"""
import collections
import concurrent.futures
import csv
import glob
import gzip
import os
import re
from datetime import datetime, timedelta

import numpy as np

from .runtime import require_local_mode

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
    local feed."""
    require_local_mode("EPSS feeds")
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
    (exact day first, then ±1..7 days)."""
    require_local_mode("EPSS feeds")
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
    """``{CVE-ID: epss}`` from one daily feed."""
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
    cannot be fetched or drifts too far from its target is skipped."""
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
    """Score per-publication-year cohorts against each snapshot from already-scanned
    ``epss_rows`` without re-scanning the archive."""
    for snap in snapshots:
        snap_year = int(snap["date"][:4])
        snap["cohort_years"] = [str(snap_year - age) for age in range(AGING_MAX_AGE + 1)]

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
    """Share of each scored cohort at/above ``EPSS_HIGH_CUTOFF`` by publication
    year and by cohort age at scoring time, plus each snapshot's oldest-to-newest fall."""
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
    """Per publication year, same-period (Jan 1 -> anchor month-day) sets of
    high-EPSS CVEs vs exploited CVEs, and the share of exploited ones EPSS flagged."""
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
