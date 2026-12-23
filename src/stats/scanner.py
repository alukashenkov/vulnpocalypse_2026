"""Lightweight parallel multi-core scanner for 1-doc-per-line Vulners CVE JSON
archives.

Deliberately imports only stdlib (+ optional ``orjson``) — no matplotlib, numpy,
or requests — so spawned worker processes start in ~20 ms and scan byte-range
chunks of multi-GB archives concurrently across CPU cores.

Parameterized by ``tracked_years`` and ``anchor_year`` in ``cfg`` so any
dashboard edition (2026, 2027, ...) reuses the exact same scanner.
"""
import collections
import json
import os
import re
from datetime import date, timedelta

try:
    import orjson as _orjson
except ImportError:
    _orjson = None

_IO_BUFFER_BYTES = 4 * 1024 * 1024

_CHROME_NESSUS_VER = re.compile(r"^(?:MACOSX_)?GOOGLE_CHROME_(\d+)_(\d+)_(\d+)_(\d+)\.NASL$")
_CHROME_POST_URL = re.compile(r"chromereleases\.googleblog\.com/(\d{4}/\d{2}/[^\s\"']+)")
_CHROME_FIX_VER = re.compile(r"prior to (\d+\.\d+\.\d+\.\d+)")
_ANDROID_BULLETIN_URL = re.compile(r"source\.android\.com/(?:docs/)?security/bulletin/([^\s\"'#?]+)")
_EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")

DEFAULT_TRACKED_YEARS = frozenset(("2022", "2023", "2024", "2025", "2026"))
_TRACKED_YEARS = DEFAULT_TRACKED_YEARS  # backward-compat alias
_UNANALYZED_STATUSES = frozenset(("Undergoing Analysis", "Awaiting Analysis", "Received", "Deferred"))
_CVSS_METRIC_KEYS = ("cvss4", "cvss31", "cvss3", "cvss2")


def loads_bytes(raw):
    if _orjson is not None:
        return _orjson.loads(raw)
    return json.loads(raw)


def _chrome_row(item, day, candidate=False):
    """One Chrome CVE's release facts for the fan-in slides."""
    advisories, versions = [], set()
    ench = item.get("enchantments")
    deps = ench.get("dependencies") if isinstance(ench, dict) else None
    refs = deps.get("references") if isinstance(deps, dict) else None
    for ref in refs if isinstance(refs, list) else ():
        if not isinstance(ref, dict):
            continue
        rtype = ref.get("type")
        if rtype == "chrome":
            advisories.extend(str(i) for i in ref.get("idList") or [])
        elif rtype == "nessus":
            for plugin in ref.get("idList") or []:
                mv = _CHROME_NESSUS_VER.match(str(plugin))
                if mv:
                    versions.add(".".join(mv.groups()))
    posts = []
    for url in item.get("references") or ():
        mp = _CHROME_POST_URL.search(str(url))
        if mp and mp.group(1) not in posts:
            posts.append(mp.group(1))
    mf = _CHROME_FIX_VER.search(str(item.get("description") or ""))
    cwes = item.get("cwe") or []
    return {
        "id": item.get("id"),
        "day": day,
        "posts": posts,
        "advisories": advisories,
        "versions": sorted(versions),
        "fix_version": mf.group(1) if mf else None,
        "cwe": sorted({str(c) for c in (cwes if isinstance(cwes, list) else [cwes]) if c}),
        "candidate": candidate,
    }


def _android_row(item, day):
    """One Android-CNA CVE for the bulletin x CWE slide."""
    bulletin = None
    for url in item.get("references") or ():
        mb = _ANDROID_BULLETIN_URL.search(str(url))
        if mb:
            bulletin = mb.group(1).rstrip("/")
            break
    cwes = item.get("cwe") or []
    return {
        "id": item.get("id"),
        "day": day,
        "bulletin": bulletin,
        "cwe": sorted({str(c) for c in (cwes if isinstance(cwes, list) else [cwes]) if c}),
    }


def fanout_record(item):
    """The facts the fan-out slides read from one CVE document."""
    ench = item.get("enchantments")
    deps = ench.get("dependencies") if isinstance(ench, dict) else None
    refs = deps.get("references") if isinstance(deps, dict) else None
    refs = refs if isinstance(refs, list) else []
    return {
        "id": item["id"],
        "published": (item.get("published") or "")[:10],
        "reporter": item.get("reporter"),
        "short": (ench.get("short_description") if isinstance(ench, dict) else None) or "",
        "software": sorted({
            str(a.get("name") or a.get("cpeName") or "")
            for a in (item.get("affectedSoftware") or []) if isinstance(a, dict)
        }),
        "cpe_products": list(dict.fromkeys(
            str(c.get("criteria") or "").split(":")[4].replace("_", " ")
            for key in ("vulnersCpeConfiguration", "nvdCpeConfiguration")
            for conf in ((item.get("cpeConfigurations") or {}).get(key) or [])
            for node in conf.get("nodes") or [] for c in node.get("cpeMatch") or []
            if isinstance(c, dict) and len(str(c.get("criteria") or "").split(":")) > 4
        )),
        "kev": any(isinstance(r, dict) and r.get("type") == "vulncheck_kev" for r in refs),
        "references": [
            {"type": r.get("type"), "idList": [str(i) for i in (r.get("idList") or [])]}
            for r in refs if isinstance(r, dict)
        ],
    }


def make_empty_acc():
    return {
        "stats": {},
        "partial_stats": {},
        "daily_counts_prev": collections.Counter(),
        "daily_counts_anchor": collections.Counter(),
        "daily_cna_counts_anchor": {},
        "daily_counts": {},
        "daily_counts_kernel": {},
        "candidate_stats": {},
        "status_yearly": {},
        "status_weekly": {},
        "status_cna": {},
        "unanalyzed_enrichment_cna": {},
        "chrome_cves": [],
        "android_cves": [],
        "fanout_records": {},
        "epss_rows": [],
        "wild_first_seen": collections.Counter(),
        "wild_sources": collections.Counter(),
        "wild_cve_first_seen": {},
        "exploited_cve_published": {},
        "exploited_cve_candidate": set(),
        "native_labels": set(),
        "resolved_labels": collections.Counter(),
        "unresolved_labels": collections.Counter(),
        "total_processed": 0,
        "relevant_found": 0,
        "deferred_email_lines": [],
    }


def _bump_nested_2(d, k1, k2):
    sub = d.get(k1)
    if sub is None:
        sub = collections.Counter()
        d[k1] = sub
    sub[k2] += 1


def _bump_nested_3(d, k1, k2, k3):
    sub1 = d.get(k1)
    if sub1 is None:
        sub1 = {}
        d[k1] = sub1
    sub2 = sub1.get(k2)
    if sub2 is None:
        sub2 = collections.Counter()
        sub1[k2] = sub2
    sub2[k3] += 1


def _has_cpe_nodes(confs):
    if not isinstance(confs, list) or not confs:
        return False
    return any(isinstance(c, dict) and bool(c.get("nodes")) for c in confs)


def _record_unanalyzed_enrichment(item, acc, cna_name):
    """Tally CNA/ADP-provided CVSS, CWE and CPE presence for one unanalyzed CVE."""
    bucket = acc["unanalyzed_enrichment_cna"]
    sub = bucket.get(cna_name)
    if sub is None:
        sub = collections.Counter()
        bucket[cna_name] = sub
    sub["total"] += 1

    metrics = item.get("metrics")
    mc = metrics.get("cna") if isinstance(metrics, dict) else None
    ma = metrics.get("adp") if isinstance(metrics, dict) else None

    cvss_cna = isinstance(mc, dict) and any(bool(mc.get(k)) for k in _CVSS_METRIC_KEYS)
    cvss_adp = isinstance(ma, dict) and any(bool(ma.get(k)) for k in _CVSS_METRIC_KEYS)
    cwe_cna = isinstance(mc, dict) and any(
        isinstance(x, dict) and bool(x.get("cweId")) for x in (mc.get("cwe") or ())
    )
    cwe_adp = isinstance(ma, dict) and any(
        isinstance(x, dict) and bool(x.get("cweId")) for x in (ma.get("cwe") or ())
    )

    cc = item.get("cpeConfigurations")
    cpe_cna = bool(item.get("cnaCpeApplicability"))
    if not cpe_cna:
        affected = item.get("cnaAffected")
        if isinstance(affected, list) and affected:
            cpe_cna = any(
                isinstance(e, dict) and any(str(x).strip() for x in (e.get("cpes") or ()))
                for e in affected
            )
    if not cpe_cna and isinstance(cc, dict):
        cpe_cna = _has_cpe_nodes(cc.get("cnaCpeConfiguration"))
    cpe_adp = isinstance(cc, dict) and _has_cpe_nodes(cc.get("vulnrichmentCpeConfiguration"))

    has_cvss = cvss_cna or cvss_adp
    has_cwe = cwe_cna or cwe_adp
    has_cpe = cpe_cna or cpe_adp

    if cvss_cna:
        sub["cvss_cna"] += 1
    if cvss_adp:
        sub["cvss_adp"] += 1
        if not cvss_cna:
            sub["cvss_adp_only"] += 1
    if has_cvss:
        sub["cvss"] += 1

    if cwe_cna:
        sub["cwe_cna"] += 1
    if cwe_adp:
        sub["cwe_adp"] += 1
        if not cwe_cna:
            sub["cwe_adp_only"] += 1
    if has_cwe:
        sub["cwe"] += 1

    if cpe_cna:
        sub["cpe_cna"] += 1
    if cpe_adp:
        sub["cpe_adp"] += 1
        if not cpe_cna:
            sub["cpe_adp_only"] += 1
    if has_cpe:
        sub["cpe"] += 1

    if has_cvss and has_cwe and has_cpe:
        sub["all_three"] += 1


def process_item(item, acc, cfg, week_cache, resolve_fn=None, raw_line=None):
    """Apply the single-pass CVE aggregation logic to one archive document."""
    acc["total_processed"] += 1

    published_date = item.get("published")
    vuln_status = item.get("vulnStatus")
    reporter = item.get("reporter")
    cna_name = item.get("cna") or reporter or "Unknown"

    if "@" in cna_name and _EMAIL_RE.fullmatch(cna_name):
        raw_id = item.get("id")
        if resolve_fn is not None:
            resolved = resolve_fn(raw_id)
        else:
            cid_u = str(raw_id or "").upper()
            if cid_u.startswith("CVE-"):
                resolved = cfg["assigner_cache"].get(cid_u)
                if resolved is None and raw_line is not None:
                    acc["total_processed"] -= 1
                    acc["deferred_email_lines"].append((cid_u, raw_line))
                    return
            else:
                resolved = None
        if resolved:
            acc["resolved_labels"][(cna_name, resolved)] += 1
            cna_name = resolved
        else:
            acc["unresolved_labels"][cna_name] += 1
    else:
        acc["native_labels"].add(cna_name)

    is_rejected = bool(vuln_status) and vuln_status.lower() == "rejected"
    is_candidate = bool(reporter) and reporter.lower() == "candidate"
    local_mode = cfg["local_mode"]
    anchor_date_str = cfg["anchor_date_str"]
    anchor_year = cfg["anchor_year"]
    prev_year = cfg.get("prev_year") or str(int(anchor_year) - 1)
    tracked_years = cfg.get("tracked_years") or DEFAULT_TRACKED_YEARS

    ench = item.get("enchantments")
    expl = ench.get("exploitation") if isinstance(ench, dict) else None
    is_wild = isinstance(expl, dict) and expl.get("wildExploited") is True

    raw_id = item.get("id")
    if not is_rejected:
        if is_wild:
            srcs = [s for s in expl.get("wildExploitedSources") or [] if isinstance(s, dict)]
            seen = [str(s.get("firstSeen") or "")[:10] for s in srcs]
            seen = [d for d in seen if len(d) == 10]
            if seen:
                earliest = min(seen)
                if local_mode:
                    acc["wild_first_seen"][earliest] += 1
                if raw_id:
                    acc["wild_cve_first_seen"][str(raw_id).upper()] = earliest
            if local_mode:
                for s in srcs:
                    st = s.get("type")
                    if st:
                        acc["wild_sources"][st] += 1
        cve_id_upper = str(raw_id or "").upper()
        if cve_id_upper in cfg["kev_ids"] or is_wild:
            if published_date and len(published_date) >= 10:
                acc["exploited_cve_published"][cve_id_upper] = published_date[:10]
            if is_candidate:
                acc["exploited_cve_candidate"].add(cve_id_upper)

    if local_mode and raw_id in cfg["fanout_wanted"]:
        acc["fanout_records"][raw_id] = fanout_record(item)

    has_pub = bool(published_date) and len(published_date) >= 10
    if has_pub:
        pub_day_str = published_date[:10]
        pub_year_str = published_date[:4]
        pub_lte_anchor = pub_day_str <= anchor_date_str
    else:
        pub_day_str = ""
        pub_year_str = ""
        pub_lte_anchor = False

    if (
        has_pub
        and pub_lte_anchor
        and pub_year_str.isdigit()
        and int(pub_year_str) >= cfg["status_start_year"]
    ):
        week_iso = week_cache.get(pub_day_str)
        if week_iso is None:
            try:
                pub_day = date(
                    int(pub_year_str), int(published_date[5:7]), int(published_date[8:10])
                )
                week_iso = (pub_day - timedelta(days=pub_day.weekday())).isoformat()
            except ValueError:
                week_iso = ""
            week_cache[pub_day_str] = week_iso
        if week_iso:
            status_key = vuln_status or "Reserved"
            _bump_nested_2(acc["status_yearly"], pub_year_str, status_key)
            _bump_nested_2(acc["status_weekly"], week_iso, status_key)
            if cfg["status_cna_start"] <= pub_day_str <= cfg["status_cna_end"]:
                _bump_nested_2(acc["status_cna"], cna_name, status_key)
                if status_key in _UNANALYZED_STATUSES and not is_candidate and not is_rejected:
                    _record_unanalyzed_enrichment(item, acc, cna_name)

    if is_candidate:
        if has_pub and pub_year_str == anchor_year and pub_lte_anchor:
            mkey = published_date[:7]
            cs = acc["candidate_stats"].get(mkey)
            if cs is None:
                cs = {
                    "active": 0, "rejected": 0,
                    "ref_types": collections.Counter(),
                    "source_sets": collections.Counter(),
                }
                acc["candidate_stats"][mkey] = cs
            cs["rejected" if is_rejected else "active"] += 1
            if isinstance(ench, dict):
                deps = ench.get("dependencies")
                if isinstance(deps, dict):
                    refs = deps.get("references")
                    if isinstance(refs, list):
                        src_types = {
                            ref["type"] for ref in refs
                            if isinstance(ref, dict) and ref.get("type")
                        }
                        for t in src_types:
                            cs["ref_types"][t] += 1
                        if src_types:
                            cs["source_sets"][frozenset(src_types)] += 1
            if local_mode and not is_rejected:
                row = _chrome_row(item, pub_day_str, candidate=True)
                if row["posts"] or row["advisories"] or row["versions"]:
                    acc["chrome_cves"].append(row)
        return

    if is_rejected:
        return

    if (
        local_mode
        and has_pub
        and raw_id
        and pub_year_str.isdigit()
        and int(pub_year_str) >= cfg["epss_min_year"]
        and pub_lte_anchor
    ):
        acc["epss_rows"].append((str(raw_id).upper(), pub_day_str, is_wild))

    if has_pub:
        month = published_date[5:7]
        day = int(published_date[8:10])
        if not pub_lte_anchor:
            return
        if pub_year_str in tracked_years:
            if local_mode and pub_year_str == anchor_year:
                if cna_name == cfg["chrome_cna"]:
                    acc["chrome_cves"].append(_chrome_row(item, pub_day_str))
                if cna_name == cfg["android_cna"]:
                    acc["android_cves"].append(_android_row(item, pub_day_str))

            _bump_nested_3(acc["stats"], month, pub_year_str, cna_name)
            day_key = f"{month}-{day:02d}"
            if local_mode and cna_name == cfg["kernel_cna"]:
                _bump_nested_2(acc["daily_counts_kernel"], pub_year_str, day_key)
            if day <= cfg["current_day"]:
                _bump_nested_3(acc["partial_stats"], month, pub_year_str, cna_name)
            _bump_nested_2(acc["daily_counts"], pub_year_str, day_key)
            if pub_year_str == prev_year:
                acc["daily_counts_prev"][day_key] += 1
            elif pub_year_str == anchor_year:
                acc["daily_counts_anchor"][day_key] += 1
                if local_mode:
                    _bump_nested_2(acc["daily_cna_counts_anchor"], cna_name, day_key)
            acc["relevant_found"] += 1


def scan_chunk(args):
    """Scan lines in ``[start_offset, end_offset)`` of a 1-doc-per-line archive.

    Returns ``acc`` or ``None`` if any line is not a single compact JSON object
    (causing the caller to fall back to streaming ijson).
    """
    file_path, start_offset, end_offset, is_first, is_last, cfg = args
    acc = make_empty_acc()
    week_cache = {}
    saw_close = False

    with open(file_path, "rb", buffering=_IO_BUFFER_BYTES) as f:
        f.seek(start_offset)
        if is_first:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                if s != b"[":
                    return None
                break
            else:
                return None

        while f.tell() < end_offset:
            line = f.readline()
            if not line:
                break
            s = line.strip()
            if not s:
                continue
            if s == b"]":
                saw_close = True
                if not is_last:
                    return None
                for trailing in f:
                    if trailing.strip():
                        return None
                break
            if s.endswith(b","):
                s = s[:-1].rstrip()
            if not (s.startswith(b"{") and s.endswith(b"}")):
                return None
            try:
                item = loads_bytes(s)
            except ValueError:
                return None
            if not isinstance(item, dict):
                return None
            process_item(item, acc, cfg, week_cache, resolve_fn=None, raw_line=s)

    if is_last and not saw_close:
        return None
    return acc


def compute_line_chunks(file_path, n_workers):
    """Split ``file_path`` into up to ``n_workers`` contiguous newline-aligned byte ranges."""
    size = os.path.getsize(file_path)
    if size == 0 or n_workers <= 1:
        return [(0, size)]
    step = size // n_workers
    boundaries = [0]
    with open(file_path, "rb") as f:
        for i in range(1, n_workers):
            target = i * step
            if target <= boundaries[-1]:
                continue
            f.seek(target)
            f.readline()
            pos = f.tell()
            if pos >= size:
                break
            if pos > boundaries[-1]:
                boundaries.append(pos)
    boundaries.append(size)
    return [(boundaries[i], boundaries[i + 1]) for i in range(len(boundaries) - 1)]


def is_compact_ndjson_array(file_path):
    """Quick O(1) check whether ``file_path`` starts with ``[`` on line 1 and a
    complete single-line JSON object on line 2."""
    try:
        with open(file_path, "rb") as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                if s != b"[":
                    return False
                break
            else:
                return False
            for line in f:
                s = line.strip()
                if not s:
                    continue
                if s == b"]":
                    return True
                if s.endswith(b","):
                    s = s[:-1].rstrip()
                if not (s.startswith(b"{") and s.endswith(b"}")):
                    return False
                return isinstance(loads_bytes(s), dict)
        return False
    except (OSError, ValueError):
        return False


def _counter_dd():
    return collections.defaultdict(collections.Counter)


def _candidate_bucket():
    return {
        "active": 0,
        "rejected": 0,
        "ref_types": collections.Counter(),
        "source_sets": collections.Counter(),
    }


def merge_scan_accumulators(chunk_accs):
    """Merge per-chunk scanner accumulators into final defaultdict/Counter containers."""
    stats = collections.defaultdict(_counter_dd)
    partial_stats = collections.defaultdict(_counter_dd)
    daily_counts_prev = collections.Counter()
    daily_counts_anchor = collections.Counter()
    daily_cna_counts_anchor = collections.defaultdict(collections.Counter)
    daily_counts = collections.defaultdict(collections.Counter)
    daily_counts_kernel = collections.defaultdict(collections.Counter)
    candidate_stats = collections.defaultdict(_candidate_bucket)
    status_yearly = collections.defaultdict(collections.Counter)
    status_weekly = collections.defaultdict(collections.Counter)
    status_cna = collections.defaultdict(collections.Counter)
    unanalyzed_enrichment_cna = collections.defaultdict(collections.Counter)
    chrome_cves = []
    android_cves = []
    fanout_records = {}
    epss_rows = []
    wild_first_seen = collections.Counter()
    wild_sources = collections.Counter()
    wild_cve_first_seen = {}
    exploited_cve_published = {}
    exploited_cve_candidate = set()
    native_labels = set()
    resolved_labels = collections.Counter()
    unresolved_labels = collections.Counter()
    total_processed = 0
    relevant_found = 0

    for acc in chunk_accs:
        total_processed += acc["total_processed"]
        relevant_found += acc["relevant_found"]
        for m, by_yr in acc["stats"].items():
            for yr, cnt in by_yr.items():
                stats[m][yr].update(cnt)
        for m, by_yr in acc["partial_stats"].items():
            for yr, cnt in by_yr.items():
                partial_stats[m][yr].update(cnt)
        daily_counts_prev.update(acc["daily_counts_prev"])
        daily_counts_anchor.update(acc["daily_counts_anchor"])
        for cna, cnt in acc["daily_cna_counts_anchor"].items():
            daily_cna_counts_anchor[cna].update(cnt)
        for yr, cnt in acc["daily_counts"].items():
            daily_counts[yr].update(cnt)
        for yr, cnt in acc["daily_counts_kernel"].items():
            daily_counts_kernel[yr].update(cnt)
        for mkey, cs in acc["candidate_stats"].items():
            dst = candidate_stats[mkey]
            dst["active"] += cs["active"]
            dst["rejected"] += cs["rejected"]
            dst["ref_types"].update(cs["ref_types"])
            dst["source_sets"].update(cs["source_sets"])
        for yr, cnt in acc["status_yearly"].items():
            status_yearly[yr].update(cnt)
        for wk, cnt in acc["status_weekly"].items():
            status_weekly[wk].update(cnt)
        for cna, cnt in acc["status_cna"].items():
            status_cna[cna].update(cnt)
        for cna, cnt in acc["unanalyzed_enrichment_cna"].items():
            unanalyzed_enrichment_cna[cna].update(cnt)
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

    return {
        "stats": stats,
        "partial_stats": partial_stats,
        "daily_counts_prev": daily_counts_prev,
        "daily_counts_anchor": daily_counts_anchor,
        "daily_cna_counts_anchor": daily_cna_counts_anchor,
        "daily_counts": daily_counts,
        "daily_counts_kernel": daily_counts_kernel,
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
        "wild_sources": wild_sources,
        "wild_cve_first_seen": wild_cve_first_seen,
        "exploited_cve_published": exploited_cve_published,
        "exploited_cve_candidate": exploited_cve_candidate,
        "native_labels": native_labels,
        "resolved_labels": resolved_labels,
        "unresolved_labels": unresolved_labels,
        "total_processed": total_processed,
        "relevant_found": relevant_found,
    }


def scan_cve_archive(
    file_path,
    *,
    cut_off_date=None,
    freeze_date=None,
    tracked_years=DEFAULT_TRACKED_YEARS,
    status_start_year=2022,
    status_cna_start="2026-01-01",
    epss_rows_years_back=6,
    chrome_cna="Chrome",
    android_cna="google_android",
    kernel_cna="Linux",
    fanout_wanted=(),
    local_mode=False,
):
    """Single-pass parallel scan of a Vulners CVE JSON archive.

    Handles anchor-date resolution, chunked multi-core scanning (with streaming
    ``ijson`` fallback), concurrent official-CVE-record resolution for
    email-labelled records, and guarded ``cna_label_folds``.

    Heavy dependencies (``ijson``, ``feeds``, ``metrics``) are imported lazily
    inside this function so worker processes that import ``src.stats.scanner``
    stay stdlib-only and start in ~20 ms.
    """
    import concurrent.futures
    import multiprocessing
    import time

    import ijson

    from .feeds import CveAssignerLookup, cna_label_folds, cna_roster, load_cisa_kev_cves
    from .metrics import last_full_week_sunday, resolve_anchor_date

    win = resolve_anchor_date(cut_off_date=cut_off_date, freeze_date=freeze_date)
    anchor_date_str = win["anchor_date"]
    anchor_year = win["anchor_year"]
    prev_year = str(int(anchor_year) - 1)
    current_month_str = win["current_month"]
    current_day = win["current_day"]
    anchor_month_complete = win["anchor_month_complete"]

    if win["source"] == "cut_off":
        print(f"Limiting analysis to custom cut-off date: {anchor_date_str}")
    elif win["source"] == "frozen":
        print(f"Dashboard frozen at {anchor_date_str}; limiting analysis to final full-year date.")
    else:
        print(f"Limiting analysis to last full date: {anchor_date_str}")

    abs_file_path = os.path.abspath(file_path)
    if not os.path.exists(file_path):
        print(f"Error: File {abs_file_path} not found.")
        return None

    file_size = os.path.getsize(file_path)
    print(f"Scanning file: {abs_file_path} ({file_size / (1024**3):.2f} GB)")

    start_time = time.time()
    kev_ids = load_cisa_kev_cves()
    assigner_of = CveAssignerLookup()

    tracked_set = frozenset(str(y) for y in tracked_years)
    status_cna_end = last_full_week_sunday(anchor_date_str).isoformat()
    scan_cfg = {
        "anchor_date_str": anchor_date_str,
        "anchor_year": anchor_year,
        "prev_year": prev_year,
        "tracked_years": tracked_set,
        "current_day": current_day,
        "status_start_year": status_start_year,
        "status_cna_start": status_cna_start,
        "status_cna_end": status_cna_end,
        "epss_min_year": int(anchor_year) - epss_rows_years_back,
        "chrome_cna": chrome_cna,
        "android_cna": android_cna,
        "kernel_cna": kernel_cna,
        "kev_ids": frozenset(kev_ids),
        "fanout_wanted": frozenset(fanout_wanted),
        "assigner_cache": dict(assigner_of.cache),
        "local_mode": local_mode,
    }

    chunk_accs = None
    if is_compact_ndjson_array(file_path):
        n_cpus = os.cpu_count() or 1
        use_mp = (
            file_size >= 16 * 1024 * 1024
            and n_cpus >= 2
            and not os.getenv("VULN_STATS_SERIAL")
        )
        n_workers = min(n_cpus, 8) if use_mp else 1
        ranges = compute_line_chunks(file_path, n_workers)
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
                results_raw = list(ex.map(scan_chunk, tasks))
        else:
            results_raw = [scan_chunk(tasks[0])]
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
            def_acc = make_empty_acc()
            week_cache = {}
            for _cid, raw_line in deferred:
                process_item(
                    loads_bytes(raw_line),
                    def_acc,
                    scan_cfg,
                    week_cache,
                    resolve_fn=assigner_of,
                )
            chunk_accs.append(def_acc)
        merged = merge_scan_accumulators(chunk_accs)
    else:
        try:
            acc = make_empty_acc()
            week_cache = {}
            with open(file_path, "rb", buffering=_IO_BUFFER_BYTES) as f:
                for item in ijson.items(f, "item", use_float=True):
                    process_item(item, acc, scan_cfg, week_cache, resolve_fn=assigner_of)
            merged = merge_scan_accumulators([acc])
        except ijson.common.IncompleteJSONError as e:
            print(f"\nError: File parsing ended prematurely: {e}")
            print(f"The data file '{abs_file_path}' is corrupted/incomplete.")
            try:
                os.remove(file_path)
                print("Successfully deleted the corrupted file. Please re-run the script to perform a clean download.")
            except Exception as remove_err:  # noqa: BLE001
                print(f"Failed to delete the corrupted file: {remove_err}")
            return None

    duration = time.time() - start_time
    years_sorted = sorted(tracked_set)
    yr_span = f"{years_sorted[0]}-{years_sorted[-1]}" if len(years_sorted) > 1 else years_sorted[0]
    print(f"Scan completed in {duration:.2f} seconds.")
    print(f"Total records processed: {merged['total_processed']:,}")
    print(f"Total {yr_span} CVEs found: {merged['relevant_found']:,}")

    assigner_of.save()
    resolved_labels = merged["resolved_labels"]
    unresolved_labels = merged["unresolved_labels"]
    if resolved_labels:
        renames = cna_label_folds(
            {short for _, short in resolved_labels},
            merged["native_labels"],
            cna_roster(),
        )

        def _fold(counter):
            for old, new in renames.items():
                if old in counter:
                    counter[new] += counter.pop(old)

        for months in (merged["stats"], merged["partial_stats"]):
            for by_year in months.values():
                for counter in by_year.values():
                    _fold(counter)
        _fold(merged["status_cna"])
        _fold(merged["unanalyzed_enrichment_cna"])
        _fold(merged["daily_cna_counts_anchor"])
        n = sum(resolved_labels.values())
        print(
            f"Resolved {n:,} records labelled with an assigner address from their "
            f"official CVE records ({len(resolved_labels)} address/CNA pairs; "
            f"not yet processed by Vulners):"
        )
        for (addr, short), count in resolved_labels.most_common():
            print(f"  {addr} -> {renames.get(short, short)}: {count:,}")
    if unresolved_labels:
        print(
            f"Note: {sum(unresolved_labels.values()):,} records keep an assigner address "
            f"as their CNA label (no published CVE record to read the assigner from): "
            + ", ".join(f"{a} ({c})" for a, c in unresolved_labels.most_common(10))
        )

    return {
        "stats": merged["stats"],
        "partial_stats": merged["partial_stats"],
        "current_month": current_month_str,
        "current_day": current_day,
        "anchor_date": anchor_date_str,
        "anchor_year": anchor_year,
        "anchor_month_complete": anchor_month_complete,
        "is_frozen": win["is_frozen"],
        "daily_counts_prev": merged["daily_counts_prev"],
        "daily_counts_anchor": merged["daily_counts_anchor"],
        "daily_cna_counts_anchor": merged["daily_cna_counts_anchor"],
        "daily_counts": merged["daily_counts"],
        "daily_counts_kernel": merged["daily_counts_kernel"],
        "candidate_stats": merged["candidate_stats"],
        "status_yearly": merged["status_yearly"],
        "status_weekly": merged["status_weekly"],
        "status_cna": merged["status_cna"],
        "unanalyzed_enrichment_cna": merged["unanalyzed_enrichment_cna"],
        "chrome_cves": merged["chrome_cves"],
        "android_cves": merged["android_cves"],
        "fanout_records": merged["fanout_records"],
        "epss_rows": merged["epss_rows"],
        "wild_first_seen": merged["wild_first_seen"],
        "wild_cve_first_seen": merged["wild_cve_first_seen"],
        "exploited_cve_published": merged["exploited_cve_published"],
        "exploited_cve_candidate": merged["exploited_cve_candidate"],
        "wild_sources": merged["wild_sources"],
    }
