"""Shared HTTP/cache plumbing and auxiliary CVE feeds (CISA KEV, cve.org CNA
roster & git history, and official CVE record assigner lookup).

All functions here are year-agnostic and safe to reuse across dashboard editions.
"""
import calendar
import collections
import concurrent.futures
import json
import os
import re
import threading
from datetime import date, datetime

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    import orjson as _orjson
except ImportError:
    _orjson = None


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


# ── CISA KEV catalog ─────────────────────────────────────────────────────────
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
    when the catalog is unavailable."""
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


# ── The CNA roster: how many CNAs exist at all ───────────────────────────────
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
CNA_ASSIGNING_ROLES = ("CNA", "CNA-LR")
_cna_roster_cache = {}
_cna_history_attempted = set()
_CNA_DOWNLOAD_LOCK = threading.Lock()
_CNA_HISTORY_LOCK = threading.Lock()


def _extract_assigning_cna_members(data):
    """Extract ``(members, roles)`` from a parsed ``CNAsList.json`` array.

    ``members`` maps each assigning partner's ``shortName`` to
    ``[cnaID, organizationName]``.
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
    is unavailable."""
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
    git clone of ``CNA_LIST_GIT_URL``."""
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
            unshallow = subprocess.run(
                ["git", "-C", bare, "fetch", "--quiet", "--unshallow"],
                env=env, capture_output=True, text=True, timeout=90,
            )
            if unshallow.returncode == 0:
                selected = _query_all()
        return selected


def _fetch_cna_list_commits_until(earliest_cutoff, latest_cutoff, single_month=False):
    """Return ``[(idx, commit_date_iso, sha), ...]`` for ``CNA_LIST_PATH`` commits
    on ``CNA_LIST_BRANCH`` up to ``latest_cutoff``."""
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

    Closed months (whose last calendar day is strictly before today) are immutable
    and cached on disk in ``$DATA_DIR/cve_org_cna_roster_history.json`` so each
    closed month is fetched at most once. Still-open months (e.g. from a synthetic
    future ``cut_off_date``) are returned in-memory for the call without poisoning
    the permanent on-disk cache.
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
    today_iso = date.today().isoformat()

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

        ephemeral_months = {}
        missing = [
            ym for ym in yms_norm
            if not isinstance((cached_months.get(ym) or {}).get("total"), int)
        ]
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
            selected = {}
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
                    except Exception as api_err:  # noqa: BLE001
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
                as_of = _month_end_date(ym[:4], ym[5:7])
                record = {
                    "total": total,
                    "partners": partners,
                    "sha": sha,
                    "commit_date": c_date,
                    "as_of": as_of,
                    "members": members,
                }
                if as_of < today_iso:
                    cached_months[ym] = record
                    updated = True
                else:
                    ephemeral_months[ym] = record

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

        merged = {**cached_months, **ephemeral_months}
        return {
            ym: {
                "total": merged[ym]["total"],
                "members": (
                    merged[ym]["members"]
                    if isinstance(merged[ym].get("members"), dict)
                    else None
                ),
            }
            for ym in yms_norm
            if isinstance((merged.get(ym) or {}).get("total"), int)
        }


def cna_roster_history_ym(year_months, data_dir=None):
    """End-of-month listed CNA counts for a set of ``YYYY-MM`` completed months."""
    details = cna_roster_history_details(year_months, data_dir=data_dir, include_members=True)
    return {ym: info["total"] for ym, info in details.items()}


def cna_roster_history(year, closed_months, data_dir=None):
    """End-of-month listed CNA counts for completed months of ``year``."""
    year_str = str(year)
    yms = [f"{year_str}-{int(m):02d}" for m in (closed_months or ())]
    res = cna_roster_history_ym(yms, data_dir=data_dir)
    return {ym[5:7]: val for ym, val in res.items()}


def warm_active_cna_roster_history(stats, anchor_date, anchor_month_complete=False):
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
    yms = [_prev_year_month(year, months[0])] + closed
    cna_roster_history_ym(yms)


# ── Official CVE record assigner lookup & label folding ──────────────────────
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
    spells differently (``Samsung_Mobile`` -> ``SamsungMobile``) only where
    folding cannot merge two distinct CNAs."""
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
