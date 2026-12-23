"""Downstream fix fan-out, CPE backport mismatch, and transitive library
dependency analysis (Vulners ``audit/cve``, ``search/id``, ``vulnersosv``, and
PyPI metadata).

Year-agnostic; local-only network fetches enforce :func:`require_local_mode`.
"""
import collections
import concurrent.futures
import os
import re
from datetime import datetime

import requests

from .feeds import _http_session, _read_json_cached, _write_json_cached, cache_fetched_at
from .runtime import require_local_mode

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
FANOUT_TRACKERS = {"redhatcve", "ubuntucve", "susecve", "debiancve"}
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
    downstream record."""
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
    elif group == "Azure Linux":
        rid = re.sub(r"^(CBLMARINER:|AZL-)", "AZL-", rid)
    elif group == "CloudLinux":
        rid = rid.replace(":", "-")
    return group, rid


VULNERS_AUDIT_URL = "https://vulners.com/api/v4/audit/cve"
AUDIT_CACHE_BASENAME = "vulners_audit_cache.json"
AUDIT_CACHE_MAX_AGE_H = 24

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
    require_local_mode("Vulners audit/cve")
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
    from a cache entry younger than ``max_age_h`` or the API."""
    require_local_mode("Vulners audit/cve")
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


def fetch_cve_document(cve_id, max_age_h=AUDIT_CACHE_MAX_AGE_H):
    """The live Vulners document for one CVE (``GET /api/v3/search/id/?id=``),
    cached in DATA_DIR."""
    require_local_mode("Vulners search/id")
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


VULNERS_SEARCH_LUCENE_URL = "https://vulners.com/api/v3/search/lucene/"
VULNERSOSV_CACHE_BASENAME = "vulners_vulnersosv_cache.json"
VULNERSOSV_FIELDS = ["id", "cvelist", "href", "snapshot_date", "baseAffectedLibrary", "transitiveAffectedLibraries"]
VULNERSOSV_MAX_DOCS = 2000
VULNERSOSV_REGISTRIES = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "cargo": "crates.io"}


def fetch_vulnersosv(cve_id, max_age_h=AUDIT_CACHE_MAX_AGE_H):
    """The ``vulnersosv`` records naming one CVE (``type:vulnersosv AND
    cvelist:<id>``), trimmed to ``VULNERSOSV_FIELDS``; cached in DATA_DIR."""
    require_local_mode("Vulners vulnersosv search")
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
    if lib.get("version"):
        return str(lib["version"])
    lo, hi = lib.get("versionStartIncluding"), lib.get("versionEndIncluding") or lib.get("versionEndExcluding")
    if lo and hi:
        return f"{lo} – {hi}" if lib.get("versionEndIncluding") else f"{lo} – <{hi}"
    if hi:
        return f"≤ {hi}" if lib.get("versionEndIncluding") else f"< {hi}"
    return f"≥ {lo}" if lo else "any"


def library_dependents(result):
    """Per affected library from a ``fetch_vulnersosv`` result, the distinct
    packages that depend on it."""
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


PYPI_JSON_URL = "https://pypi.org/pypi/{}/json"
PYPI_CACHE_BASENAME = "pypi_project_cache.json"
LIBDEPS_STATES = {
    "pinned": "current release pins an affected version itself",
    "held": "current release held by another package's pin",
    "admits": "current release admits a fixed build",
    "left_after": "left the affected range after the fix",
    "left_before": "left the affected range before the fix",
    "unknown": "current release in range, route not in the metadata",
}


def fetch_pypi_projects(names, max_age_h=AUDIT_CACHE_MAX_AGE_H):
    """PyPI's JSON for each of ``names``, cached in DATA_DIR."""
    require_local_mode("PyPI project metadata")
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
    """Classify each PyPI dependent in a ``fetch_vulnersosv`` result by what its
    current PyPI release does (``LIBDEPS_STATES``)."""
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

    base_info = {}
    for b in base_names:
        top = ends(b)
        after = [(v, day) for v, day in releases(b) if not v.is_prerelease and top is not None and v > top
                 and not affected(b, v)]
        base_info[b] = {"fixed": str(after[0][0]) if after else None, "fixed_on": after[0][1] if after else None}
    fix_day = min((i["fixed_on"] for i in base_info.values() if i["fixed_on"]), default=None)

    def best(name, spec):
        vs = [v for v, _ in releases(name) if spec.contains(v, prereleases=True)]
        final = [v for v in vs if not v.is_prerelease]
        return max(final or vs, default=None)

    by_name, busy = {}, set()

    def clear(name, spec):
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
    """NVD's vulnerable ``cpeMatch`` entries from a Vulners CVE document."""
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
    """Expand an ``audit/cve`` ``distro`` array into ``(family, release)`` pairs."""
    toks = [t for t in (distro or []) if t]
    if not toks:
        return []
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
    """Fixed downstream builds of the CPE's own product that NVD's version
    ranges still match as vulnerable (backports keeping an older upstream version)."""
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
    cleaned = cpe_product.replace("\\", "")
    cleaned = re.sub(r"(_installed_on_.*|_for_(?:arm64|x64|x86)-based_systems)$", "", cleaned)
    words = cleaned.replace("_version_", "_").split("_")
    out = [_FANOUT_VENDOR_WORDS.get(w, w) for w in words]
    return " ".join(w for w in out if w)


def _audit_is_fix(rng):
    return any(
        (s := part.strip()).startswith("<") and not s.startswith("<=") and s != "<0"
        for part in str(rng or "").split(",")
    )


def _fanout_route_advisory(adv_id):
    rid = str(adv_id or "").upper()
    rid = rid[4:] if rid.startswith("OSV:") else rid
    mr = _FANOUT_RHSA.match(rid)
    if mr:
        return mr.group(1)
    rid = re.sub(r"^DEBIAN:", "", rid)
    rid = re.sub(r":[0-9A-F]{5}$", "", rid)
    return rid


def fanout_packages(audit_result):
    """Downstream package updates per product, from an ``audit/cve`` result."""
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
        "packages": [n for n, _ in sorted(r["packages"].items(), key=lambda kv: (-kv[1], len(kv[0]), kv[0]))],
    } for product, r in per.items()]
    rows.sort(key=lambda r: (-r["updates"], r["product"]))
    totals = {"updates": len(all_updates), "products": len(rows), "releases": len(all_releases),
              "advisories": len(all_advisories),
              "vendor_updates": sum(r["updates"] for r in rows if r["kind"] == "vendor")}
    return rows, totals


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
