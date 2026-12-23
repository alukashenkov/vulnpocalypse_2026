"""Shared runtime mode switch between published site builds and local runs.

Published site builds (``python -m src``) read only the Vulners ``cve`` archive
plus the small feeds required by the page charts (CISA KEV, cve.org CNA roster,
official CVE records for unresolved assigner addresses). Local runs enable
slides, CSVs, experiments, and local-only data sources (EPSS feeds, Vulners
``audit/cve`` / ``search/id`` / ``vulnersosv``, PyPI metadata). Every local-only
fetcher calls :func:`require_local_mode` so a site build that accidentally
reaches one fails loudly.
"""

_LOCAL_MODE = False


def is_local_mode() -> bool:
    return _LOCAL_MODE


def set_local_mode(enabled: bool) -> None:
    global _LOCAL_MODE
    _LOCAL_MODE = bool(enabled)


def require_local_mode(what: str) -> None:
    if not _LOCAL_MODE:
        raise RuntimeError(
            f"{what} is a local-only data source; the site build must not fetch it "
            "(see configure_local_run)."
        )
