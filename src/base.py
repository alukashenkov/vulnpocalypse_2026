"""Dashboard contract shared by every dashboard module.

A dashboard is any object with a ``name`` and a ``generate(archive_path, out_dir)``
method that writes its chart PNGs into ``out_dir`` and returns a :class:`DashboardResult`.
The orchestrator (``src.__main__``) runs every registered dashboard against a single
downloaded archive and builds the site from the returned results.
"""
from dataclasses import dataclass, field
from typing import List


@dataclass
class DashboardResult:
    """What a dashboard hands back to the site builder.

    Attributes:
        slug: short id used for anchors / filenames (e.g. ``"monthly"``).
        title: human heading shown on the page.
        blurb: the dashboard's intro prose, shown as a lead paragraph on the page.
        charts: chart entries in display order. Each is a dict with ``file`` (a
            path inside ``out_dir``, referenced by basename from the HTML) and
            four optional keys: ``caption`` (prose shown above the image),
            ``anchor`` (short stable id for the chart's own link — the page turns
            it into ``#<slug>-<anchor>``; derived from the filename if omitted)
            ``label`` (short chart name used in the section's jump list and
            the image alt text; the jump list is skipped for charts without one)
            and ``group`` (the jump-list line the label goes on; consecutive
            charts sharing a group share a line, and charts without one share
            an unheaded line).
        report_text: the dashboard's aligned-table report as a plain string, shown
            verbatim in a ``<pre>`` block on the tables page. For the monthly
            dashboard this is the same content the old console report produced.
    """

    slug: str
    title: str
    blurb: str
    charts: List[dict] = field(default_factory=list)
    intro_sections: List[dict] = field(default_factory=list)
    outro_sections: List[dict] = field(default_factory=list)
    report_text: str = ""
    footer_note: str = ""


class Dashboard:
    """Base class documenting the interface. Subclasses set ``slug``/``title`` and
    implement :meth:`generate`."""

    slug: str = ""
    title: str = ""

    def generate(self, archive_path: str, out_dir: str) -> DashboardResult:
        raise NotImplementedError
