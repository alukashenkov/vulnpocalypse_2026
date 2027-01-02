"""Shared plumbing for the dashboard site: config, the one-per-run archive
download, and the static-HTML site builders.

No ``tqdm`` and no hard ``python-dotenv`` dependency — configuration is read from
environment variables (``DATA_DIR``, ``VULNERS_API_KEY``, ``SITE_DIR``); a local
``.env`` is loaded only as a convenience if ``python-dotenv`` happens to be
installed. This keeps the published dependency list minimal and makes CI runs
depend on nothing but the injected secret + env.

``ijson`` (already required to read the archive) and stdlib ``sqlite3`` are
imported lazily, only when ``collection-update`` deltas actually have to be
merged.
"""
import html
import json
import os
import re
import shutil
import sys
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    import orjson as _orjson
except ImportError:
    _orjson = None

ARCHIVE_BASENAME = "vulners_archive_cve.json"


def archive_basename(collection):
    """``vulners_archive_<collection>.json`` — the name both downloaders use."""
    return f"vulners_archive_{collection}.json"
COLLECTION_URL = "https://vulners.com/api/v4/archive/collection/"
UPDATE_URL = "https://vulners.com/api/v4/archive/collection-update/"
STATE_URL = "https://vulners.com/api/v4/archive/collection-state/"

# collection-update states how many documents its payload holds in this response
# header (undocumented; observed 2026-10-30 to match the payload exactly, ``0``
# for an empty window, whose body is a gzipped ``[]`` rather than nothing).
UPDATE_COUNT_HEADER = "x-total-count"

# How much of the published archive's stream is pulled to read its first
# document. Documents run to a few tens of KB; a megabyte is slack, and the
# connection is dropped the moment the head parses.
PUBLISHED_HEAD_MAX_BYTES = 4 * 1024 * 1024

# Server-enforced: collection-update rejects an `after` earlier than this with a
# 400. An archive further behind than this cannot be patched at all — clamping
# `after` forward would silently drop every update in between, so the only honest
# way to close the gap is a full re-download.
MAX_UPDATE_LOOKBACK = timedelta(hours=25)
# Kept clear of the 25h boundary so a slow run cannot drift across it mid-flight.
UPDATE_LOOKBACK_SAFETY = timedelta(minutes=30)
# Slack applied to a foreign/legacy archive's mtime, to absorb clock skew.
MTIME_WATERMARK_MARGIN = timedelta(hours=1)
# Deltas only carry documents that were modified; nothing tells us about ones the
# publisher dropped. A periodic full snapshot bounds that drift.
MAX_SNAPSHOT_AGE = timedelta(days=7)

# ``<archive>.state.json`` belongs to vuln_data_vulners_archive_downloader.py,
# which keeps its own resume watermark there. Two writers on one path clobbered
# each other's schema once already, so this module writes its own sidecar and
# only ever *reads* the downloader's as a fallback.
SITE_STATE_SUFFIX = ".site-state.json"
DOWNLOADER_STATE_SUFFIX = ".state.json"

# The merge writes each document compactly, one per line, as the CDN serves
# them; ``indent=4`` once grew a 21 GB snapshot to 35 GB. Readers
# stream with ijson, so the layout is not part of the format.
_COMPACT = (",", ":")
_IO_BUFFER_BYTES = 4 * 1024 * 1024

# Keep typical delta payloads (≤ 256 MB serialized) in RAM to avoid SQLite I/O;
# spill transparently to an unjournaled temp SQLite DB if a delta is larger.
_STAGE_MEM_LIMIT_BYTES = 256 * 1024 * 1024

# Byte-level prefilter for single-line JSON objects in ``_apply_updates``:
# matches ``"id": "<value><quote-or-backslash>`` using a non-backtracking char
# class; a hit (or an escaped value) is verified with full JSON decoding of that
# line so nested ``"id"`` fields never cause false replacements.
_ID_VALUE_RE = re.compile(rb'"id"\s*:\s*"([^"\\]*)(["\\])')

# Read small collection-update payloads in one C call instead of streaming ijson.
_FAST_UPDATE_LOAD_MAX_BYTES = 64 * 1024 * 1024

# How often the merge reports progress, in documents (no tqdm here).
_MERGE_PROGRESS_EVERY = 100_000


def _dumps_compact_bytes(obj):
    if _orjson is not None:
        return _orjson.dumps(obj)
    return json.dumps(obj, separators=_COMPACT).encode("utf-8")


def _loads_bytes(raw):
    if _orjson is not None:
        return _orjson.loads(raw)
    return json.loads(raw)


class _DecimalEncoder(json.JSONEncoder):
    """ijson yields JSON numbers as ``Decimal``; re-serialise them as floats."""

    def default(self, obj):
        if isinstance(obj, Decimal):
            return float(obj)
        return super().default(obj)


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
def load_local_env():
    """Load a local ``.env`` if ``python-dotenv`` is available. No-op otherwise.

    CI relies on real environment variables, so dotenv is purely a local-dev
    nicety and is never a required dependency.
    """
    try:
        from dotenv import load_dotenv, find_dotenv  # type: ignore
    except ImportError:
        return
    env_file = find_dotenv(usecwd=True)
    if env_file:
        load_dotenv(env_file)
        print(f"Loaded local .env from {os.path.abspath(env_file)}")


def get_api_key():
    key = os.getenv("VULNERS_API_KEY")
    if not key:
        print("Error: VULNERS_API_KEY is not set (env var or local .env).")
        sys.exit(1)
    return key


def get_data_dir():
    return os.path.abspath(os.getenv("DATA_DIR") or os.getcwd())


def get_site_dir():
    return os.path.abspath(os.getenv("SITE_DIR") or os.path.join(os.getcwd(), "site"))


# --------------------------------------------------------------------------- #
# Archive download (single snapshot; no incremental merge machinery)
# --------------------------------------------------------------------------- #
def _is_json_file_complete(path):
    """Cheap completeness check: last non-whitespace byte is ``]``/``}``."""
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return False
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            read = min(size, 1024)
            f.seek(size - read)
            chunk = f.read(read).decode("utf-8", errors="ignore").strip()
        return bool(chunk) and chunk[-1] in ("]", "}")
    except (OSError, ValueError):
        return False


def _to_dt(value):
    """Parse a Vulners ISO timestamp ('...Z' or '...+00:00') into an aware datetime."""
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _archive_head_watermark(path):
    """``timestamps.updated`` of the archive's first document.

    Published archives are sorted newest-modified-first, so the head document is
    a freshly-downloaded snapshot's high-water mark and therefore its correct
    resume point — the ``collection-state`` cursor is not: it drifts forward on
    its own while the published file stands still. Only meaningful on a pristine
    download; once deltas are merged the head means nothing.

    Decodes exactly one object with ``raw_decode`` rather than hunting for a
    ``},`` delimiter, which lands inside a nested object on almost every real
    document.
    """
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            chunk = f.read(1024 * 1024)
        head, _ = json.JSONDecoder().raw_decode(chunk.lstrip().lstrip("[").lstrip())
    except (OSError, ValueError) as e:
        print(f"Note: could not read archive head ({e}).")
        return None
    return _to_dt((head.get("timestamps") or {}).get("updated") or head.get("modified"))


def _read_state(path, suffix):
    try:
        with open(path + suffix, "r", encoding="utf-8") as f:
            state = json.load(f)
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def _read_watermark(path):
    """What the local archive is known to be complete through: ``(dt|None, source)``.

    This has to be recorded locally rather than recovered from either end: after
    a merge the archive is no longer sorted newest-first (updated documents stay
    put, new ones are appended), so its head proves nothing, and the published
    cursor describes the server rather than this copy.
    """
    saved = _to_dt(_read_state(path, SITE_STATE_SUFFIX).get("cursor"))
    if saved:
        return saved, "saved state"

    # No sidecar of our own — the standalone downloader writes the same archive
    # and may have left one describing this very file.
    saved = _to_dt(_read_state(path, DOWNLOADER_STATE_SUFFIX).get("cursor"))
    if saved:
        return saved, "downloader state"

    # Nothing recorded at all. The mtime is refreshed at the end of every
    # successful run, so it is a fair proxy; back it off to absorb clock skew.
    try:
        mtime = datetime.fromtimestamp(os.path.getmtime(path), tz=timezone.utc)
        return mtime - MTIME_WATERMARK_MARGIN, "archive mtime (no saved state)"
    except OSError:
        return None, "unknown"


def _write_watermark(path, dt, source, downloaded=None):
    """Record the resume point, preserving the snapshot date unless given a new one."""
    if not dt:
        return
    state = _read_state(path, SITE_STATE_SUFFIX)
    state.update({"cursor": dt.isoformat(), "source": source})
    if downloaded:
        state["downloaded"] = downloaded.isoformat()
    try:
        with open(path + SITE_STATE_SUFFIX, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
    except OSError as e:
        print(f"Warning: could not save resume state ({e}); next run looks further back.")


def _robust_session():
    session = requests.Session()
    retry = Retry(
        total=5,
        backoff_factor=2,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET"],
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


def _stream_gzip_to(session, url, params, headers, dest, timeout):
    """Stream a gzipped endpoint straight to ``dest``, decompressing as it goes.

    The archive is multi-GB, so it never lands in memory whole. Returns the
    number of decompressed bytes written and the response headers.
    """
    with session.get(
        url, params=params, headers=headers, stream=True, timeout=timeout
    ) as r:
        r.raise_for_status()
        decompressor = zlib.decompressobj(wbits=zlib.MAX_WBITS | 16)
        with open(dest, "wb", buffering=_IO_BUFFER_BYTES) as f:
            for chunk in r.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    f.write(decompressor.decompress(chunk))
            f.write(decompressor.flush())
        return os.path.getsize(dest), r.headers


def _update_count(response_headers):
    """The document count collection-update announces, or ``None`` if absent."""
    try:
        return int(response_headers.get(UPDATE_COUNT_HEADER))
    except (TypeError, ValueError):
        return None


def _published_archive_head(session, headers, collection="cve"):
    """The first document of the published CDN archive, or ``None``.

    Published archives are sorted newest-modified-first, so their first document
    is the newest record the snapshot holds. Nothing else says this: the
    ``collection-state`` cursor drifts forward on its own while the published
    file stands still, and ``upload_time`` dates the build, not its contents.

    The archive is multi-GB, so the stream is decompressed chunk by chunk and
    dropped the moment one document decodes — a megabyte or so off the front,
    written nowhere. The call still costs 100 wallet credits, the same as a full
    snapshot (charged on the redirect to the CDN).
    """
    decoder = json.JSONDecoder()
    with session.get(
        COLLECTION_URL, params={"type": collection}, headers=headers,
        stream=True, timeout=(10, 60),
    ) as r:
        r.raise_for_status()
        decompressor = zlib.decompressobj(wbits=zlib.MAX_WBITS | 16)
        buf = ""
        for chunk in r.iter_content(chunk_size=256 * 1024):
            if not chunk:
                continue
            buf += decompressor.decompress(chunk).decode("utf-8", errors="ignore")
            start = buf.find("{")
            if start >= 0:
                try:
                    # raw_decode stops at the end of the first object rather than
                    # hunting for a "}," delimiter, which lands inside a nested
                    # object on almost every real document.
                    head, _ = decoder.raw_decode(buf[start:])
                    return head
                except ValueError:
                    pass  # document still incomplete — read more
            if len(buf) > PUBLISHED_HEAD_MAX_BYTES:
                return None
    return None


def _report_published_archive(session, headers, watermark, now, collection="cve", emit=print):
    """Print what the CDN is publishing right now, against this local copy.

    The watermark line above says how current *this* archive is; it cannot say
    how current the published one is, which is what decides whether a full
    re-download would even gain anything over the deltas about to be applied.
    A snapshot is already hours stale when served, and archives are rebuilt
    several times a day, so the two numbers move independently.

    Purely a report, and never fatal: a failure costs the line and nothing else.
    collection-state is free; reading the head costs 100 wallet credits.
    """
    try:
        r = session.get(STATE_URL, params={"type": collection}, headers=headers, timeout=30)
        r.raise_for_status()
        state = r.json().get("result") or {}
    except Exception as e:  # noqa: BLE001 - a missing report must not stop the run
        state = {}
        emit(f"Note: collection-state unavailable ({e}).")

    try:
        head = _published_archive_head(session, headers, collection)
    except Exception as e:  # noqa: BLE001 - ditto
        head = None
        emit(f"Note: could not read the published archive's newest record ({e}).")

    newest = None
    if head:
        newest = _to_dt((head.get("timestamps") or {}).get("updated") or head.get("modified"))

    bits = []
    if newest:
        lag = (now - newest).total_seconds() / 3600
        behind_local = (watermark - newest).total_seconds() / 3600 if watermark else None
        bits.append(
            f"newest record {head.get('id') or '?'} modified {newest.isoformat()} "
            f"({lag:.1f}h behind now"
            + (
                f", {abs(behind_local):.1f}h {'behind' if behind_local >= 0 else 'ahead of'} this copy)"
                if behind_local is not None else ")"
            )
        )
    elif head:
        bits.append(f"newest record {head.get('id') or '?'} carries no modification date")
    else:
        bits.append("newest record unreadable")
    # The cursor is deliberately not reported: it describes the server's position,
    # not the published file, and reading it as the archive's age has bitten
    # before. upload_time is the CDN object's Last-Modified exactly.
    if state.get("upload_time"):
        bits.append(f"built {state['upload_time']}")
    if state.get("total_docs"):
        bits.append(f"{int(state['total_docs']):,} docs")
    emit("Published CDN archive: " + "; ".join(bits))


def _ijson_array_prefix(path):
    """The ijson prefix of the first array in a response ('item', 'data.items.item', …)."""
    import ijson

    with open(path, "rb") as f:
        for prefix, event, _ in ijson.parse(f):
            if event == "start_array":
                return prefix + ".item" if prefix else "item"
    return "item"


def _merge_raw_lines(
    old_path, tmp_path, updated_ids, updated_id_bytes, fetch_replacement, iter_remaining
):
    """Fast streaming byte-line merge for compact 1-doc-per-line JSON arrays.

    Unchanged documents are copied as raw bytes without JSON decoding or
    re-serialization; only lines containing a candidate ``"id"`` match (or
    escaped ``"id"`` bytes) are parsed to verify the exact top-level ``id``.
    Returns ``(modified, added, total)`` on success, or ``None`` if the file is
    not in 1-doc-per-line array layout (caller falls back to ijson).
    """
    seen_ids = set()
    modified = added = total = 0
    id_findall = _ID_VALUE_RE.findall

    with (
        open(old_path, "rb", buffering=_IO_BUFFER_BYTES) as old_f,
        open(tmp_path, "wb", buffering=_IO_BUFFER_BYTES) as new_f,
    ):
        # First non-empty line must be the opening '[' alone on its line.
        for line in old_f:
            s = line.strip()
            if not s:
                continue
            if s != b"[":
                return None
            break
        else:
            return None

        new_f.write(b"[\n")
        first = True
        closed = False

        for line in old_f:
            s = line.strip()
            if not s:
                continue
            if s == b"]":
                closed = True
                break
            if s.endswith(b","):
                s = s[:-1].rstrip()
            if not (s.startswith(b"{") and s.endswith(b"}")):
                return None

            replacement = None
            if total == 0:
                # Validate that line 1 is genuinely a single JSON object.
                try:
                    doc = _loads_bytes(s)
                except ValueError:
                    return None
                if not isinstance(doc, dict):
                    return None
                top_id = doc.get("id")
                if isinstance(top_id, str) and top_id in updated_ids and top_id not in seen_ids:
                    replacement = fetch_replacement(top_id)
                    seen_ids.add(top_id)
                    modified += 1
            else:
                # Candidate check: parse only if any "id" value matches an updated id
                # (or uses JSON escapes that could decode to one).
                maybe = False
                for val, term in id_findall(s):
                    if term == b"\\" or val in updated_id_bytes:
                        maybe = True
                        break
                if not maybe and b"\\u0069" in s:
                    maybe = True
                if maybe:
                    try:
                        doc = _loads_bytes(s)
                    except ValueError:
                        return None
                    if not isinstance(doc, dict):
                        return None
                    top_id = doc.get("id")
                    if isinstance(top_id, str) and top_id in updated_ids and top_id not in seen_ids:
                        replacement = fetch_replacement(top_id)
                        seen_ids.add(top_id)
                        modified += 1

            if not first:
                new_f.write(b",\n")
            new_f.write(replacement if replacement is not None else s)
            first = False
            total += 1
            if total % _MERGE_PROGRESS_EVERY == 0:
                print(f"  … {total:,} documents merged", flush=True)

        if not closed:
            return None
        # Reject trailing garbage after closing ']'.
        for trailing in old_f:
            if trailing.strip():
                return None

        for data in iter_remaining(seen_ids):
            if not first:
                new_f.write(b",\n")
            new_f.write(data)
            first = False
            total += 1
            added += 1
        new_f.write(b"\n]")

    return modified, added, total


def _apply_updates(path, update_file):
    """Merge a ``collection-update`` payload into the archive in place.

    Typical deltas are staged in memory (up to ``_STAGE_MEM_LIMIT_BYTES``) and
    spill to an unjournaled temporary SQLite table if larger, keeping memory
    bounded on arbitrarily large payloads. Compact 1-doc-per-line archives are
    merged via raw byte-line passthrough (parsing only candidate updated lines);
    any other JSON layout falls back to streaming ``ijson``.

    Returns ``(modified, added, total, max_updated_dt)``; ``max_updated_dt`` is the
    newest modification actually applied and is the only value the watermark may
    advance to. Raises on failure, leaving the original archive untouched.
    """
    import ijson

    db_path = path + ".updates.db"
    tmp_path = path + ".merge.tmp"
    db_sidecars = (db_path, db_path + "-journal", db_path + "-wal", db_path + "-shm")
    for leftover in (*db_sidecars, tmp_path):
        if os.path.exists(leftover):
            os.remove(leftover)

    conn = None
    cur = None
    mem_updates = {}
    staged_bytes = 0
    staged = 0
    max_dt = None

    def _open_spill_db():
        nonlocal conn, cur, mem_updates
        import sqlite3

        conn = sqlite3.connect(db_path)
        conn.execute("PRAGMA synchronous = OFF")
        conn.execute("PRAGMA journal_mode = OFF")
        conn.execute("PRAGMA temp_store = MEMORY")
        conn.execute("PRAGMA cache_size = -65536")
        conn.execute("CREATE TABLE updates (id TEXT PRIMARY KEY, data BLOB)")
        cur = conn.cursor()
        if mem_updates:
            cur.executemany(
                "INSERT OR REPLACE INTO updates (id, data) VALUES (?, ?)",
                mem_updates.items(),
            )
            mem_updates = None

    try:
        def _iter_update_items():
            if os.path.getsize(update_file) <= _FAST_UPDATE_LOAD_MAX_BYTES:
                try:
                    with open(update_file, "rb") as uf:
                        raw_upd = _loads_bytes(uf.read())
                    if isinstance(raw_upd, list):
                        return iter(raw_upd)
                except ValueError:
                    pass
            prefix = _ijson_array_prefix(update_file)

            def _stream():
                with open(update_file, "rb", buffering=_IO_BUFFER_BYTES) as uf:
                    yield from ijson.items(uf, prefix, use_float=True)

            return _stream()

        for item in _iter_update_items():
            if not isinstance(item, dict):
                continue
            doc_id = item.get("id")
            if not doc_id:
                continue
            payload = _dumps_compact_bytes(item)
            if conn is None:
                prev = mem_updates.get(doc_id)
                staged_bytes += len(payload) - (len(prev) if prev is not None else 0)
                mem_updates[doc_id] = payload
                if staged_bytes > _STAGE_MEM_LIMIT_BYTES:
                    _open_spill_db()
            else:
                cur.execute(
                    "INSERT OR REPLACE INTO updates (id, data) VALUES (?, ?)",
                    (doc_id, payload),
                )
            staged += 1
            item_dt = _to_dt(
                (item.get("timestamps") or {}).get("updated") or item.get("modified")
            )
            if item_dt and (max_dt is None or item_dt > max_dt):
                max_dt = item_dt
            if conn is not None and staged % 10_000 == 0:
                conn.commit()
        if conn is not None:
            conn.commit()

        if staged == 0:
            return 0, 0, 0, None

        print(f"Merging {staged:,} updated documents into the archive ...")

        if conn is None:
            updated_ids = set(mem_updates)

            def fetch_replacement(doc_id):
                return mem_updates[doc_id]

            def iter_remaining(seen_ids):
                for doc_id, data in mem_updates.items():
                    if doc_id not in seen_ids:
                        yield data
        else:
            updated_ids = {row[0] for row in conn.execute("SELECT id FROM updates")}

            def fetch_replacement(doc_id):
                cur.execute("SELECT data FROM updates WHERE id = ?", (doc_id,))
                row = cur.fetchone()
                return row[0] if row else None

            def iter_remaining(seen_ids):
                for doc_id, data in conn.execute("SELECT id, data FROM updates"):
                    if doc_id not in seen_ids:
                        yield data

        # Enable raw-line fast path whenever all updated IDs are plain strings.
        can_raw = all(isinstance(k, str) for k in updated_ids)
        result = None
        if can_raw:
            updated_id_bytes = set()
            for k in updated_ids:
                raw_k = k.encode("utf-8")
                updated_id_bytes.add(raw_k)
                # Also include JSON-escaped form if the ID has special chars.
                if "\\" in k or '"' in k or not k.isascii():
                    updated_id_bytes.add(json.dumps(k)[1:-1].encode("utf-8"))
            result = _merge_raw_lines(
                path, tmp_path, updated_ids, updated_id_bytes, fetch_replacement, iter_remaining
            )

        if result is not None:
            modified, added, total = result
        else:
            seen_ids = set()
            modified = added = total = 0
            with (
                open(path, "rb", buffering=_IO_BUFFER_BYTES) as old_f,
                open(tmp_path, "wb", buffering=_IO_BUFFER_BYTES) as new_f,
            ):
                new_f.write(b"[\n")
                first = True
                for item in ijson.items(old_f, "item", use_float=True):
                    doc_id = item.get("id")
                    if not first:
                        new_f.write(b",\n")
                    if doc_id in updated_ids and doc_id not in seen_ids:
                        new_f.write(fetch_replacement(doc_id))
                        seen_ids.add(doc_id)
                        modified += 1
                    else:
                        new_f.write(_dumps_compact_bytes(item))
                    first = False
                    total += 1
                    if total % _MERGE_PROGRESS_EVERY == 0:
                        print(f"  … {total:,} documents merged", flush=True)

                for data in iter_remaining(seen_ids):
                    if not first:
                        new_f.write(b",\n")
                    new_f.write(data)
                    first = False
                    total += 1
                    added += 1
                new_f.write(b"\n]")

        if not _is_json_file_complete(tmp_path):
            raise ValueError("merged archive failed the completeness check")
        os.replace(tmp_path, path)
        return modified, added, total, max_dt
    finally:
        if conn is not None:
            conn.close()
        for leftover in (*db_sidecars, tmp_path, update_file):
            if os.path.exists(leftover):
                try:
                    os.remove(leftover)
                except OSError:
                    pass


def _download_snapshot(session, path, headers, collection="cve"):
    """Fetch the full ``archive/collection`` snapshot and return its watermark."""
    print(f"Downloading {collection} collection snapshot to {path} ...")
    start = time.time()
    size, _ = _stream_gzip_to(
        session, COLLECTION_URL, {"type": collection}, headers, path, timeout=(10, 300)
    )
    if not _is_json_file_complete(path):
        print("Error: downloaded archive failed the completeness check.")
        sys.exit(1)
    print(f"Downloaded archive ({size / 1024 ** 3:.2f} GB) in {time.time() - start:.1f}s.")

    watermark = _archive_head_watermark(path)
    _write_watermark(
        path, watermark, "archive head", downloaded=datetime.now(timezone.utc)
    )
    return watermark


def _reusable_watermark(path, oldest_allowed_after):
    """The resume point of a usable local archive, or ``None`` if it must be refetched.

    Deletes the archive in the cases it returns ``None`` for, so the caller can
    simply download a fresh one.
    """
    if not os.path.exists(path):
        return None

    def discard(reason):
        print(f"{reason} Re-downloading the full snapshot ...")
        try:
            os.remove(path)
        except OSError as e:
            print(f"Failed to remove stale archive: {e}")
        return None

    if not _is_json_file_complete(path):
        return discard(f"Existing archive at {path} is incomplete.")

    downloaded = _to_dt(_read_state(path, SITE_STATE_SUFFIX).get("downloaded"))
    if downloaded and datetime.now(timezone.utc) - downloaded > MAX_SNAPSHOT_AGE:
        age_days = (datetime.now(timezone.utc) - downloaded).days
        return discard(
            f"Snapshot underneath the archive is {age_days} days old; deltas only "
            "carry modified documents, never removals."
        )

    watermark, source = _read_watermark(path)
    if watermark is None or watermark < oldest_allowed_after:
        behind = (
            "of unknown age"
            if watermark is None
            else f"{(datetime.now(timezone.utc) - watermark).total_seconds() / 3600:.1f}h behind"
        )
        return discard(
            f"Local archive is {behind}, past the "
            f"{MAX_UPDATE_LOOKBACK.total_seconds() / 3600:.0f}h collection-update window."
        )

    print(f"Reusing existing archive: {path} (resume point from {source})")
    return watermark


def download_archive_once(collection="cve"):
    """Ensure a current archive of ``collection`` (the site needs only ``cve``)
    exists in ``DATA_DIR`` as ``vulners_archive_<collection>.json``, and return
    its path.

    A complete local archive within the 25h ``collection-update`` window is kept
    and patched with deltas; anything older, missing, or corrupt is refetched as a
    full ``archive/collection`` snapshot first. Either way the run ends with a
    ``collection-update`` pass, so even a snapshot straight off the CDN is topped
    up to the second — published archives are rebuilt only a few times a day and
    are hours stale by the time they are served.

    A failed delta pass is not fatal: the archive is left as it stands and the
    watermark does not move, so the next run retries the same window.
    """
    data_dir = get_data_dir()
    os.makedirs(data_dir, exist_ok=True)
    path = os.path.join(data_dir, archive_basename(collection))

    headers = {"X-Api-Key": get_api_key(), "Accept-Encoding": "gzip"}
    now = datetime.now(timezone.utc)
    oldest_allowed_after = now - MAX_UPDATE_LOOKBACK + UPDATE_LOOKBACK_SAFETY

    session = _robust_session()
    try:
        watermark = _reusable_watermark(path, oldest_allowed_after)
        if watermark is None:
            watermark = _download_snapshot(session, path, headers, collection)
        if watermark is None:
            # Only reachable if the fresh snapshot's head would not parse; the
            # widest legal window re-applies more than needed, which is harmless.
            watermark = oldest_allowed_after
            print("Resume point unreadable; falling back to the widest legal window.")

        # Whole seconds widen the window slightly. Re-applying a few documents is
        # idempotent; rounding the other way would skip them.
        after = watermark.strftime("%Y-%m-%dT%H:%M:%S")
        print(
            f"Archive complete through {watermark.isoformat()} "
            f"({(now - watermark).total_seconds() / 3600:.1f}h behind); "
            f"fetching updates after {after} ..."
        )
        # Overlap the published-archive report with the delta download (each
        # uses its own requests.Session), buffering the report's lines so stdout
        # order stays identical without touching global sys.stdout.
        def _run_report_bg():
            lines = []
            bg_session = _robust_session()
            try:
                _report_published_archive(
                    bg_session, headers, watermark, now, collection, emit=lines.append
                )
            finally:
                bg_session.close()
            return lines

        update_file = path + ".update.tmp"
        start = time.time()
        try:
            with ThreadPoolExecutor(max_workers=1) as report_pool:
                report_fut = report_pool.submit(_run_report_bg)
                try:
                    size, response_headers = _stream_gzip_to(
                        session,
                        UPDATE_URL,
                        {"type": collection, "after": after},
                        headers,
                        update_file,
                        timeout=(10, 120),
                    )
                finally:
                    for line in report_fut.result():
                        print(line)
            announced = _update_count(response_headers)
            print(
                "collection-update: "
                + (f"{announced:,} documents" if announced is not None
                   else f"no {UPDATE_COUNT_HEADER} header")
                + f" after {after} ({size / 1024 ** 2:.1f} MB) "
                f"in {time.time() - start:.1f}s."
            )
            if size == 0 or announced == 0:
                print("No updates published since the resume point.")
                _write_watermark(path, watermark, "unchanged")
                os.remove(update_file)
            else:
                modified, added, total, max_dt = _apply_updates(path, update_file)
                if announced is not None and modified + added != announced:
                    print(
                        f"Note: {UPDATE_COUNT_HEADER} announced {announced:,} documents; "
                        f"the payload held {modified + added:,} distinct ids."
                    )
                if modified or added:
                    if max_dt and max_dt > watermark:
                        watermark = max_dt
                    _write_watermark(path, watermark, "collection-update")
                    print(
                        f"Applied updates in {time.time() - start:.1f}s: "
                        f"{modified:,} modified, {added:,} new, {total:,} documents total."
                    )
                else:
                    print("Update payload contained no documents.")
                    _write_watermark(path, watermark, "unchanged")
        except Exception as e:  # noqa: BLE001 - a stale archive still builds a site
            print(f"Warning: could not apply collection-update deltas ({e}).")
            print("Continuing with the archive as it stands; watermark not advanced.")
            for leftover in (update_file, path + ".merge.tmp", path + ".updates.db"):
                if os.path.exists(leftover):
                    try:
                        os.remove(leftover)
                    except OSError:
                        pass
    finally:
        session.close()

    # Mark the archive as checked just now, for anything that reads its mtime.
    os.utime(path, None)
    return path


# --------------------------------------------------------------------------- #
# Site builders (plain HTML strings — no templating dependency)
# --------------------------------------------------------------------------- #
_PAGE_CSS = """
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { margin: 0; font: 16px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
.wrap { max-width: 1100px; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
header h1 { margin: 0 0 .25rem; font-size: 1.9rem; }
.meta { color: #888; font-size: .9rem; margin-bottom: 2rem; }
section { margin: 0 0 3rem; }
section h2 { font-size: 1.4rem; margin: 0 0 .5rem; border-bottom: 1px solid rgba(128,128,128,.3); padding-bottom: .35rem; }
.blurb { color: inherit; opacity: .85; margin: .5rem 0 1.25rem; }
.intro { font-size: 1.12rem; line-height: 1.7; opacity: .92; margin: .5rem 0 0; }
hr.sep { border: none; border-top: 1px solid rgba(128,128,128,.28); margin: 2.5rem 0; }
figure { margin: 0; }
figcaption { margin-bottom: 1rem; opacity: .82; line-height: 1.6; }
/* Anchored jumps land below the top edge instead of flush against it. */
section, figure, .outro { scroll-margin-top: 1.5rem; }
a.permalink { margin-left: .35rem; text-decoration: none; opacity: .45; font-weight: 600; }
a.permalink:hover, a.permalink:focus { opacity: 1; }
code { font: .9em/1 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; padding: .12em .35em; border-radius: 4px; background: rgba(128,128,128,.14); }
.outro h2 { font-size: 1.35rem; margin: 0 0 .75rem; border-bottom: none; padding-bottom: 0; }
.outro p { opacity: .9; line-height: 1.65; margin: .6rem 0; }
.outro ul { margin: .75rem 0 0; padding-left: 1.3rem; opacity: .9; line-height: 1.65; }
.outro li { margin: .55rem 0; }
/* The jump list: one line per group, the charts run inline after its heading. */
.chart-index { margin: 1.25rem 0 0; padding: 0; list-style: none; opacity: .9; font-size: .95rem; }
.chart-index li { margin: .2rem 0; }
.chart-index .group { font-weight: 600; margin-right: .5rem; }
.chart-index a { white-space: nowrap; }  /* wrap between charts, never inside a name */
.chart-index a + a::before { content: "·"; display: inline-block; margin: 0 .5rem; opacity: .5; color: CanvasText; }
img { max-width: 100%; height: auto; border: 1px solid rgba(128,128,128,.2); border-radius: 6px; }
a { color: #3b82f6; }
pre { overflow-x: auto; padding: 1rem; border: 1px solid rgba(128,128,128,.3); border-radius: 6px; background: rgba(128,128,128,.08); font-size: 12.5px; line-height: 1.45; }
footer { margin-top: 3rem; color: #888; font-size: .85rem; border-top: 1px solid rgba(128,128,128,.3); padding-top: 1rem; }
"""


_INLINE_MD_RE = re.compile(
    r"\*\*\[([^\]]+)\]\((https?://[^)\s]+)\)\*\*"
    r"|\[([^\]]+)\]\((https?://[^)\s]+)\)"
    r"|`([^`]+)`"
    r"|\*\*([^*]+)\*\*"
    r"|\*([^*]+)\*"
)


def _inline_md(text):
    """HTML-escape ``text`` while rendering inline links, `` `code` ``, ``**bold**``, and ``*italic*``."""
    out = []
    pos = 0
    for m in _INLINE_MD_RE.finditer(text):
        if m.start() > pos:
            out.append(html.escape(text[pos:m.start()]))
        b_lbl, b_url, lbl, url, code, bold, italic = m.groups()
        if b_lbl is not None:
            out.append(
                f'<strong><a href="{html.escape(b_url, quote=True)}">{html.escape(b_lbl)}</a></strong>'
            )
        elif lbl is not None:
            out.append(f'<a href="{html.escape(url, quote=True)}">{html.escape(lbl)}</a>')
        elif code is not None:
            out.append(f"<code>{html.escape(code)}</code>")
        elif bold is not None:
            out.append(f"<strong>{html.escape(bold)}</strong>")
        else:
            out.append(f"<em>{html.escape(italic)}</em>")
        pos = m.end()
    if pos < len(text):
        out.append(html.escape(text[pos:]))
    return "".join(out)


def _slugify(text):
    """Lowercase ``text`` down to the ``[a-z0-9-]`` an HTML id/URL fragment wants."""
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def chart_anchor(result, chart):
    """The ``id`` (and URL fragment) for one chart on ``index.html``.

    Always namespaced by the dashboard slug, so anchors stay unique once more
    dashboards land on the page. A chart may name its own short ``anchor`` (the
    stable, shareable one — ``{"anchor": "projection"}`` becomes
    ``#monthly-projection``); without it the anchor is derived from the PNG
    filename, which is stable too but long.
    """
    short = chart.get("anchor") or os.path.splitext(os.path.basename(chart["file"]))[0]
    return f"{_slugify(result.slug)}-{_slugify(short)}"


# The site's icon: the same square Vulners logo the charts carry in their
# corner, copied next to the pages as ``favicon.png`` by ``build_site``. Every
# current browser takes a PNG icon; the touch-icon link covers iOS bookmarks.
_FAVICON_SRC = os.path.join(os.path.dirname(__file__), "assets", "vulners_logo.png")
_FAVICON_NAME = "favicon.png"


def _html_page(title, body):
    return (
        "<!doctype html>\n<html lang=\"en\">\n<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<title>{html.escape(title)}</title>\n"
        f"<link rel=\"icon\" type=\"image/png\" href=\"{_FAVICON_NAME}\">\n"
        f"<link rel=\"apple-touch-icon\" href=\"{_FAVICON_NAME}\">\n"
        f"<style>{_PAGE_CSS}</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        f"{body}\n</div>\n</body>\n</html>\n"
    )


def build_site(results, out_dir):
    """Write ``index.html`` and ``tables.html`` into ``out_dir`` from the results.

    ``index.html`` stays light: per dashboard a blurb + its charts, with a link
    into ``tables.html`` where the full aligned-table report lives verbatim in a
    ``<pre>``. Each report is also written as a downloadable ``report_<slug>.txt``.
    """
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # index.html
    index_sections = []
    for r in results:
        figures = []
        jumps = []   # [(group, [link, ...])], consecutive charts of a group merged
        for c in r.charts:
            anchor = html.escape(chart_anchor(r, c))
            label = c.get("label", "")
            if label:
                link = f'<a href="#{anchor}">{html.escape(label)}</a>'
                group = c.get("group", "")
                if jumps and jumps[-1][0] == group:
                    jumps[-1][1].append(link)
                else:
                    jumps.append((group, [link]))
            # The permalink sits with the caption when there is one, and on its
            # own line above the image when there is not.
            permalink = (
                f'<a class="permalink" href="#{anchor}" '
                f'aria-label="Link to this chart"'
                + (f' title="{html.escape(label)}"' if label else "")
                + ">#</a>"
            )
            cap_html = (
                f"<figcaption>{_inline_md(c['caption'])}{permalink}</figcaption>\n    "
                if c.get("caption")
                else f'<figcaption class="blurb">{permalink}</figcaption>\n    '
            )
            # A divider before each chart also separates the intro from the first
            # chart and each chart from the next. Caption sits above the image.
            figures.append(
                '  <hr class="sep">\n'
                f'  <figure id="{anchor}">\n    {cap_html}'
                f'<img src="{html.escape(os.path.basename(c["file"]))}" '
                f'alt="{html.escape(label or r.title)} chart">\n  </figure>'
            )
        def _render_prose_section(sec, *, leading_sep=True, trailing_sep=False):
            sec_short = sec.get("anchor") or sec.get("heading", "section")
            sec_anchor = html.escape(f"{_slugify(r.slug)}-{_slugify(sec_short)}")
            sec_label = sec.get("label", "")
            if sec_label:
                link = f'<a href="#{sec_anchor}">{html.escape(sec_label)}</a>'
                group = sec.get("group", "")
                if jumps and jumps[-1][0] == group:
                    jumps[-1][1].append(link)
                else:
                    jumps.append((group, [link]))
            heading = sec.get("heading", "")
            permalink = (
                f'<a class="permalink" href="#{sec_anchor}" '
                f'aria-label="Link to this section"'
                + (f' title="{html.escape(heading)}"' if heading else "")
                + ">#</a>"
            )
            parts = []
            if leading_sep:
                parts.append('  <hr class="sep">')
            parts.append(f'  <div class="outro" id="{sec_anchor}">')
            if heading:
                parts.append(f"    <h2>{_inline_md(heading)}{permalink}</h2>")
            for para in sec.get("paragraphs", ()):
                parts.append(f"    <p>{_inline_md(para)}</p>")
            bullets = sec.get("bullets", ())
            if bullets:
                parts.append("    <ul>")
                for b in bullets:
                    parts.append(f"      <li>{_inline_md(b)}</li>")
                parts.append("    </ul>")
            parts.append("  </div>")
            if trailing_sep:
                parts.append('  <hr class="sep">')
            return "\n".join(parts)

        intros = [
            _render_prose_section(sec, leading_sep=False, trailing_sep=True)
            for sec in getattr(r, "intro_sections", ())
        ]
        outros = [
            _render_prose_section(sec, leading_sep=True, trailing_sep=False)
            for sec in getattr(r, "outro_sections", ())
        ]
        index_sections.append(
            f'<section id="{html.escape(r.slug)}">\n'
            + ("\n".join(intros) + "\n" if intros else "")
            + f'  <p class="intro">{_inline_md(r.blurb)}</p>\n'
            + (
                f'  <ul class="chart-index">\n'
                + "\n".join(
                    "    <li>"
                    + (f'<span class="group">{html.escape(g)}</span>' if g else "")
                    + "".join(links)
                    + "</li>"
                    for g, links in jumps
                )
                + "\n  </ul>\n"
                if jumps
                else ""
            )
            + "\n".join(figures)
            + ("\n" + "\n".join(outros) if outros else "")
            + ('\n  <hr class="sep">' if outros else "")
            + f'\n  <p><a href="tables.html#{html.escape(r.slug)}">View the full data tables &rarr;</a></p>\n'
            f"</section>"
        )
    footer_notes = [r.footer_note for r in results if getattr(r, "footer_note", "")]
    footer_prefix = " ".join(footer_notes) if footer_notes else "Rebuilt daily by GitHub Actions."
    index_body = (
        "<header>\n"
        "  <h1>Vulnpocalypse 2026 Statistics Dashboard</h1>\n"
        f'  <p class="meta">Updated {generated} &middot; data from '
        '<a href="https://vulners.com">Vulners</a></p>\n'
        "</header>\n"
        + "\n".join(index_sections)
        + f'\n<footer>{html.escape(footer_prefix)} '
        '<a href="tables.html">All data tables</a>.</footer>'
    )

    # tables.html
    table_sections = []
    for r in results:
        txt_name = f"report_{r.slug}.txt"
        with open(os.path.join(out_dir, txt_name), "w", encoding="utf-8") as f:
            f.write(r.report_text)
        table_sections.append(
            f'<section id="{html.escape(r.slug)}">\n'
            f"  <h2>{html.escape(r.title)}"
            f'<a class="permalink" href="#{html.escape(r.slug)}" '
            'aria-label="Link to this section">#</a></h2>\n'
            f'  <p class="blurb"><a href="{txt_name}">Download as plain text</a></p>\n'
            f"  <pre>{html.escape(r.report_text)}</pre>\n"
            f"</section>"
        )
    tables_body = (
        "<header>\n"
        "  <h1>Data Tables</h1>\n"
        f'  <p class="meta">Updated {generated} &middot; '
        '<a href="index.html">&larr; back to charts</a></p>\n'
        "</header>\n"
        + "\n".join(table_sections)
    )

    os.makedirs(out_dir, exist_ok=True)
    try:
        shutil.copyfile(_FAVICON_SRC, os.path.join(out_dir, _FAVICON_NAME))
    except OSError as e:   # the pages still build; the tab just shows no icon
        print(f"Could not copy the site icon {_FAVICON_SRC}: {e}")
    with open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8") as f:
        f.write(_html_page("Vulnpocalypse 2026 Statistics Dashboard", index_body))
    with open(os.path.join(out_dir, "tables.html"), "w", encoding="utf-8") as f:
        f.write(_html_page("Vulnpocalypse 2026 — Data Tables", tables_body))

    print(f"Wrote index.html + tables.html to {out_dir}")
