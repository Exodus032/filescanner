"""Public malware-hash feeds and the code that syncs them into the database.

Only the standard library is used. Downloads go to a temp file rather than
memory: the full sha256 export is ~42 MB compressed and ~110 MB expanded.
Conditional GET (ETag / Last-Modified) means a no-op update transfers nothing.
"""

from __future__ import annotations

import gzip
import io
import os
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from .database import SignatureDatabase
from .hashlist import ParseStats, parse_lines

USER_AGENT = "filescanner/1.0 (+https://github.com/Exodus032/filescanner)"

_ZIP_MAGIC = b"PK\x03\x04"
_GZIP_MAGIC = b"\x1f\x8b"
_DOWNLOAD_CHUNK = 1 << 16
_ALLOWED_SCHEMES = frozenset({"http", "https"})

#: Sanity limits. A feed is remote input; nothing here should be unbounded.
#: The largest real export is ~40 MB compressed and ~110 MB expanded.
MAX_DOWNLOAD_BYTES = 512 << 20
MAX_EXPANDED_BYTES = 2 << 30


@dataclass(frozen=True, slots=True)
class Feed:
    """A remote list of known-bad hashes."""

    name: str
    url: str
    algorithm: str
    source: str
    incremental: bool
    description: str


#: ``recent`` feeds cover roughly the last 48 hours and are a few tens of KB;
#: ``full`` feeds are the complete corpus and are what you want on first run.
FEEDS: dict[str, Feed] = {
    feed.name: feed
    for feed in (
        Feed(
            name="malwarebazaar-sha256",
            url="https://bazaar.abuse.ch/export/txt/sha256/full/",
            algorithm="sha256",
            source="malwarebazaar",
            incremental=False,
            description="MalwareBazaar full SHA-256 corpus (~40 MB)",
        ),
        Feed(
            name="malwarebazaar-sha1",
            url="https://bazaar.abuse.ch/export/txt/sha1/full/",
            algorithm="sha1",
            source="malwarebazaar",
            incremental=False,
            description="MalwareBazaar full SHA-1 corpus (~25 MB)",
        ),
        Feed(
            name="malwarebazaar-md5",
            url="https://bazaar.abuse.ch/export/txt/md5/full/",
            algorithm="md5",
            source="malwarebazaar",
            incremental=False,
            description="MalwareBazaar full MD5 corpus (~20 MB)",
        ),
        Feed(
            name="malwarebazaar-sha256-recent",
            url="https://bazaar.abuse.ch/export/txt/sha256/recent/",
            algorithm="sha256",
            source="malwarebazaar",
            incremental=True,
            description="MalwareBazaar SHA-256 samples from the last 48 hours",
        ),
        Feed(
            name="malwarebazaar-sha1-recent",
            url="https://bazaar.abuse.ch/export/txt/sha1/recent/",
            algorithm="sha1",
            source="malwarebazaar",
            incremental=True,
            description="MalwareBazaar SHA-1 samples from the last 48 hours",
        ),
        Feed(
            name="malwarebazaar-md5-recent",
            url="https://bazaar.abuse.ch/export/txt/md5/recent/",
            algorithm="md5",
            source="malwarebazaar",
            incremental=True,
            description="MalwareBazaar MD5 samples from the last 48 hours",
        ),
    )
}

#: Pulled by ``filescanner update`` when no feed is named.
DEFAULT_FEEDS: tuple[str, ...] = (
    "malwarebazaar-sha256",
    "malwarebazaar-md5",
)


@dataclass(frozen=True, slots=True)
class FeedResult:
    """What one feed sync did."""

    feed: str
    status: str  # "updated" | "unchanged" | "failed"
    downloaded: int = 0
    parsed: int = 0
    inserted: int = 0
    duplicates: int = 0
    rejected: int = 0
    elapsed: float = 0.0
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status != "failed"


class FeedError(RuntimeError):
    """A feed could not be fetched or decoded."""


def get_feed(name: str) -> Feed:
    try:
        return FEEDS[name]
    except KeyError:
        raise KeyError(
            f"unknown feed '{name}'; available: {', '.join(sorted(FEEDS))}"
        ) from None


# -- transport -------------------------------------------------------------


@dataclass(slots=True)
class _Download:
    path: Path | None
    size: int
    etag: str | None
    last_modified: str | None
    not_modified: bool = False


def _fetch(
    feed: Feed,
    etag: str | None,
    last_modified: str | None,
    timeout: float,
    progress: Callable[[int, int], None] | None,
) -> _Download:
    if urllib.parse.urlsplit(feed.url).scheme not in _ALLOWED_SCHEMES:
        # Without this, a feed URL of file:///etc/passwd would happily "download".
        raise FeedError(f"feed {feed.name} has a non-HTTP url: {feed.url}")

    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified

    request = urllib.request.Request(feed.url, headers=headers)
    try:
        response = urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return _Download(None, 0, etag, last_modified, not_modified=True)
        raise FeedError(f"HTTP {exc.code} fetching {feed.url}") from exc
    except urllib.error.URLError as exc:
        raise FeedError(f"cannot reach {feed.url}: {exc.reason}") from exc

    total = int(response.headers.get("Content-Length") or 0)
    handle = tempfile.NamedTemporaryFile(
        prefix="filescanner-feed-", suffix=".bin", delete=False
    )
    written = 0
    try:
        with response, handle:
            while chunk := response.read(_DOWNLOAD_CHUNK):
                handle.write(chunk)
                written += len(chunk)
                if written > MAX_DOWNLOAD_BYTES:
                    raise FeedError(
                        f"{feed.name} exceeded the {MAX_DOWNLOAD_BYTES} byte "
                        "download limit"
                    )
                if progress is not None:
                    progress(written, total)
    except BaseException:
        os.unlink(handle.name)
        raise

    return _Download(
        path=Path(handle.name),
        size=written,
        etag=response.headers.get("ETag"),
        last_modified=response.headers.get("Last-Modified"),
    )


def _iter_text(path: Path) -> Iterator[str]:
    """Yield decoded lines from a plain, gzip, or zip payload.

    Expansion is capped: a compressed feed is attacker-influenced input, and
    a few megabytes of zip can otherwise unpack into gigabytes.
    """
    with open(path, "rb") as probe:
        magic = probe.read(4)

    if magic.startswith(_ZIP_MAGIC):
        with zipfile.ZipFile(path) as archive:
            names = [n for n in archive.namelist() if not n.endswith("/")]
            if not names:
                raise FeedError(f"archive {path.name} contains no files")
            with archive.open(names[0]) as member:
                yield from _capped(
                    io.TextIOWrapper(member, encoding="utf-8", errors="replace"),
                    path.name,
                )
    elif magic.startswith(_GZIP_MAGIC):
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as stream:
            yield from _capped(stream, path.name)
    else:
        # Already size-limited by the download cap.
        with open(path, "rt", encoding="utf-8", errors="replace") as stream:
            yield from stream


def _capped(lines: Iterator[str], name: str) -> Iterator[str]:
    """Pass lines through, aborting if the decompressed stream gets absurd."""
    seen = 0
    for line in lines:
        seen += len(line)
        if seen > MAX_EXPANDED_BYTES:
            raise FeedError(
                f"{name} expanded past the {MAX_EXPANDED_BYTES} byte limit"
            )
        yield line


# -- sync ------------------------------------------------------------------


def update_feed(
    db: SignatureDatabase,
    feed: Feed,
    *,
    force: bool = False,
    timeout: float = 120.0,
    progress: Callable[[int, int], None] | None = None,
) -> FeedResult:
    """Download *feed* if it changed and merge its hashes into *db*."""
    started = time.monotonic()
    etag = None if force else db.get_meta(f"feed.{feed.name}.etag")
    modified = None if force else db.get_meta(f"feed.{feed.name}.last_modified")

    try:
        download = _fetch(feed, etag, modified, timeout, progress)
    except FeedError as exc:
        return FeedResult(feed.name, "failed", error=str(exc),
                          elapsed=time.monotonic() - started)

    if download.not_modified or download.path is None:
        return FeedResult(feed.name, "unchanged", elapsed=time.monotonic() - started)

    stats = ParseStats()
    try:
        signatures = parse_lines(
            _iter_text(download.path),
            source=feed.source,
            algorithm=feed.algorithm,
            stats=stats,
        )
        imported = db.add_many(signatures)
    except (FeedError, zipfile.BadZipFile, OSError) as exc:
        return FeedResult(feed.name, "failed", downloaded=download.size,
                          error=str(exc), elapsed=time.monotonic() - started)
    finally:
        download.path.unlink(missing_ok=True)

    if download.etag:
        db.set_meta(f"feed.{feed.name}.etag", download.etag)
    if download.last_modified:
        db.set_meta(f"feed.{feed.name}.last_modified", download.last_modified)
    db.set_meta(f"feed.{feed.name}.synced", str(int(time.time())))

    return FeedResult(
        feed=feed.name,
        status="updated",
        downloaded=download.size,
        parsed=imported.parsed,
        inserted=imported.inserted,
        duplicates=imported.duplicates,
        rejected=stats.rejected + imported.invalid,
        elapsed=time.monotonic() - started,
    )


def update_feeds(
    db: SignatureDatabase,
    names: Iterator[str] | tuple[str, ...] | list[str] | None = None,
    *,
    force: bool = False,
    timeout: float = 120.0,
    on_start: Callable[[Feed], None] | None = None,
    progress: Callable[[int, int], None] | None = None,
) -> list[FeedResult]:
    """Sync several feeds in sequence, one transaction each."""
    selected = tuple(names) if names else DEFAULT_FEEDS
    results = []
    for name in selected:
        feed = get_feed(name)
        if on_start is not None:
            on_start(feed)
        results.append(update_feed(db, feed, force=force, timeout=timeout,
                                   progress=progress))
    return results


def last_synced(db: SignatureDatabase, name: str) -> int | None:
    """Unix timestamp of the last successful sync for *name*."""
    raw = db.get_meta(f"feed.{name}.synced")
    return int(raw) if raw else None
