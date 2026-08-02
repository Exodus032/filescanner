"""Feed sync tests.

Everything runs against a loopback stub server on an ephemeral port. No test
here may touch the real network.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import socket
import tempfile
import threading
import zipfile
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from filescanner import feeds as feeds_module
from filescanner.feeds import (
    DEFAULT_FEEDS,
    FEEDS,
    Feed,
    FeedError,
    _iter_text,
    get_feed,
    last_synced,
    update_feed,
)

# -- stub server -----------------------------------------------------------


@dataclass
class Route:
    body: bytes = b""
    status: int = 200
    etag: str | None = None
    content_type: str = "text/plain"


class _StubHandler(BaseHTTPRequestHandler):
    """Serves canned bodies and records the requests it saw."""

    def log_message(self, *args: object) -> None:  # keep pytest output clean
        pass

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self.server.requests.append((self.path, self.headers))
        route = self.server.routes.get(self.path)

        if route is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if route.status >= 400:
            body = b"upstream exploded"
            self.send_response(route.status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if route.etag and self.headers.get("If-None-Match") == route.etag:
            self.send_response(304)
            self.send_header("ETag", route.etag)
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("Content-Type", route.content_type)
        self.send_header("Content-Length", str(len(route.body)))
        if route.etag:
            self.send_header("ETag", route.etag)
        self.end_headers()
        self.wfile.write(route.body)


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
    httpd.routes = {}
    httpd.requests = []
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def feed_for(server, path: str, *, algorithm: str = "sha256", name: str = "stub") -> Feed:
    host, port = server.server_address[0], server.server_address[1]
    return Feed(
        name=name,
        url=f"http://{host}:{port}{path}",
        algorithm=algorithm,
        source="stub",
        incremental=True,
        description="loopback stub feed",
    )


def digests(count: int, *, start: int = 0) -> list[str]:
    return [
        hashlib.sha256(f"sample-{i}".encode()).hexdigest()
        for i in range(start, start + count)
    ]


def body_for(hashes: list[str]) -> bytes:
    return ("\n".join(hashes) + "\n").encode()


def zip_bytes(payload: bytes, name: str = "hashes.txt") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, payload)
    return buffer.getvalue()


def temp_leftovers() -> set[Path]:
    return set(Path(tempfile.gettempdir()).glob("filescanner-feed-*"))


# -- _iter_text ------------------------------------------------------------


def test_iter_text_decodes_plain_gzip_and_zip_identically(tmp_path):
    payload = body_for(digests(3))
    expected = payload.decode().splitlines()

    plain = tmp_path / "feed.txt"
    plain.write_bytes(payload)

    gzipped = tmp_path / "feed.txt.gz"
    gzipped.write_bytes(gzip.compress(payload))

    zipped = tmp_path / "feed.zip"
    zipped.write_bytes(zip_bytes(payload))

    for path in (plain, gzipped, zipped):
        lines = [line.rstrip("\n") for line in _iter_text(path)]
        assert lines == expected, path.name


def test_iter_text_rejects_zip_without_files(tmp_path):
    archive_path = tmp_path / "empty.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("subdir/", b"")

    with pytest.raises(FeedError):
        list(_iter_text(archive_path))


# -- update_feed happy paths ----------------------------------------------


def test_update_feed_imports_plain_text(db, server):
    hashes = digests(12)
    payload = body_for(hashes)
    server.routes["/plain"] = Route(body=payload)

    result = update_feed(db, feed_for(server, "/plain"), timeout=5)

    assert result.status == "updated"
    assert result.ok is True
    assert result.error is None
    assert result.parsed == 12
    assert result.inserted == 12
    assert result.duplicates == 0
    assert result.rejected == 0
    assert result.downloaded == len(payload)
    assert db.count() == 12
    assert db.lookup(hashes[0], "sha256") is not None


def test_update_feed_imports_zip_archive(db, server):
    hashes = digests(9)
    server.routes["/zip"] = Route(
        body=zip_bytes(body_for(hashes)), content_type="application/zip"
    )

    result = update_feed(db, feed_for(server, "/zip"), timeout=5)

    assert result.status == "updated"
    assert result.parsed == 9
    assert result.inserted == 9
    assert db.count() == 9
    assert db.lookup(hashes[-1], "sha256") is not None


def test_second_sync_sends_if_none_match_and_reports_unchanged(db, server):
    hashes = digests(5)
    server.routes["/etag"] = Route(body=body_for(hashes), etag='"v1"')
    feed = feed_for(server, "/etag")

    first = update_feed(db, feed, timeout=5)
    assert first.status == "updated"
    assert db.get_meta("feed.stub.etag") == '"v1"'

    second = update_feed(db, feed, timeout=5)

    assert second.status == "unchanged"
    assert second.ok is True
    assert second.inserted == 0
    assert second.downloaded == 0
    assert db.count() == len(hashes)

    assert server.requests[-1][1].get("If-None-Match") == '"v1"'
    assert len(server.requests) == 2


def test_force_bypasses_the_cached_validator(db, server):
    hashes = digests(4)
    server.routes["/etag"] = Route(body=body_for(hashes), etag='"v1"')
    feed = feed_for(server, "/etag")

    assert update_feed(db, feed, timeout=5).status == "updated"

    forced = update_feed(db, feed, force=True, timeout=5)

    assert forced.status == "updated"
    assert forced.parsed == 4
    assert forced.inserted == 0
    assert forced.duplicates == 4
    assert server.requests[-1][1].get("If-None-Match") is None
    assert db.count() == 4


def test_progress_reports_non_decreasing_byte_counts(db, server):
    payload = body_for(digests(4000))
    assert len(payload) > (1 << 16)  # forces more than one download chunk
    server.routes["/big"] = Route(body=payload)

    seen: list[tuple[int, int]] = []
    result = update_feed(
        db, feed_for(server, "/big"), timeout=10, progress=lambda d, t: seen.append((d, t))
    )

    assert result.status == "updated"
    assert len(seen) > 1
    done = [d for d, _ in seen]
    assert done == sorted(done)
    assert done[-1] == len(payload) == result.downloaded
    assert {t for _, t in seen} == {len(payload)}


def test_malformed_lines_are_rejected_without_aborting(db, server):
    valid = digests(3)
    lines = [
        "# a comment line",
        "",
        valid[0],
        "not-a-hash",
        "z" * 64,
        valid[1],
        "deadbeef",
        hashlib.md5(b"other").hexdigest(),  # right shape, wrong algorithm
        valid[2],
    ]
    server.routes["/messy"] = Route(body=("\n".join(lines) + "\n").encode())

    result = update_feed(db, feed_for(server, "/messy"), timeout=5)

    assert result.status == "updated"
    assert result.inserted == 3
    assert result.parsed == 3
    assert result.rejected == 4
    assert db.count() == 3


# -- failures --------------------------------------------------------------


def test_server_error_is_reported_not_raised(db, server):
    server.routes["/boom"] = Route(status=500)

    result = update_feed(db, feed_for(server, "/boom"), timeout=5)

    assert result.status == "failed"
    assert result.ok is False
    assert result.error is not None
    assert "500" in result.error
    assert db.count() == 0


def test_unreachable_port_is_reported_not_raised(db):
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    dead_port = probe.getsockname()[1]
    probe.close()

    feed = Feed(
        name="dead",
        url=f"http://127.0.0.1:{dead_port}/feed",
        algorithm="sha256",
        source="stub",
        incremental=True,
        description="nothing listening here",
    )
    result = update_feed(db, feed, timeout=5)

    assert result.status == "failed"
    assert result.ok is False
    assert result.error is not None
    assert db.count() == 0


def test_corrupt_archive_fails_the_sync(db, server):
    server.routes["/corrupt"] = Route(
        body=b"PK\x03\x04this is not really a zip", content_type="application/zip"
    )

    result = update_feed(db, feed_for(server, "/corrupt"), timeout=5)

    assert result.status == "failed"
    assert result.ok is False
    assert result.error is not None
    assert db.count() == 0


def test_no_temp_files_survive_success_or_failure(db, server):
    server.routes["/plain"] = Route(body=body_for(digests(6)))
    server.routes["/boom"] = Route(status=500)
    server.routes["/corrupt"] = Route(body=b"PK\x03\x04not a zip at all")

    before = temp_leftovers()

    assert update_feed(db, feed_for(server, "/plain"), timeout=5).status == "updated"
    assert temp_leftovers() - before == set()

    assert update_feed(db, feed_for(server, "/boom"), timeout=5).status == "failed"
    assert temp_leftovers() - before == set()

    assert update_feed(db, feed_for(server, "/corrupt"), timeout=5).status == "failed"
    assert temp_leftovers() - before == set()


# -- registry and bookkeeping ---------------------------------------------


def test_get_feed_rejects_unknown_names():
    with pytest.raises(KeyError):
        get_feed("no-such-feed")

    known = next(iter(FEEDS))
    assert get_feed(known) is FEEDS[known]


def test_feed_registry_is_self_consistent():
    assert FEEDS
    for key, feed in FEEDS.items():
        assert key == feed.name
        assert feed.algorithm in ("sha256", "sha1", "md5")
    assert DEFAULT_FEEDS
    assert set(DEFAULT_FEEDS) <= set(FEEDS)


def test_last_synced_is_set_by_a_successful_sync(db, server):
    server.routes["/plain"] = Route(body=body_for(digests(2)))
    feed = feed_for(server, "/plain")

    assert last_synced(db, feed.name) is None

    assert update_feed(db, feed, timeout=5).status == "updated"

    stamp = last_synced(db, feed.name)
    assert isinstance(stamp, int)
    assert stamp > 0


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.invalid/x", "/tmp/x"])
def test_non_http_feed_urls_are_refused(db, tmp_path, url):
    """A file:// feed would otherwise read local files instead of downloading."""
    secret = tmp_path / "secret.txt"
    secret.write_text("deadbeef" * 8 + "\n", encoding="utf-8")
    feed = Feed(
        name="sneaky",
        url=url.replace("/etc/passwd", str(secret).replace("\\", "/")),
        algorithm="sha256",
        source="sneaky",
        incremental=False,
        description="stub",
    )

    result = update_feed(db, feed, timeout=5)

    assert result.status == "failed"
    assert result.ok is False
    assert "non-HTTP" in (result.error or "")
    assert db.count() == 0


def test_download_larger_than_the_cap_fails(db, server, monkeypatch):
    payload = body_for(digests(200))
    server.routes["/big"] = Route(body=payload)
    monkeypatch.setattr(feeds_module, "MAX_DOWNLOAD_BYTES", 128)

    result = update_feed(db, feed_for(server, "/big"), timeout=5)

    assert result.status == "failed"
    assert "download limit" in (result.error or "")
    assert db.count() == 0
    assert not temp_leftovers()


def test_zip_expanding_past_the_cap_fails(db, server, monkeypatch):
    """A small archive must not be allowed to unpack without bound."""
    payload = body_for(digests(500))
    compressed = zip_bytes(payload)
    assert len(compressed) < len(payload)
    server.routes["/bomb"] = Route(body=compressed, content_type="application/zip")
    monkeypatch.setattr(feeds_module, "MAX_EXPANDED_BYTES", 256)

    result = update_feed(db, feed_for(server, "/bomb"), timeout=5)

    assert result.status == "failed"
    assert "expanded past" in (result.error or "")
    assert not temp_leftovers()
