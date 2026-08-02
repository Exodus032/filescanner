"""Directory traversal and parallel hashing.

Hashing runs in a thread pool (``hashlib`` drops the GIL for buffers of any
real size, so this is genuine parallelism and it overlaps disk I/O). Database
lookups stay on the calling thread, which keeps the sqlite connection
single-threaded without a lock.

Work is submitted through a sliding window instead of all at once, so walking
a tree with a million files does not build a million futures first.
"""

from __future__ import annotations

import fnmatch
import itertools
import os
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from enum import Enum

from .database import Signature, SignatureDatabase
from .hashing import (
    ALGORITHMS,
    DEFAULT_CHUNK_SIZE,
    FileDigest,
    hash_file,
    validate_algorithms,
)


class Verdict(str, Enum):
    CLEAN = "clean"
    INFECTED = "infected"
    SKIPPED = "skipped"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Outcome for a single path."""

    path: str
    size: int
    verdict: Verdict
    digests: Mapping[str, str] = field(default_factory=dict)
    signature: Signature | None = None
    detail: str | None = None

    @property
    def infected(self) -> bool:
        return self.verdict is Verdict.INFECTED

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "path": self.path,
            "size": self.size,
            "verdict": self.verdict.value,
            "hashes": dict(self.digests),
        }
        if self.signature is not None:
            payload["signature"] = {
                "hash": self.signature.hash,
                "algorithm": self.signature.algo,
                "source": self.signature.source,
                "label": self.signature.label,
            }
        if self.detail:
            payload["detail"] = self.detail
        return payload


@dataclass(slots=True)
class ScanStats:
    """Running totals over a scan."""

    files: int = 0
    bytes: int = 0
    clean: int = 0
    infected: int = 0
    skipped: int = 0
    errors: int = 0

    def update(self, result: ScanResult) -> ScanResult:
        if result.verdict is Verdict.SKIPPED:
            self.skipped += 1
            return result
        if result.verdict is Verdict.ERROR:
            self.errors += 1
            return result
        self.files += 1
        self.bytes += result.size
        if result.verdict is Verdict.INFECTED:
            self.infected += 1
        else:
            self.clean += 1
        return result

    def to_dict(self) -> dict[str, int]:
        return {
            "files_scanned": self.files,
            "bytes_scanned": self.bytes,
            "clean": self.clean,
            "infected": self.infected,
            "skipped": self.skipped,
            "errors": self.errors,
        }


def default_jobs() -> int:
    return max(1, min(16, os.cpu_count() or 4))


class _Matcher:
    """Glob exclusions, matched against both full path and basename."""

    __slots__ = ("_patterns", "_fold")

    def __init__(self, patterns: Iterable[str]) -> None:
        self._fold = os.name == "nt"
        normalized = []
        for pattern in patterns:
            text = pattern.replace("\\", "/")
            normalized.append(text.lower() if self._fold else text)
        self._patterns = tuple(normalized)

    def __bool__(self) -> bool:
        return bool(self._patterns)

    def matches(self, path: str) -> bool:
        if not self._patterns:
            return False
        candidate = path.replace("\\", "/")
        if self._fold:
            candidate = candidate.lower()
        base = candidate.rpartition("/")[2]
        for pattern in self._patterns:
            if fnmatch.fnmatchcase(candidate, pattern) or fnmatch.fnmatchcase(base, pattern):
                return True
            # A bare directory name should exclude everything beneath it.
            if f"/{pattern}/" in f"/{candidate}/":
                return True
        return False


@dataclass(frozen=True, slots=True)
class _Candidate:
    path: str
    size: int


def iter_files(
    roots: Sequence[str | os.PathLike[str]],
    *,
    follow_symlinks: bool = False,
    exclude: Iterable[str] = (),
    max_size: int | None = None,
    min_size: int = 0,
    on_skip: Callable[[str, int, str], None] | None = None,
    on_error: Callable[[str, str], None] | None = None,
) -> Iterator[_Candidate]:
    """Walk *roots* and yield every regular file that passes the filters."""
    matcher = _Matcher(exclude)
    seen_dirs: set[tuple[int, int]] = set()

    def skip(path: str, size: int, reason: str) -> None:
        if on_skip is not None:
            on_skip(path, size, reason)

    def fail(path: str, reason: str) -> None:
        if on_error is not None:
            on_error(path, reason)

    def consider(path: str, size: int) -> _Candidate | None:
        if matcher.matches(path):
            skip(path, size, "excluded by pattern")
            return None
        if max_size is not None and size > max_size:
            skip(path, size, f"larger than {max_size} bytes")
            return None
        if size < min_size:
            skip(path, size, f"smaller than {min_size} bytes")
            return None
        return _Candidate(path, size)

    def walk(directory: str) -> Iterator[_Candidate]:
        try:
            entries = list(os.scandir(directory))
        except (PermissionError, OSError) as exc:
            fail(directory, str(exc))
            return

        subdirs: list[str] = []
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=follow_symlinks):
                    if matcher.matches(entry.path):
                        skip(entry.path, 0, "excluded by pattern")
                        continue
                    subdirs.append(entry.path)
                    continue
                if not entry.is_file(follow_symlinks=follow_symlinks):
                    # Symlinks (unless followed), sockets, devices, FIFOs.
                    continue
                stat = entry.stat(follow_symlinks=follow_symlinks)
            except OSError as exc:
                fail(entry.path, str(exc))
                continue

            candidate = consider(entry.path, stat.st_size)
            if candidate is not None:
                yield candidate

        for subdir in subdirs:
            if follow_symlinks:
                # Guard against symlink cycles when the user opts in.
                try:
                    info = os.stat(subdir)
                except OSError as exc:
                    fail(subdir, str(exc))
                    continue
                key = (info.st_dev, info.st_ino)
                if key in seen_dirs:
                    skip(subdir, 0, "symlink loop")
                    continue
                seen_dirs.add(key)
            yield from walk(subdir)

    for root in roots:
        text = os.fspath(root)
        try:
            info = os.stat(text)
        except OSError as exc:
            fail(text, str(exc))
            continue

        if os.path.isdir(text):
            if follow_symlinks:
                seen_dirs.add((info.st_dev, info.st_ino))
            yield from walk(text)
        elif os.path.isfile(text):
            candidate = consider(text, info.st_size)
            if candidate is not None:
                yield candidate
        else:
            fail(text, "not a regular file or directory")


class Scanner:
    """Hashes files and checks them against a :class:`SignatureDatabase`."""

    def __init__(
        self,
        db: SignatureDatabase,
        *,
        algorithms: Iterable[str] | None = None,
        jobs: int | None = None,
        max_size: int | None = None,
        min_size: int = 0,
        exclude: Iterable[str] = (),
        follow_symlinks: bool = False,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> None:
        self.db = db
        if algorithms is None:
            # Hashing with an algorithm the database cannot match on is pure
            # waste, and so is hashing three ways when one already covers
            # every source. See SignatureDatabase.recommended_algorithms.
            algorithms = db.recommended_algorithms() or ("sha256",)
        self.algorithms = validate_algorithms(algorithms)
        self.jobs = jobs if jobs and jobs > 0 else default_jobs()
        self.max_size = max_size
        self.min_size = min_size
        self.exclude = tuple(exclude)
        self.follow_symlinks = follow_symlinks
        self.chunk_size = chunk_size
        self.stats = ScanStats()

    # -- single file -------------------------------------------------------

    def check(self, digest: FileDigest) -> ScanResult:
        """Classify an already-computed digest."""
        signature = self.db.match(digest)
        return ScanResult(
            path=digest.path,
            size=digest.size,
            verdict=Verdict.INFECTED if signature else Verdict.CLEAN,
            digests=digest.digests,
            signature=signature,
        )

    def scan_file(self, path: str | os.PathLike[str]) -> ScanResult:
        """Hash and classify one file."""
        text = os.fspath(path)
        try:
            digest = hash_file(text, self.algorithms, self.chunk_size)
        except OSError as exc:
            return ScanResult(text, 0, Verdict.ERROR, detail=str(exc))
        return self.check(digest)

    # -- trees -------------------------------------------------------------

    def scan(
        self, roots: Sequence[str | os.PathLike[str]]
    ) -> Iterator[ScanResult]:
        """Yield a result per file under *roots*, in completion order.

        Results are also folded into :attr:`stats` as they are produced.
        """
        skips: list[ScanResult] = []
        errors: list[ScanResult] = []

        def on_skip(path: str, size: int, reason: str) -> None:
            skips.append(ScanResult(path, size, Verdict.SKIPPED, detail=reason))

        def on_error(path: str, reason: str) -> None:
            errors.append(ScanResult(path, 0, Verdict.ERROR, detail=reason))

        def drain() -> Iterator[ScanResult]:
            while skips:
                yield self.stats.update(skips.pop())
            while errors:
                yield self.stats.update(errors.pop())

        candidates = iter_files(
            roots,
            follow_symlinks=self.follow_symlinks,
            exclude=self.exclude,
            max_size=self.max_size,
            min_size=self.min_size,
            on_skip=on_skip,
            on_error=on_error,
        )

        algorithms = self.algorithms
        chunk_size = self.chunk_size
        # Keep a few tasks queued per worker: enough to hide I/O latency,
        # small enough that the future map stays bounded.
        window = max(self.jobs * 4, 8)

        pool = ThreadPoolExecutor(max_workers=self.jobs, thread_name_prefix="fs-hash")
        pending: dict[Future[FileDigest], _Candidate] = {}

        def submit(candidate: _Candidate) -> None:
            future = pool.submit(hash_file, candidate.path, algorithms, chunk_size)
            pending[future] = candidate

        try:
            for candidate in itertools.islice(candidates, window):
                submit(candidate)
            yield from drain()

            while pending:
                done, _ = wait(pending, return_when=FIRST_COMPLETED)
                for future in done:
                    candidate = pending.pop(future)
                    try:
                        digest = future.result()
                    except OSError as exc:
                        yield self.stats.update(
                            ScanResult(candidate.path, candidate.size,
                                       Verdict.ERROR, detail=str(exc))
                        )
                    else:
                        yield self.stats.update(self.check(digest))

                    nxt = next(candidates, None)
                    if nxt is not None:
                        submit(nxt)
                yield from drain()
        except BaseException:
            for future in pending:
                future.cancel()
            pool.shutdown(wait=False, cancel_futures=True)
            raise
        else:
            pool.shutdown(wait=True)

        yield from drain()


__all__ = [
    "ALGORITHMS",
    "ScanResult",
    "ScanStats",
    "Scanner",
    "Verdict",
    "default_jobs",
    "iter_files",
]
