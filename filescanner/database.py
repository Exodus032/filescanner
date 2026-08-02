"""SQLite-backed store of known-malicious file hashes.

The table is keyed on ``(hash, algo)`` and declared ``WITHOUT ROWID`` so a
lookup is a single b-tree descent with no extra indirection. That matters:
a full MalwareBazaar import is roughly 1.6M sha256 rows and every scanned
file costs one query per algorithm.

Connections are not shared across threads. The scanner hashes in a worker
pool but performs every lookup on the calling thread.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

from .hashing import ALGORITHMS, FileDigest, algorithm_for_hash, normalize_hash
from .paths import default_database_path

SCHEMA_VERSION = 1

#: `meta` key holding the algorithm -> sources map used to pick scan algorithms.
_COVERAGE_KEY = "algo_coverage"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS signatures (
    hash   TEXT    NOT NULL,
    algo   TEXT    NOT NULL,
    source TEXT    NOT NULL DEFAULT 'unknown',
    label  TEXT,
    added  INTEGER NOT NULL,
    PRIMARY KEY (hash, algo)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_signatures_source ON signatures (source);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

#: Rows per executemany batch during bulk import.
_BATCH_SIZE = 20_000


class Signature(NamedTuple):
    """One known-bad hash."""

    hash: str
    algo: str
    source: str = "unknown"
    label: str | None = None
    added: int = 0


@dataclass(frozen=True, slots=True)
class ImportResult:
    """Outcome of a bulk import."""

    parsed: int = 0
    inserted: int = 0
    duplicates: int = 0
    invalid: int = 0


class SignatureDatabase:
    """Read/write access to the hash database."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else default_database_path()
        self._conn: sqlite3.Connection | None = None

    # -- lifecycle ---------------------------------------------------------

    @property
    def connection(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("database is not open; use `with SignatureDatabase(...)`")
        return self._conn

    def open(self) -> "SignatureDatabase":
        if self._conn is not None:
            return self

        if self.path.parent and str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)

        conn = sqlite3.connect(str(self.path))
        conn.row_factory = sqlite3.Row
        # WAL keeps a long scan's reads from blocking a concurrent update.
        if str(self.path) != ":memory:":
            conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA cache_size=-65536")  # 64 MiB page cache
        conn.executescript(_SCHEMA)
        conn.commit()
        self._conn = conn

        stored = self.get_meta("schema_version")
        if stored is None:
            self.set_meta("schema_version", str(SCHEMA_VERSION))
        elif int(stored) > SCHEMA_VERSION:
            self.close()
            raise RuntimeError(
                f"database {self.path} uses schema v{stored}, "
                f"newer than supported v{SCHEMA_VERSION}"
            )

        self._backfill_coverage()
        return self

    def _backfill_coverage(self) -> None:
        """Derive the coverage map once for databases written before it existed."""
        if self.get_meta(_COVERAGE_KEY) is not None:
            return
        has_rows = self.connection.execute(
            "SELECT 1 FROM signatures LIMIT 1"
        ).fetchone()
        if has_rows is None:
            self._write_coverage({})
            return
        coverage: dict[str, set[str]] = {}
        for row in self.connection.execute(
            "SELECT DISTINCT algo, source FROM signatures"
        ):
            coverage.setdefault(row["algo"], set()).add(row["source"])
        self._write_coverage(coverage)

    def close(self) -> None:
        if self._conn is not None:
            self._conn.commit()
            self._conn.close()
            self._conn = None

    def __enter__(self) -> "SignatureDatabase":
        return self.open()

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # -- metadata ----------------------------------------------------------

    def get_meta(self, key: str) -> str | None:
        row = self.connection.execute(
            "SELECT value FROM meta WHERE key = ?", (key,)
        ).fetchone()
        return row["value"] if row else None

    def set_meta(self, key: str, value: str) -> None:
        self.connection.execute(
            "INSERT INTO meta (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
        self.connection.commit()

    # -- writes ------------------------------------------------------------

    def add(self, signature: Signature) -> bool:
        """Insert one signature. Returns False if it was already present."""
        return self.add_many([signature]).inserted == 1

    def add_many(self, signatures: Iterable[Signature]) -> ImportResult:
        """Bulk-insert signatures, ignoring duplicates.

        Invalid hashes (wrong length, non-hex, algorithm mismatch) are counted
        and skipped rather than aborting the import.
        """
        conn = self.connection
        now = int(time.time())
        parsed = inserted = invalid = 0
        batch: list[tuple[str, str, str, str | None, int]] = []

        def flush() -> int:
            if not batch:
                return 0
            before = conn.total_changes
            conn.executemany(
                "INSERT OR IGNORE INTO signatures (hash, algo, source, label, added) "
                "VALUES (?, ?, ?, ?, ?)",
                batch,
            )
            batch.clear()
            return conn.total_changes - before

        pairs: set[tuple[str, str]] = set()
        for sig in signatures:
            value = normalize_hash(sig.hash)
            detected = algorithm_for_hash(value)
            algo = (sig.algo or "").lower() or detected
            if detected is None or algo != detected:
                invalid += 1
                continue
            parsed += 1
            pairs.add((algo, sig.source))
            batch.append((value, algo, sig.source, sig.label, sig.added or now))
            if len(batch) >= _BATCH_SIZE:
                inserted += flush()

        inserted += flush()
        conn.commit()
        if pairs:
            self._record_coverage(pairs)
        return ImportResult(
            parsed=parsed,
            inserted=inserted,
            duplicates=parsed - inserted,
            invalid=invalid,
        )

    # -- algorithm coverage ------------------------------------------------
    #
    # Which (algorithm, source) pairs exist is maintained incrementally in
    # `meta`. Deriving it on demand would mean a DISTINCT over every row, and
    # at a million-plus signatures that is a multi-second table scan on a
    # query the scanner runs at startup.

    def _record_coverage(self, pairs: Iterable[tuple[str, str]]) -> None:
        coverage = self.coverage()
        changed = False
        for algo, source in pairs:
            bucket = coverage.setdefault(algo, set())
            if source not in bucket:
                bucket.add(source)
                changed = True
        if changed:
            self._write_coverage(coverage)

    def _write_coverage(self, coverage: dict[str, set[str]]) -> None:
        payload = {algo: sorted(sources) for algo, sources in coverage.items() if sources}
        self.set_meta(_COVERAGE_KEY, json.dumps(payload, separators=(",", ":")))

    def coverage(self) -> dict[str, set[str]]:
        """Map of algorithm -> set of sources that contribute hashes of that type."""
        raw = self.get_meta(_COVERAGE_KEY)
        if not raw:
            return {}
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        return {algo: set(sources) for algo, sources in data.items()}

    def recommended_algorithms(self) -> tuple[str, ...]:
        """Smallest set of algorithms that still covers every source.

        MalwareBazaar publishes md5, sha1 and sha256 lists of the *same*
        samples, so hashing all three roughly quadruples scan time and finds
        nothing extra. Weaker algorithms are only included when they cover a
        source that no stronger algorithm does, which is what happens when
        someone imports an md5-only IOC list.
        """
        coverage = self.coverage()
        chosen: list[str] = []
        covered: set[str] = set()
        for algo in ALGORITHMS:  # strongest first
            sources = coverage.get(algo)
            if not sources:
                continue
            if not sources <= covered:
                chosen.append(algo)
                covered |= sources
        return tuple(chosen)

    def remove(self, hash_value: str, algorithm: str | None = None) -> int:
        """Delete matching signatures. Returns the number of rows removed."""
        value = normalize_hash(hash_value)
        conn = self.connection
        if algorithm:
            cur = conn.execute(
                "DELETE FROM signatures WHERE hash = ? AND algo = ?",
                (value, algorithm.lower()),
            )
        else:
            cur = conn.execute("DELETE FROM signatures WHERE hash = ?", (value,))
        conn.commit()
        return cur.rowcount

    def clear(self, source: str | None = None) -> int:
        """Delete every signature, or only those from *source*."""
        conn = self.connection
        if source:
            cur = conn.execute("DELETE FROM signatures WHERE source = ?", (source,))
            coverage = self.coverage()
            for sources in coverage.values():
                sources.discard(source)
            self._write_coverage(coverage)
        else:
            cur = conn.execute("DELETE FROM signatures")
            self._write_coverage({})
        conn.commit()
        return cur.rowcount

    def vacuum(self) -> None:
        """Reclaim space after large deletions."""
        self.connection.execute("VACUUM")

    # -- reads -------------------------------------------------------------

    def lookup(self, hash_value: str, algorithm: str | None = None) -> Signature | None:
        """Find a signature by hash."""
        value = normalize_hash(hash_value)
        if algorithm:
            row = self.connection.execute(
                "SELECT hash, algo, source, label, added FROM signatures "
                "WHERE hash = ? AND algo = ?",
                (value, algorithm.lower()),
            ).fetchone()
        else:
            row = self.connection.execute(
                "SELECT hash, algo, source, label, added FROM signatures WHERE hash = ?",
                (value,),
            ).fetchone()
        return Signature(*row) if row else None

    def match(self, digest: FileDigest) -> Signature | None:
        """Check a file's digests against the database, strongest algorithm first."""
        for algo in ALGORITHMS:
            value = digest.get(algo)
            if value is None:
                continue
            hit = self.lookup(value, algo)
            if hit is not None:
                return hit
        return None

    def count(self) -> int:
        return int(self.connection.execute("SELECT COUNT(*) FROM signatures").fetchone()[0])

    #: Fully-formed statements, so no identifier is ever interpolated into SQL.
    _COUNT_BY_SQL = {
        "algo": "SELECT algo AS key, COUNT(*) AS n FROM signatures "
                "GROUP BY algo ORDER BY n DESC",
        "source": "SELECT source AS key, COUNT(*) AS n FROM signatures "
                  "GROUP BY source ORDER BY n DESC",
    }

    def count_by(self, column: str) -> dict[str, int]:
        """Signature counts grouped by ``algo`` or ``source``."""
        try:
            sql = self._COUNT_BY_SQL[column]
        except KeyError:
            raise ValueError("column must be 'algo' or 'source'") from None
        rows = self.connection.execute(sql).fetchall()
        return {row["key"]: row["n"] for row in rows}

    def algorithms_present(self) -> tuple[str, ...]:
        """Algorithms that have at least one signature, strongest first."""
        coverage = self.coverage()
        return tuple(a for a in ALGORITHMS if coverage.get(a))

    def iter_signatures(self, source: str | None = None) -> Iterator[Signature]:
        """Stream every signature, optionally filtered by source."""
        sql = "SELECT hash, algo, source, label, added FROM signatures"
        params: tuple[str, ...] = ()
        if source:
            sql += " WHERE source = ?"
            params = (source,)
        for row in self.connection.execute(sql, params):
            yield Signature(*row)

    def size_on_disk(self) -> int:
        """Bytes used by the database, including any uncheckpointed WAL."""
        total = 0
        for suffix in ("", "-wal"):
            try:
                total += self.path.with_name(self.path.name + suffix).stat().st_size
            except OSError:
                pass
        return total
