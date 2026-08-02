"""Parser for plain-text hash lists.

Handles the shapes that real feeds ship in: bare hashes one per line,
``#`` comment banners, quoted CSV, and an optional trailing label column.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from importlib.resources import files

from .database import ImportResult, Signature, SignatureDatabase
from .hashing import algorithm_for_hash, normalize_hash

BUILTIN_SOURCE = "builtin"
_SEEDED_FLAG = "builtin_seeded"
_SPLIT = re.compile(r"[,;\t]|\s{2,}| ")


@dataclass(slots=True)
class ParseStats:
    """Line counts from a parse run."""

    lines: int = 0
    accepted: int = 0
    skipped: int = 0

    @property
    def rejected(self) -> int:
        """Non-comment, non-blank lines that were not valid hashes."""
        return self.skipped


def parse_lines(
    lines: Iterable[str],
    *,
    source: str = "unknown",
    label: str | None = None,
    algorithm: str | None = None,
    stats: ParseStats | None = None,
) -> Iterator[Signature]:
    """Yield a :class:`Signature` per valid hash found in *lines*.

    *algorithm* restricts output to digests of that type; by default the
    algorithm is inferred from each digest's length. A per-line label after
    the hash overrides the *label* default.
    """
    counter = stats if stats is not None else ParseStats()

    for raw in lines:
        counter.lines += 1
        line = raw.strip()
        if not line or line.startswith(("#", "//")):
            continue

        first, _, rest = _partition(line)
        value = normalize_hash(first)
        detected = algorithm_for_hash(value)
        if detected is None or (algorithm and detected != algorithm):
            counter.skipped += 1
            continue

        row_label = normalize_label(rest) or label
        counter.accepted += 1
        yield Signature(hash=value, algo=detected, source=source, label=row_label)


def _partition(line: str) -> tuple[str, str, str]:
    match = _SPLIT.search(line)
    if match is None:
        return line, "", ""
    return line[: match.start()], match.group(0), line[match.end() :]


def normalize_label(text: str) -> str | None:
    """Clean a label column, collapsing empty CSV placeholders to ``None``."""
    cleaned = text.strip().strip("\"'").strip()
    if not cleaned or cleaned in {"-", "n/a", "N/A", "null", "unknown"}:
        return None
    return cleaned


def parse_file(
    path: str,
    *,
    source: str = "unknown",
    label: str | None = None,
    algorithm: str | None = None,
    stats: ParseStats | None = None,
) -> Iterator[Signature]:
    """Parse a hash list from disk, streaming line by line."""
    with open(path, "rt", encoding="utf-8", errors="replace") as handle:
        yield from parse_lines(
            handle, source=source, label=label, algorithm=algorithm, stats=stats
        )


def builtin_signatures() -> Iterator[Signature]:
    """Signatures shipped inside the package (currently the EICAR test file)."""
    data = files("filescanner").joinpath("data/builtin.txt").read_text(encoding="utf-8")
    yield from parse_lines(data.splitlines(), source=BUILTIN_SOURCE)


def seed_builtin(db: SignatureDatabase) -> ImportResult:
    """Import the bundled signatures and mark the database as seeded."""
    result = db.add_many(builtin_signatures())
    db.set_meta(_SEEDED_FLAG, "1")
    return result


def ensure_seeded(db: SignatureDatabase) -> ImportResult | None:
    """Seed a brand-new database once, so it detects something out of the box."""
    if db.get_meta(_SEEDED_FLAG):
        return None
    return seed_builtin(db)
