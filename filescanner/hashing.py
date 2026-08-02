"""Streaming, multi-algorithm file hashing.

A single pass over the file feeds every requested digest, so scanning with
sha256 + md5 + sha1 costs one read instead of three.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Iterable, Mapping

#: Algorithms understood by the signature database, strongest first.
ALGORITHMS: tuple[str, ...] = ("sha256", "sha1", "md5")

#: Hex digest length -> algorithm name.
_LENGTH_TO_ALGO: Mapping[int, str] = {32: "md5", 40: "sha1", 64: "sha256"}

_HEX_DIGITS = frozenset("0123456789abcdef")

#: 1 MiB reads keep syscall overhead low while staying friendly to page cache.
DEFAULT_CHUNK_SIZE = 1 << 20


class UnknownAlgorithmError(ValueError):
    """Raised when an algorithm outside :data:`ALGORITHMS` is requested."""


@dataclass(frozen=True, slots=True)
class FileDigest:
    """Digests for one file, keyed by algorithm name."""

    path: str
    size: int
    digests: Mapping[str, str]

    def __getitem__(self, algorithm: str) -> str:
        return self.digests[algorithm]

    def get(self, algorithm: str) -> str | None:
        return self.digests.get(algorithm)


def validate_algorithms(algorithms: Iterable[str]) -> tuple[str, ...]:
    """Normalize and order *algorithms*, strongest first.

    Raises :class:`UnknownAlgorithmError` for anything unsupported and
    :class:`ValueError` when the resulting selection is empty.
    """
    seen = {a.strip().lower() for a in algorithms}
    unknown = seen - set(ALGORITHMS)
    if unknown:
        raise UnknownAlgorithmError(
            f"unsupported algorithm(s): {', '.join(sorted(unknown))}; "
            f"choose from {', '.join(ALGORITHMS)}"
        )
    if not seen:
        raise ValueError("at least one hash algorithm is required")
    return tuple(a for a in ALGORITHMS if a in seen)


def _new_hashers(algorithms: Iterable[str]) -> dict[str, "hashlib._Hash"]:
    # usedforsecurity=False keeps md5/sha1 usable on FIPS-restricted builds;
    # here they are content identifiers, not security primitives.
    return {name: hashlib.new(name, usedforsecurity=False) for name in algorithms}


def hash_file(
    path: str | os.PathLike[str],
    algorithms: Iterable[str] = ALGORITHMS,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> FileDigest:
    """Hash the file at *path* with every algorithm in one read pass."""
    names = validate_algorithms(algorithms)
    hashers = _new_hashers(names)
    updates = [h.update for h in hashers.values()]
    size = 0

    buf = bytearray(chunk_size)
    view = memoryview(buf)
    # buffering=0 lets readinto write straight into our buffer: no per-chunk
    # bytes object, no copy.
    with open(path, "rb", buffering=0) as handle:
        while (read := handle.readinto(buf)) > 0:
            size += read
            block = view[:read]
            for update in updates:
                update(block)

    return FileDigest(
        path=os.fspath(path),
        size=size,
        digests={name: h.hexdigest() for name, h in hashers.items()},
    )


def hash_bytes(
    data: bytes, algorithms: Iterable[str] = ALGORITHMS
) -> dict[str, str]:
    """Hash an in-memory buffer. Mirrors :func:`hash_file` for small inputs."""
    names = validate_algorithms(algorithms)
    return {
        name: hashlib.new(name, data, usedforsecurity=False).hexdigest()
        for name in names
    }


def normalize_hash(value: str) -> str:
    """Lowercase and trim a hex digest, tolerating quotes and stray whitespace."""
    return value.strip().strip("\"'").lower()


def algorithm_for_hash(value: str) -> str | None:
    """Infer the algorithm from a hex digest's length, or ``None`` if invalid."""
    algo = _LENGTH_TO_ALGO.get(len(value))
    if algo is None or not _HEX_DIGITS.issuperset(value):
        return None
    return algo


def is_valid_hash(value: str, algorithm: str | None = None) -> bool:
    """True when *value* is a well-formed hex digest of the expected algorithm."""
    detected = algorithm_for_hash(value)
    if detected is None:
        return False
    return algorithm is None or detected == algorithm
