"""Move detected files somewhere they cannot be run by accident.

Nothing is deleted. Each quarantined file gets a JSON sidecar recording where
it came from and what matched, which is what makes ``quarantine restore``
possible and what makes a false positive recoverable.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

from .scanner import ScanResult

SUFFIX = ".quarantined"
SIDECAR_SUFFIX = ".json"


class QuarantineError(RuntimeError):
    """A file could not be quarantined or restored."""


@dataclass(frozen=True, slots=True)
class QuarantineEntry:
    """A file sitting in the quarantine directory."""

    entry_id: str
    stored_path: Path
    original_path: str
    size: int
    quarantined_at: int
    signature: dict[str, object] | None = None
    hashes: dict[str, str] | None = None

    @property
    def sidecar_path(self) -> Path:
        return self.stored_path.with_name(self.stored_path.name + SIDECAR_SUFFIX)

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.entry_id,
            "stored_path": str(self.stored_path),
            "original_path": self.original_path,
            "size": self.size,
            "quarantined_at": self.quarantined_at,
            "signature": self.signature,
            "hashes": self.hashes,
        }


def _unique_target(directory: Path, stem: str) -> Path:
    candidate = directory / f"{stem}{SUFFIX}"
    counter = 1
    while candidate.exists():
        candidate = directory / f"{stem}-{counter}{SUFFIX}"
        counter += 1
    return candidate


def quarantine(result: ScanResult, directory: str | os.PathLike[str]) -> QuarantineEntry:
    """Move the file described by *result* into *directory*."""
    target_dir = Path(directory).expanduser()
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise QuarantineError(f"cannot create quarantine directory: {exc}") from exc

    identity = (
        result.digests.get("sha256")
        or result.digests.get("sha1")
        or result.digests.get("md5")
        or Path(result.path).name
    )
    stem = identity[:32]
    destination = _unique_target(target_dir, stem)

    try:
        shutil.move(result.path, destination)
    except OSError as exc:
        raise QuarantineError(f"cannot move {result.path}: {exc}") from exc

    if os.name != "nt":
        # Strip execute bits so a stray double-click cannot run it.
        try:
            destination.chmod(0o600)
        except OSError:
            pass

    entry = QuarantineEntry(
        entry_id=destination.name.removesuffix(SUFFIX),
        stored_path=destination,
        original_path=os.path.abspath(result.path),
        size=result.size,
        quarantined_at=int(time.time()),
        signature=(
            {
                "hash": result.signature.hash,
                "algorithm": result.signature.algo,
                "source": result.signature.source,
                "label": result.signature.label,
            }
            if result.signature is not None
            else None
        ),
        hashes=dict(result.digests),
    )

    try:
        entry.sidecar_path.write_text(
            json.dumps(entry.to_dict(), indent=2), encoding="utf-8"
        )
    except OSError as exc:
        raise QuarantineError(f"quarantined but sidecar failed: {exc}") from exc

    return entry


def list_entries(directory: str | os.PathLike[str]) -> list[QuarantineEntry]:
    """Read every sidecar in *directory*, newest first."""
    target_dir = Path(directory).expanduser()
    if not target_dir.is_dir():
        return []

    entries: list[QuarantineEntry] = []
    for sidecar in target_dir.glob(f"*{SUFFIX}{SIDECAR_SUFFIX}"):
        try:
            data = json.loads(sidecar.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        entries.append(
            QuarantineEntry(
                entry_id=str(data.get("id", sidecar.stem)),
                stored_path=Path(data.get("stored_path", "")),
                original_path=str(data.get("original_path", "")),
                size=int(data.get("size", 0)),
                quarantined_at=int(data.get("quarantined_at", 0)),
                signature=data.get("signature"),
                hashes=data.get("hashes"),
            )
        )
    entries.sort(key=lambda e: e.quarantined_at, reverse=True)
    return entries


def restore(
    entry_id: str,
    directory: str | os.PathLike[str],
    *,
    destination: str | os.PathLike[str] | None = None,
    overwrite: bool = False,
) -> Path:
    """Put a quarantined file back. Returns the path it was restored to."""
    matches = [e for e in list_entries(directory) if e.entry_id == entry_id]
    if not matches:
        raise QuarantineError(f"no quarantine entry with id '{entry_id}'")
    entry = matches[0]

    target = Path(destination).expanduser() if destination else Path(entry.original_path)
    if not target.parent.exists():
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise QuarantineError(f"cannot recreate {target.parent}: {exc}") from exc
    if target.exists() and not overwrite:
        raise QuarantineError(f"{target} already exists; pass --overwrite to replace it")

    try:
        shutil.move(str(entry.stored_path), str(target))
    except OSError as exc:
        raise QuarantineError(f"cannot restore {entry.stored_path}: {exc}") from exc

    entry.sidecar_path.unlink(missing_ok=True)
    return target
