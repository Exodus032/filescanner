"""Quarantine move/list/restore round-trips."""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import time
from pathlib import Path

import pytest

from filescanner.database import Signature
from filescanner.hashing import hash_file
from filescanner.quarantine import (
    SIDECAR_SUFFIX,
    SUFFIX,
    QuarantineError,
    list_entries,
    quarantine,
    restore,
)
from filescanner.scanner import ScanResult, Verdict

PAYLOAD_A = b"stand-in payload alpha\n"
PAYLOAD_B = b"stand-in payload bravo, quite different\n"


def write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def infected(path: Path, label: str = "Benign.Marker") -> ScanResult:
    """A realistic INFECTED ScanResult for an on-disk file."""
    digest = hash_file(path)
    signature = Signature(digest.digests["sha256"], "sha256", "test-source", label)
    return ScanResult(
        path=str(path),
        size=digest.size,
        verdict=Verdict.INFECTED,
        digests=digest.digests,
        signature=signature,
    )


def sidecar_json(entry) -> dict:
    return json.loads(entry.sidecar_path.read_text(encoding="utf-8"))


@pytest.fixture
def vault(tmp_path):
    return tmp_path / "vault"


# -- quarantine -----------------------------------------------------------


def test_quarantine_moves_file_and_writes_sidecar(tmp_path, vault):
    original = write(tmp_path / "downloads" / "sample.bin", PAYLOAD_A)
    result = infected(original)

    entry = quarantine(result, vault)

    assert not original.exists(), "the file must leave its original location"
    assert entry.stored_path.exists()
    assert entry.stored_path.read_bytes() == PAYLOAD_A
    assert entry.stored_path.parent == vault
    assert entry.stored_path.name.endswith(SUFFIX)
    assert entry.entry_id == entry.stored_path.name.removesuffix(SUFFIX)
    assert entry.entry_id == result.digests["sha256"][:32]

    assert entry.sidecar_path.exists()
    assert entry.sidecar_path.name == entry.stored_path.name + SIDECAR_SUFFIX

    data = sidecar_json(entry)
    assert data["id"] == entry.entry_id
    assert data["original_path"] == os.path.abspath(str(original))
    assert os.path.isabs(data["original_path"])
    assert data["size"] == len(PAYLOAD_A)
    assert data["hashes"] == dict(result.digests)
    assert data["signature"] == {
        "hash": result.signature.hash,
        "algorithm": "sha256",
        "source": "test-source",
        "label": "Benign.Marker",
    }
    assert Path(data["stored_path"]) == entry.stored_path


def test_quarantine_creates_missing_directory(tmp_path):
    original = write(tmp_path / "sample.bin", PAYLOAD_A)
    nested = tmp_path / "deep" / "down" / "vault"
    assert not nested.exists()

    entry = quarantine(infected(original), nested)

    assert entry.stored_path.parent == nested


def test_quarantine_of_missing_file_raises(tmp_path, vault):
    result = ScanResult(
        path=str(tmp_path / "gone.bin"),
        size=10,
        verdict=Verdict.INFECTED,
        digests={"sha256": "a" * 64},
    )

    with pytest.raises(QuarantineError):
        quarantine(result, vault)


def test_two_files_land_on_distinct_paths(tmp_path, vault):
    a = write(tmp_path / "a.bin", PAYLOAD_A)
    b = write(tmp_path / "b.bin", PAYLOAD_B)

    first = quarantine(infected(a), vault)
    second = quarantine(infected(b), vault)

    assert first.stored_path != second.stored_path
    assert first.entry_id != second.entry_id
    assert first.stored_path.read_bytes() == PAYLOAD_A
    assert second.stored_path.read_bytes() == PAYLOAD_B
    assert len(list(vault.glob(f"*{SUFFIX}"))) == 2


def test_name_collision_gets_a_numbered_suffix(tmp_path, vault):
    original = write(tmp_path / "sample.bin", PAYLOAD_A)
    result = infected(original)
    stem = result.digests["sha256"][:32]

    # Something already occupies the natural destination.
    vault.mkdir(parents=True)
    squatter = vault / f"{stem}{SUFFIX}"
    squatter.write_bytes(b"already here")

    entry = quarantine(result, vault)

    assert entry.stored_path.name == f"{stem}-1{SUFFIX}"
    assert entry.entry_id == f"{stem}-1"
    assert entry.stored_path.read_bytes() == PAYLOAD_A
    assert squatter.read_bytes() == b"already here"


# -- list_entries ---------------------------------------------------------


def test_list_entries_returns_quarantined_files_newest_first(tmp_path, vault, monkeypatch):
    clock = itertools.count(2_000_000_000)
    monkeypatch.setattr(time, "time", lambda: float(next(clock)))

    a = write(tmp_path / "a.bin", PAYLOAD_A)
    b = write(tmp_path / "b.bin", PAYLOAD_B)
    c = write(tmp_path / "c.bin", b"a third distinct payload\n")

    first = quarantine(infected(a), vault)
    second = quarantine(infected(b), vault)
    third = quarantine(infected(c), vault)

    entries = list_entries(vault)

    assert [e.entry_id for e in entries] == [third.entry_id, second.entry_id, first.entry_id]
    assert [e.quarantined_at for e in entries] == sorted(
        (e.quarantined_at for e in entries), reverse=True
    )
    restored = {e.entry_id: e for e in entries}
    entry = restored[first.entry_id]
    assert entry.original_path == os.path.abspath(str(a))
    assert entry.size == len(PAYLOAD_A)
    assert entry.hashes == {
        "sha256": hashlib.sha256(PAYLOAD_A).hexdigest(),
        "sha1": hashlib.sha1(PAYLOAD_A).hexdigest(),
        "md5": hashlib.md5(PAYLOAD_A).hexdigest(),
    }
    assert entry.signature["label"] == "Benign.Marker"
    assert entry.stored_path.read_bytes() == PAYLOAD_A


def test_list_entries_on_missing_directory_is_empty(tmp_path):
    assert list_entries(tmp_path / "never-created") == []


def test_list_entries_ignores_unreadable_sidecars(tmp_path, vault):
    original = write(tmp_path / "a.bin", PAYLOAD_A)
    entry = quarantine(infected(original), vault)
    (vault / f"garbage{SUFFIX}{SIDECAR_SUFFIX}").write_text("{not json", encoding="utf-8")

    assert [e.entry_id for e in list_entries(vault)] == [entry.entry_id]


# -- restore --------------------------------------------------------------


def test_restore_puts_the_file_back_byte_for_byte(tmp_path, vault):
    original = write(tmp_path / "downloads" / "sample.bin", PAYLOAD_A)
    entry = quarantine(infected(original), vault)
    assert not original.exists()

    target = restore(entry.entry_id, vault)

    assert Path(target) == original
    assert original.read_bytes() == PAYLOAD_A
    assert not entry.stored_path.exists()
    assert not entry.sidecar_path.exists()
    assert list_entries(vault) == []


def test_restore_recreates_a_deleted_parent_directory(tmp_path, vault):
    original = write(tmp_path / "gone_dir" / "sample.bin", PAYLOAD_A)
    entry = quarantine(infected(original), vault)
    original.parent.rmdir()
    assert not original.parent.exists()

    target = restore(entry.entry_id, vault)

    assert Path(target) == original
    assert original.read_bytes() == PAYLOAD_A


def test_restore_refuses_to_clobber_without_overwrite(tmp_path, vault):
    original = write(tmp_path / "sample.bin", PAYLOAD_A)
    entry = quarantine(infected(original), vault)
    original.write_bytes(b"a replacement file appeared")

    with pytest.raises(QuarantineError, match="already exists"):
        restore(entry.entry_id, vault)

    assert original.read_bytes() == b"a replacement file appeared"
    assert entry.stored_path.exists()
    assert entry.sidecar_path.exists()

    target = restore(entry.entry_id, vault, overwrite=True)

    assert Path(target) == original
    assert original.read_bytes() == PAYLOAD_A
    assert not entry.stored_path.exists()


def test_restore_unknown_id_raises(tmp_path, vault):
    original = write(tmp_path / "sample.bin", PAYLOAD_A)
    quarantine(infected(original), vault)

    with pytest.raises(QuarantineError, match="no quarantine entry"):
        restore("0" * 32, vault)


def test_restore_to_an_alternate_destination(tmp_path, vault):
    original = write(tmp_path / "sample.bin", PAYLOAD_A)
    entry = quarantine(infected(original), vault)
    elsewhere = tmp_path / "brand" / "new" / "place" / "recovered.bin"
    assert not elsewhere.parent.exists()

    target = restore(entry.entry_id, vault, destination=elsewhere)

    assert Path(target) == elsewhere
    assert elsewhere.read_bytes() == PAYLOAD_A
    assert not original.exists(), "the original path must stay empty"
    assert not entry.sidecar_path.exists()


def test_restore_to_an_occupied_alternate_destination_requires_overwrite(tmp_path, vault):
    original = write(tmp_path / "sample.bin", PAYLOAD_A)
    entry = quarantine(infected(original), vault)
    occupied = write(tmp_path / "occupied.bin", b"existing content")

    with pytest.raises(QuarantineError, match="already exists"):
        restore(entry.entry_id, vault, destination=occupied)

    assert occupied.read_bytes() == b"existing content"

    restore(entry.entry_id, vault, destination=occupied, overwrite=True)

    assert occupied.read_bytes() == PAYLOAD_A
