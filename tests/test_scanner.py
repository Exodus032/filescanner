"""Scanner traversal, filtering and parallel-hashing behaviour."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from filescanner.database import Signature
from filescanner.scanner import ScanResult, Scanner, Verdict, iter_files

# Arbitrary benign payloads. Never the EICAR string: the host antivirus would
# eat the fixture mid-run.
BAD_PAYLOAD = b"benign-stand-in-for-a-detection\n"
CLEAN_PAYLOAD = b"nothing to see here\n"


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def key(path: str | os.PathLike[str]) -> str:
    """Comparable path key that survives Windows case and separator quirks."""
    return os.path.normcase(os.path.abspath(os.fspath(path)))


def posix(path: Path) -> str:
    return str(path).replace("\\", "/")


def by_path(results: list[ScanResult]) -> dict[str, ScanResult]:
    return {key(r.path): r for r in results}


def plant(db, data: bytes, label: str = "Test.Sample", source: str = "test") -> str:
    digest = sha256_of(data)
    assert db.add(Signature(digest, "sha256", source, label))
    return digest


@pytest.fixture
def symlinks(tmp_path):
    """Skip the test unless this OS/user can actually create symlinks."""
    target = tmp_path / "_symlink_probe_target"
    target.mkdir()
    link = tmp_path / "_symlink_probe_link"
    try:
        os.symlink(target, link, target_is_directory=True)
    except (OSError, NotImplementedError, AttributeError) as exc:
        target.rmdir()
        pytest.skip(f"symlinks unavailable on this host: {exc}")
    try:
        os.rmdir(link)  # how Windows deletes a directory symlink
    except OSError:
        os.remove(link)
    target.rmdir()
    return True


# -- detection ------------------------------------------------------------


def test_known_hash_is_infected_and_siblings_are_clean(db, tmp_path):
    digest = plant(db, BAD_PAYLOAD, label="Benign.Marker")
    tree = tmp_path / "tree"
    bad = write(tree / "bad.bin", BAD_PAYLOAD)
    good_a = write(tree / "good_a.txt", CLEAN_PAYLOAD)
    good_b = write(tree / "good_b.txt", b"another clean file")

    results = by_path(list(Scanner(db).scan([tree])))

    assert set(results) == {key(bad), key(good_a), key(good_b)}
    hit = results[key(bad)]
    assert hit.verdict is Verdict.INFECTED
    assert hit.infected
    assert hit.signature is not None
    assert hit.signature.hash == digest
    assert hit.signature.algo == "sha256"
    assert hit.signature.label == "Benign.Marker"
    assert hit.size == len(BAD_PAYLOAD)
    assert hit.digests["sha256"] == digest

    for clean in (results[key(good_a)], results[key(good_b)]):
        assert clean.verdict is Verdict.CLEAN
        assert clean.signature is None


def test_check_classifies_a_precomputed_digest(db, tmp_path):
    from filescanner.hashing import hash_file

    plant(db, BAD_PAYLOAD)
    bad = write(tmp_path / "bad.bin", BAD_PAYLOAD)
    clean = write(tmp_path / "clean.bin", CLEAN_PAYLOAD)
    scanner = Scanner(db)

    assert scanner.check(hash_file(bad, scanner.algorithms)).verdict is Verdict.INFECTED
    assert scanner.check(hash_file(clean, scanner.algorithms)).verdict is Verdict.CLEAN


# -- stats ----------------------------------------------------------------


def test_stats_agree_with_yielded_results(db, tmp_path):
    plant(db, BAD_PAYLOAD)
    tree = tmp_path / "tree"
    write(tree / "bad.bin", BAD_PAYLOAD)
    write(tree / "clean_one.txt", CLEAN_PAYLOAD)
    write(tree / "clean_two.txt", b"x" * 40)
    write(tree / "huge.bin", b"y" * 5000)

    scanner = Scanner(db, max_size=1000)
    results = list(scanner.scan([tree, tmp_path / "does-not-exist"]))
    stats = scanner.stats

    scanned = [r for r in results if r.verdict in (Verdict.CLEAN, Verdict.INFECTED)]
    assert stats.files == len(scanned)
    assert stats.bytes == sum(r.size for r in scanned)
    assert stats.clean == sum(1 for r in results if r.verdict is Verdict.CLEAN)
    assert stats.infected == sum(1 for r in results if r.verdict is Verdict.INFECTED)
    assert stats.skipped == sum(1 for r in results if r.verdict is Verdict.SKIPPED)
    assert stats.errors == sum(1 for r in results if r.verdict is Verdict.ERROR)

    assert stats.infected == 1
    assert stats.clean == 2
    assert stats.skipped == 1
    assert stats.errors == 1
    assert stats.bytes == len(BAD_PAYLOAD) + len(CLEAN_PAYLOAD) + 40
    assert stats.to_dict()["files_scanned"] == stats.files


def test_stats_start_at_zero_and_only_move_as_results_are_consumed(db, tmp_path):
    write(tmp_path / "tree" / "a.txt", CLEAN_PAYLOAD)
    scanner = Scanner(db)
    stream = scanner.scan([tmp_path / "tree"])

    assert scanner.stats.files == 0
    next(stream)
    assert scanner.stats.files == 1


# -- roots ----------------------------------------------------------------


def test_single_file_root(db, tmp_path):
    plant(db, BAD_PAYLOAD)
    bad = write(tmp_path / "lone.bin", BAD_PAYLOAD)

    results = list(Scanner(db).scan([bad]))

    assert len(results) == 1
    assert results[0].verdict is Verdict.INFECTED
    assert key(results[0].path) == key(bad)


def test_mixed_file_and_directory_roots(db, tmp_path):
    tree = tmp_path / "tree"
    inside = write(tree / "inside.txt", b"inside")
    loose = write(tmp_path / "loose.txt", b"loose")

    results = by_path(list(Scanner(db).scan([loose, tree])))

    assert set(results) == {key(inside), key(loose)}


def test_nested_subdirectories_are_all_reached(db, tmp_path):
    tree = tmp_path / "tree"
    expected = {
        key(write(tree / "top.txt", b"0")),
        key(write(tree / "a" / "one.txt", b"1")),
        key(write(tree / "a" / "b" / "two.txt", b"2")),
        key(write(tree / "a" / "b" / "c" / "three.txt", b"3")),
        key(write(tree / "d" / "four.txt", b"4")),
    }

    results = by_path(list(Scanner(db).scan([tree])))

    assert set(results) == expected
    assert all(r.verdict is Verdict.CLEAN for r in results.values())


def test_missing_root_yields_error_instead_of_raising(db, tmp_path):
    missing = tmp_path / "nope"

    results = list(Scanner(db).scan([missing]))

    assert len(results) == 1
    assert results[0].verdict is Verdict.ERROR
    assert key(results[0].path) == key(missing)
    assert results[0].detail


def test_scan_file_on_missing_path_returns_error(db, tmp_path):
    result = Scanner(db).scan_file(tmp_path / "absent.bin")

    assert result.verdict is Verdict.ERROR
    assert result.detail
    assert result.digests == {}
    assert result.size == 0


# -- exclusions -----------------------------------------------------------


def test_exclude_extension_glob(db, tmp_path):
    tree = tmp_path / "tree"
    kept = write(tree / "keep.txt", b"keep")
    dropped = write(tree / "noisy.log", b"drop")
    nested_drop = write(tree / "sub" / "deeper.log", b"drop too")

    results = by_path(list(Scanner(db, exclude=["*.log"]).scan([tree])))

    assert results[key(kept)].verdict is Verdict.CLEAN
    for path in (dropped, nested_drop):
        assert results[key(path)].verdict is Verdict.SKIPPED
        assert results[key(path)].detail == "excluded by pattern"


def test_exclude_bare_directory_name_drops_everything_beneath(db, tmp_path):
    tree = tmp_path / "tree"
    kept = write(tree / "keep.txt", b"keep")
    write(tree / "node_modules" / "pkg.js", b"junk")
    write(tree / "node_modules" / "deep" / "more.js", b"junk")
    write(tree / "sub" / "node_modules" / "nested.js", b"junk")

    results = list(Scanner(db, exclude=["node_modules"]).scan([tree]))
    indexed = by_path(results)

    assert indexed[key(kept)].verdict is Verdict.CLEAN
    assert not any("node_modules" in Path(r.path).parts and r.verdict is not Verdict.SKIPPED
                   for r in results)
    skipped = [r for r in results if r.verdict is Verdict.SKIPPED]
    assert {Path(r.path).name for r in skipped} == {"node_modules"}
    assert len(skipped) == 2  # tree/node_modules and tree/sub/node_modules
    assert all(r.detail == "excluded by pattern" for r in skipped)


def test_exclude_full_path_glob(db, tmp_path):
    tree = tmp_path / "tree"
    dropped = write(tree / "data" / "payload.bin", b"drop")
    kept = write(tree / "other" / "payload.bin", b"keep")

    pattern = f"{posix(tree)}/data/*.bin"
    results = by_path(list(Scanner(db, exclude=[pattern]).scan([tree])))

    assert results[key(dropped)].verdict is Verdict.SKIPPED
    assert results[key(kept)].verdict is Verdict.CLEAN


def test_exclude_pattern_accepts_windows_separators(db, tmp_path):
    tree = tmp_path / "tree"
    dropped = write(tree / "data" / "payload.bin", b"drop")
    kept = write(tree / "keep.txt", b"keep")

    pattern = f"{posix(tree)}/data/*.bin".replace("/", "\\")
    results = by_path(list(Scanner(db, exclude=[pattern]).scan([tree])))

    assert results[key(dropped)].verdict is Verdict.SKIPPED
    assert results[key(kept)].verdict is Verdict.CLEAN


# -- size filters ---------------------------------------------------------


def test_max_size_skips_and_is_not_counted_as_scanned(db, tmp_path):
    tree = tmp_path / "tree"
    small = write(tree / "small.bin", b"s" * 10)
    big = write(tree / "big.bin", b"b" * 2048)

    scanner = Scanner(db, max_size=100)
    results = by_path(list(scanner.scan([tree])))

    assert results[key(small)].verdict is Verdict.CLEAN
    skipped = results[key(big)]
    assert skipped.verdict is Verdict.SKIPPED
    assert "larger than 100 bytes" in skipped.detail
    assert skipped.size == 2048
    assert scanner.stats.files == 1
    assert scanner.stats.bytes == 10
    assert scanner.stats.skipped == 1


def test_min_size_skips_and_is_not_counted_as_scanned(db, tmp_path):
    tree = tmp_path / "tree"
    empty = write(tree / "empty.bin", b"")
    tiny = write(tree / "tiny.bin", b"abc")
    fine = write(tree / "fine.bin", b"x" * 500)

    scanner = Scanner(db, min_size=64)
    results = by_path(list(scanner.scan([tree])))

    assert results[key(fine)].verdict is Verdict.CLEAN
    for path in (empty, tiny):
        assert results[key(path)].verdict is Verdict.SKIPPED
        assert "smaller than 64 bytes" in results[key(path)].detail
    assert scanner.stats.files == 1
    assert scanner.stats.bytes == 500
    assert scanner.stats.skipped == 2


# -- parallel window ------------------------------------------------------


def test_parallel_scan_reports_every_file_exactly_once(db, tmp_path):
    tree = tmp_path / "many"
    total = 200
    infected_indexes = {0, 7, 63, 128, 199}
    on_disk: set[str] = set()
    expected_bad: set[str] = set()

    for i in range(total):
        # Spread across subdirectories so traversal interleaves with hashing.
        target = tree / f"d{i % 7}" / f"file_{i:03d}.bin"
        payload = f"payload-{i}".encode() * (1 + i % 3)
        write(target, payload)
        on_disk.add(key(target))
        if i in infected_indexes:
            plant(db, payload, label=f"Sample.{i}")
            expected_bad.add(key(target))

    scanner = Scanner(db, jobs=4)
    results = list(scanner.scan([tree]))

    seen = [key(r.path) for r in results]
    assert len(seen) == total, "every candidate must be reported exactly once"
    assert set(seen) == on_disk
    assert len(set(seen)) == len(seen)

    found_bad = {key(r.path) for r in results if r.verdict is Verdict.INFECTED}
    assert found_bad == expected_bad
    assert scanner.stats.files == total
    assert scanner.stats.infected == len(infected_indexes)
    assert scanner.stats.clean == total - len(infected_indexes)
    assert scanner.stats.errors == 0
    assert scanner.stats.skipped == 0


def test_parallel_scan_matches_serial_scan(db, tmp_path):
    tree = tmp_path / "many"
    for i in range(60):
        write(tree / f"g{i % 4}" / f"f{i}.bin", f"content-{i}".encode())

    serial = Scanner(db, jobs=1)
    parallel = Scanner(db, jobs=8)

    serial_map = {key(r.path): r.digests["sha256"] for r in serial.scan([tree])}
    parallel_map = {key(r.path): r.digests["sha256"] for r in parallel.scan([tree])}

    assert serial_map == parallel_map
    assert serial.stats.to_dict() == parallel.stats.to_dict()


# -- algorithm selection --------------------------------------------------


def test_algorithm_override_is_honoured(db, tmp_path):
    md5 = hashlib.md5(BAD_PAYLOAD).hexdigest()
    assert db.add(Signature(md5, "md5", "test", "Md5.Only"))
    bad = write(tmp_path / "tree" / "bad.bin", BAD_PAYLOAD)
    write(tmp_path / "tree" / "clean.bin", CLEAN_PAYLOAD)

    scanner = Scanner(db, algorithms=["md5"])
    assert scanner.algorithms == ("md5",)

    results = by_path(list(scanner.scan([tmp_path / "tree"])))
    for result in results.values():
        assert set(result.digests) == {"md5"}
    assert results[key(bad)].verdict is Verdict.INFECTED
    assert results[key(bad)].signature.algo == "md5"


def test_default_algorithms_fall_back_to_sha256_on_empty_database(db):
    assert db.count() == 0
    assert db.recommended_algorithms() == ()
    assert Scanner(db).algorithms == ("sha256",)


def test_default_algorithms_follow_database_coverage(db):
    db.add(Signature(hashlib.md5(b"a").hexdigest(), "md5", "iocs", None))
    assert Scanner(db).algorithms == ("md5",)


def test_unknown_algorithm_is_rejected(db):
    from filescanner.hashing import UnknownAlgorithmError

    with pytest.raises(UnknownAlgorithmError):
        Scanner(db, algorithms=["crc32"])


# -- iter_files callbacks -------------------------------------------------


def test_iter_files_invokes_skip_and_error_callbacks(tmp_path):
    tree = tmp_path / "tree"
    kept = write(tree / "keep.bin", b"k" * 200)
    dropped = write(tree / "drop.log", b"d")
    write(tree / "too_big.bin", b"b" * 4096)
    missing = tmp_path / "gone"

    skips: list[tuple[str, int, str]] = []
    errors: list[tuple[str, str]] = []

    found = list(
        iter_files(
            [tree, missing],
            exclude=["*.log"],
            max_size=1024,
            on_skip=lambda p, s, r: skips.append((p, s, r)),
            on_error=lambda p, r: errors.append((p, r)),
        )
    )

    assert [key(c.path) for c in found] == [key(kept)]
    assert found[0].size == 200

    skipped = {key(p): (size, reason) for p, size, reason in skips}
    assert key(dropped) in skipped
    assert skipped[key(dropped)][1] == "excluded by pattern"
    assert key(tree / "too_big.bin") in skipped
    assert "larger than 1024 bytes" in skipped[key(tree / "too_big.bin")][1]

    assert [key(p) for p, _ in errors] == [key(missing)]
    assert errors[0][1]


def test_iter_files_error_callback_optional(tmp_path):
    # No callbacks supplied: a bad root must not raise.
    assert list(iter_files([tmp_path / "gone"])) == []


# -- symlinks -------------------------------------------------------------


def test_symlinked_directory_is_not_descended_by_default(db, tmp_path, symlinks):
    outside = tmp_path / "outside"
    write(outside / "hidden.txt", b"hidden")
    tree = tmp_path / "tree"
    real = write(tree / "real.txt", b"real")
    os.symlink(outside, tree / "link", target_is_directory=True)

    results = by_path(list(Scanner(db).scan([tree])))

    assert set(results) == {key(real)}


def test_symlinked_directory_is_descended_when_followed(db, tmp_path, symlinks):
    outside = tmp_path / "outside"
    hidden = write(outside / "hidden.txt", b"hidden")
    tree = tmp_path / "tree"
    real = write(tree / "real.txt", b"real")
    os.symlink(outside, tree / "link", target_is_directory=True)

    results = list(Scanner(db, follow_symlinks=True).scan([tree]))
    names = {Path(r.path).name for r in results if r.verdict is Verdict.CLEAN}

    assert names == {real.name, hidden.name}


def test_symlink_loop_terminates(db, tmp_path, symlinks):
    tree = tmp_path / "tree"
    loop = tree / "loop"
    inner = write(loop / "inner.txt", b"inner")
    os.symlink(loop, loop / "self", target_is_directory=True)

    scanner = Scanner(db, follow_symlinks=True)
    results = list(scanner.scan([tree]))

    scanned = [r for r in results if r.verdict is Verdict.CLEAN]
    assert [key(r.path) for r in scanned] == [key(inner)]
    assert any(r.verdict is Verdict.SKIPPED and r.detail == "symlink loop" for r in results)


def test_symlinked_file_is_ignored_by_default(db, tmp_path, symlinks):
    target = write(tmp_path / "outside" / "target.bin", b"target")
    tree = tmp_path / "tree"
    real = write(tree / "real.bin", b"real")
    try:
        os.symlink(target, tree / "alias.bin")
    except OSError as exc:  # pragma: no cover - file symlinks may be denied
        pytest.skip(f"file symlinks unavailable: {exc}")

    results = by_path(list(Scanner(db).scan([tree])))

    assert set(results) == {key(real)}
