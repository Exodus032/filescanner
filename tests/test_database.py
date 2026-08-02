"""Tests for :mod:`filescanner.database`."""

from __future__ import annotations

import pytest

from filescanner.database import (
    SCHEMA_VERSION,
    ImportResult,
    Signature,
    SignatureDatabase,
)
from filescanner.hashing import FileDigest, hash_bytes

# Synthetic, well-formed digests. Never real malware, never EICAR bytes.
SHA256_A = "a" * 64
SHA256_B = "b" * 64
SHA1_A = "c" * 40
MD5_A = "d" * 32
MD5_B = "e" * 32


def sha256_hex(i: int) -> str:
    """Cheap sha256-shaped hex for bulk-insert tests."""
    return f"{i:064x}"


@pytest.fixture()
def db(tmp_path):
    """An open, empty database backed by a throwaway file."""
    with SignatureDatabase(tmp_path / "sigs.db") as handle:
        yield handle


def sig(hash_value: str, algo: str, *, source: str = "unknown", label=None) -> Signature:
    return Signature(hash=hash_value, algo=algo, source=source, label=label)


# -- lookup ----------------------------------------------------------------


def test_lookup_returns_stored_source_and_label(db):
    assert db.add(sig(SHA256_A, "sha256", source="feedX", label="Trojan.Test"))

    found = db.lookup(SHA256_A)
    assert found is not None
    assert found.hash == SHA256_A
    assert found.algo == "sha256"
    assert found.source == "feedX"
    assert found.label == "Trojan.Test"


def test_lookup_unknown_hash_returns_none(db):
    db.add(sig(SHA256_A, "sha256"))
    assert db.lookup(SHA256_B) is None


def test_lookup_is_case_insensitive_on_input(db):
    db.add(sig(SHA256_A, "sha256", label="mixedcase"))

    found = db.lookup(SHA256_A.upper())
    assert found is not None
    assert found.label == "mixedcase"
    # And the stored form stays lowercase.
    assert found.hash == SHA256_A


def test_lookup_honours_explicit_algorithm(db):
    db.add(sig(MD5_A, "md5", label="only-md5"))

    assert db.lookup(MD5_A, "md5") is not None
    assert db.lookup(MD5_A, "sha256") is None


def test_add_returns_false_for_duplicate(db):
    assert db.add(sig(SHA256_A, "sha256")) is True
    assert db.add(sig(SHA256_A, "sha256")) is False
    assert db.count() == 1


def test_memory_database_round_trips():
    with SignatureDatabase(":memory:") as mem:
        mem.add(sig(SHA256_A, "sha256", source="mem", label="L"))
        assert mem.lookup(SHA256_A).source == "mem"
        assert mem.count() == 1


# -- add_many / ImportResult ----------------------------------------------


def test_add_many_reports_inserted_then_duplicates(db):
    rows = [
        sig(SHA256_A, "sha256", source="feedX"),
        sig(SHA256_B, "sha256", source="feedX"),
        sig(MD5_A, "md5", source="feedX"),
    ]

    first = db.add_many(rows)
    assert first == ImportResult(parsed=3, inserted=3, duplicates=0, invalid=0)

    second = db.add_many(rows)
    assert second == ImportResult(parsed=3, inserted=0, duplicates=3, invalid=0)
    assert db.count() == 3


def test_add_many_counts_invalid_and_keeps_going(db):
    rows = [
        sig(SHA256_A, "sha256", source="feedX"),
        sig("zz" + "a" * 62, "sha256", source="feedX"),  # non-hex
        sig("a" * 63, "sha256", source="feedX"),  # wrong length
        sig(MD5_A, "sha256", source="feedX"),  # algo contradicts length
        sig(SHA256_B, "sha256", source="feedX"),
    ]

    result = db.add_many(rows)

    assert result.invalid == 3
    assert result.parsed == 2
    assert result.inserted == 2
    assert result.duplicates == 0
    # The valid rows on both sides of the bad ones survived.
    assert db.lookup(SHA256_A) is not None
    assert db.lookup(SHA256_B) is not None
    assert db.count() == 2


def test_add_many_infers_algorithm_when_missing(db):
    result = db.add_many([sig(SHA1_A, "", source="feedX")])

    assert result.inserted == 1
    found = db.lookup(SHA1_A)
    assert found is not None and found.algo == "sha1"


def test_add_many_deduplicates_within_a_single_import(db):
    result = db.add_many([sig(SHA256_A, "sha256"), sig(SHA256_A, "sha256")])

    assert result.parsed == 2
    assert result.inserted == 1
    assert result.duplicates == 1


def test_add_many_normalizes_uppercase_input(db):
    db.add_many([sig(SHA256_A.upper(), "SHA256", source="feedX")])

    assert db.lookup(SHA256_A) is not None
    assert db.count_by("algo") == {"sha256": 1}


def test_bulk_insert_spanning_multiple_batches(db):
    total = 25_000
    rows = [sig(sha256_hex(i), "sha256", source="bulk") for i in range(total)]

    result = db.add_many(rows)

    assert result.parsed == total
    assert result.inserted == total
    assert result.duplicates == 0
    assert db.count() == total

    # A second pass over the same rows must be all duplicates, across batches.
    again = db.add_many(rows)
    assert again.inserted == 0
    assert again.duplicates == total
    assert db.count() == total


# -- match -----------------------------------------------------------------


def test_match_prefers_strongest_algorithm(db):
    digests = hash_bytes(b"benign-sample-payload")
    db.add(sig(digests["md5"], "md5", source="weak", label="md5-hit"))
    db.add(sig(digests["sha256"], "sha256", source="strong", label="sha256-hit"))

    digest = FileDigest(path="sample.bin", size=21, digests=digests)
    hit = db.match(digest)

    assert hit is not None
    assert hit.algo == "sha256"
    assert hit.label == "sha256-hit"


def test_match_falls_back_to_weaker_algorithm(db):
    digests = hash_bytes(b"benign-sample-payload")
    db.add(sig(digests["md5"], "md5", label="md5-hit"))

    digest = FileDigest(path="sample.bin", size=21, digests=digests)
    hit = db.match(digest)

    assert hit is not None
    assert hit.algo == "md5"


def test_match_returns_none_when_nothing_matches(db):
    db.add(sig(SHA256_A, "sha256"))

    payload = b"not-in-the-database"
    digest = FileDigest(
        path="sample.bin", size=len(payload), digests=hash_bytes(payload)
    )
    assert db.match(digest) is None


def test_match_ignores_algorithms_absent_from_the_digest(db):
    digests = hash_bytes(b"benign-sample-payload")
    db.add(sig(digests["sha1"], "sha1", label="sha1-hit"))

    partial = FileDigest(
        path="sample.bin", size=21, digests={"sha1": digests["sha1"]}
    )
    hit = db.match(partial)
    assert hit is not None and hit.algo == "sha1"


# -- remove / clear --------------------------------------------------------


def test_remove_without_algorithm_leaves_other_hashes_alone(db):
    db.add_many([sig(SHA256_A, "sha256"), sig(MD5_A, "md5")])

    assert db.remove(SHA256_A) == 1
    assert db.lookup(SHA256_A) is None
    assert db.lookup(MD5_A) is not None
    assert db.count() == 1


def test_remove_without_algorithm_deletes_every_algo_row(db):
    # add_many rejects a hash whose length contradicts its algorithm, so the
    # only way to get one hex under two algos is a direct insert.
    db.connection.executemany(
        "INSERT INTO signatures (hash, algo, source, label, added) "
        "VALUES (?, ?, 'legacy', NULL, 0)",
        [(MD5_A, "md5"), (MD5_A, "sha256")],
    )
    db.connection.commit()
    assert db.count() == 2

    assert db.remove(MD5_A) == 2
    assert db.count() == 0


def test_remove_with_algorithm_only_touches_that_algo(db):
    db.add_many([sig(SHA256_A, "sha256"), sig(MD5_A, "md5")])

    assert db.remove(SHA256_A, "md5") == 0
    assert db.lookup(SHA256_A) is not None

    assert db.remove(SHA256_A, "sha256") == 1
    assert db.lookup(SHA256_A) is None


def test_remove_is_case_insensitive(db):
    db.add(sig(SHA256_A, "sha256"))
    assert db.remove(SHA256_A.upper(), "SHA256") == 1
    assert db.count() == 0


def test_remove_missing_hash_reports_zero(db):
    assert db.remove(SHA256_A) == 0


def test_clear_by_source_leaves_other_sources_intact(db):
    db.add_many(
        [
            sig(SHA256_A, "sha256", source="alpha"),
            sig(SHA256_B, "sha256", source="beta"),
            sig(MD5_A, "md5", source="alpha"),
        ]
    )

    assert db.clear(source="alpha") == 2
    assert db.count() == 1
    remaining = list(db.iter_signatures())
    assert [s.source for s in remaining] == ["beta"]


def test_clear_everything(db):
    db.add_many(
        [
            sig(SHA256_A, "sha256", source="alpha"),
            sig(MD5_A, "md5", source="beta"),
        ]
    )

    assert db.clear() == 2
    assert db.count() == 0
    assert db.coverage() == {}
    assert db.recommended_algorithms() == ()


# -- counting --------------------------------------------------------------


def test_count_by_totals_agree_with_count(db):
    db.add_many(
        [
            sig(SHA256_A, "sha256", source="alpha"),
            sig(SHA256_B, "sha256", source="beta"),
            sig(SHA1_A, "sha1", source="alpha"),
            sig(MD5_A, "md5", source="beta"),
            sig(MD5_B, "md5", source="beta"),
        ]
    )

    by_algo = db.count_by("algo")
    by_source = db.count_by("source")

    assert by_algo == {"sha256": 2, "md5": 2, "sha1": 1}
    assert by_source == {"beta": 3, "alpha": 2}
    assert sum(by_algo.values()) == db.count() == 5
    assert sum(by_source.values()) == db.count()


def test_count_by_rejects_unknown_column(db):
    with pytest.raises(ValueError):
        db.count_by("bogus")


def test_count_by_rejects_injection_attempt(db):
    with pytest.raises(ValueError):
        db.count_by("algo; DROP TABLE signatures")


# -- recommended_algorithms ------------------------------------------------


def test_recommended_algorithms_empty_database(db):
    assert db.recommended_algorithms() == ()
    assert db.algorithms_present() == ()


def test_recommended_algorithms_collapses_a_redundant_source(db):
    db.add_many(
        [
            sig(SHA256_A, "sha256", source="bazaar"),
            sig(SHA1_A, "sha1", source="bazaar"),
            sig(MD5_A, "md5", source="bazaar"),
        ]
    )

    assert db.recommended_algorithms() == ("sha256",)
    # All three are still *present*, they are just redundant.
    assert db.algorithms_present() == ("sha256", "sha1", "md5")


def test_recommended_algorithms_adds_md5_for_a_new_md5_only_source(db):
    db.add_many(
        [
            sig(SHA256_A, "sha256", source="bazaar"),
            sig(SHA1_A, "sha1", source="bazaar"),
            sig(MD5_A, "md5", source="bazaar"),
        ]
    )
    assert db.recommended_algorithms() == ("sha256",)

    db.add_many([sig(MD5_B, "md5", source="ioc-list")])

    assert db.recommended_algorithms() == ("sha256", "md5")


def test_recommended_algorithms_md5_only_database(db):
    db.add_many(
        [
            sig(MD5_A, "md5", source="ioc-list"),
            sig(MD5_B, "md5", source="ioc-list"),
        ]
    )

    assert db.recommended_algorithms() == ("md5",)


def test_clear_by_source_drops_its_algorithm_from_recommendations(db):
    db.add_many(
        [
            sig(SHA256_A, "sha256", source="bazaar"),
            sig(SHA1_A, "sha1", source="bazaar"),
            sig(MD5_A, "md5", source="bazaar"),
        ]
    )
    db.add_many([sig(MD5_B, "md5", source="ioc-list")])
    assert db.recommended_algorithms() == ("sha256", "md5")

    db.clear(source="ioc-list")

    assert db.recommended_algorithms() == ("sha256",)
    assert db.coverage()["md5"] == {"bazaar"}


def test_invalid_only_import_leaves_coverage_untouched(db):
    result = db.add_many([sig("nothex", "sha256", source="junk")])

    assert result.invalid == 1
    assert db.coverage() == {}
    assert db.recommended_algorithms() == ()


# -- persistence -----------------------------------------------------------


def test_coverage_survives_close_and_reopen(tmp_path):
    path = tmp_path / "sigs.db"
    with SignatureDatabase(path) as first:
        first.add_many(
            [
                sig(SHA256_A, "sha256", source="bazaar"),
                sig(MD5_A, "md5", source="bazaar"),
                sig(MD5_B, "md5", source="ioc-list"),
            ]
        )
        expected = first.coverage()

    with SignatureDatabase(path) as second:
        assert second.coverage() == expected
        assert second.coverage() == {"sha256": {"bazaar"}, "md5": {"bazaar", "ioc-list"}}
        assert second.recommended_algorithms() == ("sha256", "md5")


def test_coverage_is_backfilled_for_a_legacy_database(tmp_path):
    path = tmp_path / "legacy.db"
    with SignatureDatabase(path) as first:
        first.add_many(
            [
                sig(SHA256_A, "sha256", source="bazaar"),
                sig(SHA1_A, "sha1", source="bazaar"),
                sig(MD5_A, "md5", source="bazaar"),
                sig(MD5_B, "md5", source="ioc-list"),
            ]
        )
        # Simulate a database written before the coverage map existed.
        first.connection.execute("DELETE FROM meta WHERE key = 'algo_coverage'")
        first.connection.commit()
        assert first.coverage() == {}

    with SignatureDatabase(path) as second:
        assert second.coverage() == {
            "sha256": {"bazaar"},
            "sha1": {"bazaar"},
            "md5": {"bazaar", "ioc-list"},
        }
        assert second.recommended_algorithms() == ("sha256", "md5")


def test_backfill_on_an_empty_legacy_database(tmp_path):
    path = tmp_path / "empty-legacy.db"
    with SignatureDatabase(path) as first:
        first.connection.execute("DELETE FROM meta WHERE key = 'algo_coverage'")
        first.connection.commit()

    with SignatureDatabase(path) as second:
        assert second.coverage() == {}
        assert second.recommended_algorithms() == ()


def test_signatures_survive_close_and_reopen(tmp_path):
    path = tmp_path / "sigs.db"
    with SignatureDatabase(path) as first:
        first.add(sig(SHA256_A, "sha256", source="feedX", label="Persisted"))

    with SignatureDatabase(path) as second:
        found = second.lookup(SHA256_A)
        assert found is not None and found.label == "Persisted"


def test_open_is_idempotent(tmp_path):
    handle = SignatureDatabase(tmp_path / "sigs.db")
    try:
        assert handle.open() is handle
        conn = handle.connection
        assert handle.open().connection is conn
    finally:
        handle.close()


def test_open_creates_missing_parent_directories(tmp_path):
    path = tmp_path / "deep" / "nested" / "sigs.db"
    with SignatureDatabase(path) as handle:
        handle.add(sig(SHA256_A, "sha256"))
    assert path.exists()


# -- schema / lifecycle errors --------------------------------------------


def test_newer_schema_version_is_rejected(tmp_path):
    path = tmp_path / "future.db"
    with SignatureDatabase(path) as first:
        first.set_meta("schema_version", str(SCHEMA_VERSION + 1))

    handle = SignatureDatabase(path)
    with pytest.raises(RuntimeError, match="newer than supported"):
        handle.open()
    # The failed open must not leave a live connection behind.
    with pytest.raises(RuntimeError):
        handle.count()


def test_current_schema_version_is_recorded(tmp_path):
    with SignatureDatabase(tmp_path / "sigs.db") as handle:
        assert handle.get_meta("schema_version") == str(SCHEMA_VERSION)


def test_use_before_open_raises(tmp_path):
    handle = SignatureDatabase(tmp_path / "sigs.db")

    with pytest.raises(RuntimeError, match="not open"):
        handle.connection
    with pytest.raises(RuntimeError):
        handle.count()
    with pytest.raises(RuntimeError):
        handle.lookup(SHA256_A)


def test_use_after_close_raises(tmp_path):
    handle = SignatureDatabase(tmp_path / "sigs.db")
    handle.open()
    handle.add(sig(SHA256_A, "sha256"))
    handle.close()

    with pytest.raises(RuntimeError):
        handle.count()


# -- iteration -------------------------------------------------------------


def test_iter_signatures_filters_by_source(db):
    db.add_many(
        [
            sig(SHA256_A, "sha256", source="alpha", label="a1"),
            sig(SHA256_B, "sha256", source="beta", label="b1"),
            sig(MD5_A, "md5", source="alpha", label="a2"),
        ]
    )

    alpha = sorted(s.label for s in db.iter_signatures(source="alpha"))
    assert alpha == ["a1", "a2"]

    assert [s.label for s in db.iter_signatures(source="beta")] == ["b1"]
    assert list(db.iter_signatures(source="nope")) == []
    assert len(list(db.iter_signatures())) == 3


def test_iter_signatures_yields_signature_instances(db):
    db.add(sig(SHA256_A, "sha256", source="alpha", label="a1"))

    (only,) = list(db.iter_signatures())
    assert isinstance(only, Signature)
    assert only.hash == SHA256_A
    assert only.algo == "sha256"
    assert only.added > 0
