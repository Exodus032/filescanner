"""Tests for filescanner.hashlist."""

from __future__ import annotations

import pytest

from filescanner.database import SignatureDatabase
from filescanner.hashlist import (
    BUILTIN_SOURCE,
    ParseStats,
    builtin_signatures,
    ensure_seeded,
    normalize_label,
    parse_file,
    parse_lines,
    seed_builtin,
)

MD5 = "44d88612fea8a8f36de82e1278abb02f"
SHA1 = "3395856ce81f2b7382dee72602f798b642f14140"
SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


@pytest.fixture(autouse=True)
def _isolate_env(tmp_path, monkeypatch):
    """Never let a test touch the user's real database or data home."""
    monkeypatch.setenv("FILESCANNER_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("FILESCANNER_DB", str(tmp_path / "home" / "guard.sqlite3"))


@pytest.fixture
def db(tmp_path):
    with SignatureDatabase(tmp_path / "sig.sqlite3") as handle:
        yield handle


def collect(lines, **kwargs):
    stats = ParseStats()
    sigs = list(parse_lines(lines, stats=stats, **kwargs))
    return sigs, stats


def test_blank_and_comment_lines_are_ignored_not_rejected():
    lines = [
        "# a banner comment",
        "",
        "   ",
        "// another comment style",
        "\t",
        MD5,
        "#trailing note",
    ]

    sigs, stats = collect(lines)

    assert [s.hash for s in sigs] == [MD5]
    assert stats.lines == len(lines)
    assert stats.accepted == 1
    assert stats.skipped == 0
    assert stats.rejected == 0


def test_bare_hashes_infer_algorithm_from_length():
    sigs, stats = collect([SHA256, SHA1, MD5], source="feed-x")

    assert [s.algo for s in sigs] == ["sha256", "sha1", "md5"]
    assert [s.hash for s in sigs] == [SHA256, SHA1, MD5]
    assert {s.source for s in sigs} == {"feed-x"}
    assert {s.label for s in sigs} == {None}
    assert stats.accepted == 3
    assert stats.rejected == 0


def test_hashes_are_normalized_case_and_quotes():
    sigs, stats = collect([f'  "{MD5.upper()}"  '])

    assert [s.hash for s in sigs] == [MD5]
    assert sigs[0].algo == "md5"
    assert stats.rejected == 0


@pytest.mark.parametrize(
    "line",
    [
        f"{MD5},Trojan.Generic",
        f"{MD5}\tTrojan.Generic",
        f'"{MD5}","Trojan.Generic"',
        f"{MD5};Trojan.Generic",
        f"{MD5}   Trojan.Generic",
        f"{MD5} Trojan.Generic",
    ],
)
def test_label_column_parsing(line):
    sigs, stats = collect([line])

    assert len(sigs) == 1
    assert sigs[0].hash == MD5
    assert sigs[0].label == "Trojan.Generic"
    assert stats.rejected == 0


def test_label_may_contain_spaces_after_a_delimiter():
    sigs, _ = collect([f"{SHA256},EICAR Test File"])
    assert sigs[0].label == "EICAR Test File"


@pytest.mark.parametrize("placeholder", ["-", "n/a", "N/A", "null", "unknown", '""'])
def test_empty_label_placeholders_collapse_to_none(placeholder):
    sigs, _ = collect([f"{MD5},{placeholder}"])
    assert sigs[0].label is None


def test_default_label_applies_only_to_rows_without_one():
    sigs, _ = collect(
        [MD5, f"{SHA1},Specific.Name", f"{SHA256},-"],
        label="Fallback",
    )

    assert [s.label for s in sigs] == ["Fallback", "Specific.Name", "Fallback"]


def test_normalize_label_directly():
    assert normalize_label("  'Trojan.Win32'  ") == "Trojan.Win32"
    assert normalize_label("   ") is None
    assert normalize_label("-") is None


def test_algorithm_filter_excludes_other_lengths_and_counts_them_skipped():
    sigs, stats = collect([SHA256, MD5, SHA1, SHA256], algorithm="sha256")

    assert [s.hash for s in sigs] == [SHA256, SHA256]
    assert {s.algo for s in sigs} == {"sha256"}
    assert stats.lines == 4
    assert stats.accepted == 2
    assert stats.skipped == 2
    assert stats.rejected == 2


def test_garbage_lines_are_counted_not_raised():
    lines = [
        "this is not a hash",
        "deadbeef",
        "zzzz" * 16,
        MD5 + "ff",
        MD5,
    ]

    sigs, stats = collect(lines)

    assert [s.hash for s in sigs] == [MD5]
    assert stats.lines == 5
    assert stats.accepted == 1
    assert stats.skipped == 4
    assert stats.rejected == stats.skipped


def test_stats_accumulate_across_calls():
    stats = ParseStats()
    list(parse_lines([MD5], stats=stats))
    list(parse_lines(["garbage", SHA1], stats=stats))

    assert stats.lines == 3
    assert stats.accepted == 2
    assert stats.skipped == 1


def test_parse_lines_without_stats_still_yields():
    assert [s.hash for s in parse_lines([MD5, "junk"])] == [MD5]


def test_parse_file_round_trip(tmp_path):
    listing = tmp_path / "feed.txt"
    listing.write_text(
        "\n".join(
            [
                "# exported list",
                "",
                f"{SHA256},Ransom.Fake",
                f"{MD5}\t-",
                "// end of header",
                "not-a-hash",
                f'"{SHA1.upper()}","Adware.Sample"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    stats = ParseStats()
    sigs = list(parse_file(str(listing), source="disk", label="Default", stats=stats))

    assert [(s.hash, s.algo, s.label) for s in sigs] == [
        (SHA256, "sha256", "Ransom.Fake"),
        (MD5, "md5", "Default"),
        (SHA1, "sha1", "Adware.Sample"),
    ]
    assert {s.source for s in sigs} == {"disk"}
    assert stats.accepted == 3
    assert stats.skipped == 1
    assert stats.lines == 7


def test_parse_file_missing_path_raises(tmp_path):
    with pytest.raises(OSError):
        list(parse_file(str(tmp_path / "nope.txt")))


def test_builtin_signatures_cover_every_algorithm():
    sigs = list(builtin_signatures())

    assert sigs, "package must ship at least one built-in signature"
    assert {s.source for s in sigs} == {BUILTIN_SOURCE}
    assert {s.algo for s in sigs} >= {"md5", "sha1", "sha256"}
    assert all(s.label for s in sigs)
    assert len({(s.hash, s.algo) for s in sigs}) == len(sigs)


def test_seed_builtin_inserts_then_reports_duplicates(db):
    first = seed_builtin(db)
    expected = len(list(builtin_signatures()))

    assert first.parsed == expected
    assert first.inserted == expected
    assert first.duplicates == 0
    assert first.invalid == 0
    assert db.count() == expected

    second = seed_builtin(db)

    assert second.parsed == expected
    assert second.inserted == 0
    assert second.duplicates == expected
    assert db.count() == expected


def test_ensure_seeded_populates_fresh_database_once(db):
    assert db.count() == 0

    result = ensure_seeded(db)

    assert result is not None
    assert result.inserted > 0
    seeded = db.count()
    assert seeded == result.inserted
    assert db.lookup(MD5) is not None

    assert ensure_seeded(db) is None
    assert db.count() == seeded


def test_ensure_seeded_persists_flag_across_reopen(tmp_path):
    path = tmp_path / "persist.sqlite3"

    with SignatureDatabase(path) as first:
        assert ensure_seeded(first) is not None
        seeded = first.count()

    with SignatureDatabase(path) as second:
        assert ensure_seeded(second) is None
        assert second.count() == seeded


def test_ensure_seeded_does_not_resurrect_cleared_signatures(db):
    ensure_seeded(db)
    db.clear()

    assert ensure_seeded(db) is None
    assert db.count() == 0
