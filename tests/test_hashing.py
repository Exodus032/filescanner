"""Tests for filescanner.hashing."""

from __future__ import annotations

import hashlib
import os

import pytest

from filescanner.hashing import (
    ALGORITHMS,
    UnknownAlgorithmError,
    algorithm_for_hash,
    hash_bytes,
    hash_file,
    is_valid_hash,
    normalize_hash,
    validate_algorithms,
)

# Arbitrary benign payload. Deliberately NOT the EICAR string: the host runs
# real-time AV and would quarantine the file mid-test.
PAYLOAD = b"filescanner test payload \x00\x01\x02 " * 37


def _expected(data: bytes) -> dict[str, str]:
    return {name: hashlib.new(name, data).hexdigest() for name in ALGORITHMS}


def test_hash_file_matches_hashlib_for_every_algorithm(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(PAYLOAD)

    result = hash_file(target)

    assert result.digests == _expected(PAYLOAD)
    assert set(result.digests) == set(ALGORITHMS)
    assert result.path == os.fspath(target)
    assert result["sha256"] == hashlib.sha256(PAYLOAD).hexdigest()
    assert result.get("sha256") == result["sha256"]
    assert result.get("crc32") is None


def test_hash_file_reports_real_byte_count(tmp_path):
    target = tmp_path / "sized.bin"
    target.write_bytes(PAYLOAD)

    assert hash_file(target).size == len(PAYLOAD)
    assert len(PAYLOAD) == target.stat().st_size


@pytest.mark.parametrize("chunk_size", [1, 7, 13, 1283, 1284, 1285, 65536])
def test_hash_file_is_chunk_size_invariant(tmp_path, chunk_size):
    """The readinto loop must not lose or duplicate bytes at chunk boundaries."""
    # 1284 bytes: the small chunk sizes divide it unevenly, so the final read
    # is partial and a mishandled `readinto` return value would corrupt it.
    data = bytes(range(256)) * 5 + b"tail"
    assert len(data) == 1284
    target = tmp_path / "chunky.bin"
    target.write_bytes(data)

    result = hash_file(target, chunk_size=chunk_size)

    assert result.size == len(data)
    assert result.digests == _expected(data)


def test_hash_file_empty_file(tmp_path):
    target = tmp_path / "empty.bin"
    target.write_bytes(b"")

    result = hash_file(target)

    assert result.size == 0
    assert result.digests["md5"] == "d41d8cd98f00b204e9800998ecf8427e"
    assert result.digests["sha1"] == "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    assert result.digests["sha256"] == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_hash_file_subset_of_algorithms(tmp_path):
    target = tmp_path / "subset.bin"
    target.write_bytes(PAYLOAD)

    result = hash_file(target, algorithms=["md5"])

    assert set(result.digests) == {"md5"}
    assert result.digests["md5"] == hashlib.md5(PAYLOAD).hexdigest()


def test_hash_file_missing_path_raises_oserror(tmp_path):
    with pytest.raises(OSError):
        hash_file(tmp_path / "does-not-exist.bin")


def test_hash_bytes_matches_hash_file(tmp_path):
    target = tmp_path / "same.bin"
    target.write_bytes(PAYLOAD)

    assert hash_bytes(PAYLOAD) == hash_file(target).digests


def test_hash_bytes_empty():
    assert hash_bytes(b"", ["sha1"]) == {
        "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    }


@pytest.mark.parametrize(
    "given",
    [
        ["md5", "sha256", "sha1"],
        ["MD5", "SHA1", "SHA256"],
        [" sha1 ", "md5", "sha256", "md5", "SHA1"],
        ("sha256", "sha1", "md5"),
    ],
)
def test_validate_algorithms_normalizes_dedupes_and_orders(given):
    assert validate_algorithms(given) == ("sha256", "sha1", "md5")


def test_validate_algorithms_preserves_strongest_first_for_subsets():
    assert validate_algorithms(["md5", "sha256"]) == ("sha256", "md5")
    assert validate_algorithms(["sha1"]) == ("sha1",)


def test_validate_algorithms_rejects_unknown():
    with pytest.raises(UnknownAlgorithmError) as excinfo:
        validate_algorithms(["sha256", "sha3_512"])
    assert "sha3_512" in str(excinfo.value)


def test_unknown_algorithm_error_is_a_value_error():
    assert issubclass(UnknownAlgorithmError, ValueError)


def test_validate_algorithms_rejects_empty_selection():
    with pytest.raises(ValueError) as excinfo:
        validate_algorithms([])
    assert not isinstance(excinfo.value, UnknownAlgorithmError)


def test_hash_file_rejects_unknown_algorithm_before_reading(tmp_path):
    missing = tmp_path / "never-opened.bin"
    with pytest.raises(UnknownAlgorithmError):
        hash_file(missing, algorithms=["blake9"])


@pytest.mark.parametrize(
    ("digest", "expected"),
    [
        ("0" * 32, "md5"),
        ("0" * 40, "sha1"),
        ("0" * 64, "sha256"),
        (hashlib.md5(PAYLOAD).hexdigest(), "md5"),
        (hashlib.sha1(PAYLOAD).hexdigest(), "sha1"),
        (hashlib.sha256(PAYLOAD).hexdigest(), "sha256"),
    ],
)
def test_algorithm_for_hash_maps_lengths(digest, expected):
    assert algorithm_for_hash(digest) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "0" * 31,
        "0" * 33,
        "0" * 39,
        "0" * 63,
        "0" * 65,
        "0" * 128,
        "g" * 32,
        "z" * 64,
        "0" * 63 + "-",
        "0" * 31 + " ",
        "44D88612FEA8A8F36DE82E1278ABB02F",  # uppercase: caller must normalize
        " " + "0" * 32,  # untrimmed: caller must normalize
    ],
)
def test_algorithm_for_hash_rejects_malformed(value):
    assert algorithm_for_hash(value) is None


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("  ABCDEF  ", "abcdef"),
        ('"ABCDEF"', "abcdef"),
        ("'abcdef'", "abcdef"),
        ('  "44D88612FEA8A8F36DE82E1278ABB02F"  ', "44d88612fea8a8f36de82e1278abb02f"),
        ("\tabcdef\n", "abcdef"),
        ("abcdef", "abcdef"),
    ],
)
def test_normalize_hash(raw, expected):
    assert normalize_hash(raw) == expected


def test_normalize_hash_makes_quoted_uppercase_digest_detectable():
    raw = '  "44D88612FEA8A8F36DE82E1278ABB02F"\n'
    assert algorithm_for_hash(raw) is None
    assert algorithm_for_hash(normalize_hash(raw)) == "md5"


def test_is_valid_hash_without_expected_algorithm():
    assert is_valid_hash("0" * 32)
    assert is_valid_hash("0" * 40)
    assert is_valid_hash("0" * 64)
    assert not is_valid_hash("0" * 33)
    assert not is_valid_hash("x" * 64)
    assert not is_valid_hash("")


def test_is_valid_hash_with_expected_algorithm():
    md5 = hashlib.md5(PAYLOAD).hexdigest()
    sha256 = hashlib.sha256(PAYLOAD).hexdigest()

    assert is_valid_hash(md5, "md5")
    assert not is_valid_hash(md5, "sha256")
    assert is_valid_hash(sha256, "sha256")
    assert not is_valid_hash(sha256, "sha1")
    assert not is_valid_hash("nope", "md5")
