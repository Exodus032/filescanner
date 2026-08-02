"""End-to-end tests for `filescanner.cli.main`.

Every test passes an explicit `--db` inside tmp_path (and conftest pins
FILESCANNER_DB as a second line of defence), so the user's real database is
never opened. The `update` subcommand is never invoked: it would hit the
network.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os

import pytest

from filescanner import cli

CLEAN_PAYLOAD = b"perfectly ordinary bytes, nothing to see here\n"
BAD_PAYLOAD = b"pretend this one is malware\n"


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "cli.db")


def run(*argv: str) -> int:
    return cli.main(list(argv))


def plant_signature(payload: bytes, tmp_path, db_path, *, label="Test-Sample") -> str:
    """Register *payload*'s sha256 in the database and return the digest."""
    digest = hashlib.sha256(payload).hexdigest()
    listing = tmp_path / "signatures.txt"
    listing.write_text(f"{digest},{label}\n", encoding="utf-8")
    assert run("db", "import", str(listing), "--source", "t", "--db", db_path) == 0
    return digest


@pytest.fixture
def scan_tree(tmp_path, db_path):
    """A directory with one clean file and one file the database knows."""
    root = tmp_path / "tree"
    root.mkdir()
    (root / "clean.txt").write_bytes(CLEAN_PAYLOAD)
    bad = root / "sample.bin"
    bad.write_bytes(BAD_PAYLOAD)
    digest = plant_signature(BAD_PAYLOAD, tmp_path, db_path)
    return root, bad, digest


# -- parse_size ------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("4096", 4096),
        ("100MB", 100 * 1024 * 1024),
        ("100mb", 100 * 1024 * 1024),
        ("2G", 2 * 1024 * 1024 * 1024),
        ("2g", 2 * 1024 * 1024 * 1024),
        ("1.5k", 1536),
        ("1.5K", 1536),
        (" 8 KiB ", 8192),
        ("0", 0),
    ],
)
def test_parse_size_accepts_suffixes(text, expected):
    assert cli.parse_size(text) == expected


@pytest.mark.parametrize("text", ["", "abc", "12x", "1.2.3", "MB", "-5", "5 5"])
def test_parse_size_rejects_junk(text):
    with pytest.raises(argparse.ArgumentTypeError):
        cli.parse_size(text)


# -- db import / lookup ----------------------------------------------------


def test_import_then_lookup_reports_a_match(tmp_path, db_path, capsys):
    digest = plant_signature(BAD_PAYLOAD, tmp_path, db_path)
    capsys.readouterr()

    assert run("db", "lookup", digest, "--db", db_path) == 1
    out = capsys.readouterr().out
    assert "MATCH" in out
    assert digest in out
    assert "Test-Sample" in out


def test_lookup_of_an_unknown_hash_is_clean(tmp_path, db_path, capsys):
    plant_signature(BAD_PAYLOAD, tmp_path, db_path)
    capsys.readouterr()
    stranger = hashlib.sha256(b"never imported").hexdigest()

    assert run("db", "lookup", stranger, "--db", db_path) == 0
    out = capsys.readouterr().out
    assert "MATCH" not in out
    assert "unknown" in out


# -- scan ------------------------------------------------------------------


def test_scan_of_a_clean_tree_exits_zero(tmp_path, db_path, capsys):
    plant_signature(BAD_PAYLOAD, tmp_path, db_path)
    root = tmp_path / "clean"
    root.mkdir()
    (root / "a.txt").write_bytes(CLEAN_PAYLOAD)
    (root / "b.txt").write_bytes(b"another harmless file")
    capsys.readouterr()

    assert run("scan", str(root), "--db", db_path) == 0
    assert "INFECTED" not in capsys.readouterr().out


def test_scan_finds_a_planted_signature(scan_tree, db_path, capsys):
    root, bad, digest = scan_tree
    capsys.readouterr()

    assert run("scan", str(root), "--db", db_path) == 1
    out = capsys.readouterr().out
    assert "[INFECTED]" in out
    assert bad.name in out
    assert digest in out


def test_scan_json_output(scan_tree, db_path, capsys):
    root, bad, digest = scan_tree
    capsys.readouterr()

    assert run("scan", str(root), "--json", "--db", db_path) == 1
    document = json.loads(capsys.readouterr().out)

    assert document["summary"]["infected"] == 1
    assert document["summary"]["clean"] == 1
    assert len(document["results"]) == 1
    entry = document["results"][0]
    assert entry["verdict"] == "infected"
    assert os.path.samefile(entry["path"], bad)
    assert entry["signature"]["hash"] == digest


def test_scan_jsonl_output(scan_tree, db_path, capsys):
    root, _bad, _digest = scan_tree
    capsys.readouterr()

    assert run("scan", str(root), "--jsonl", "--db", db_path) == 1
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line]

    events = [line["event"] for line in lines]
    assert events[0] == "start"
    assert events[-1] == "summary"
    assert "result" in events
    assert lines[-1]["infected"] == 1
    assert sum(1 for line in lines if line["event"] == "result") == 1


def test_quiet_suppresses_the_banner_but_not_the_detection(scan_tree, db_path, capsys):
    root, _bad, _digest = scan_tree
    capsys.readouterr()

    assert run("scan", str(root), "--quiet", "--db", db_path) == 1
    out = capsys.readouterr().out
    assert "scanning" not in out
    assert "files scanned" not in out
    assert "[INFECTED]" in out
    assert "1 infected" in out


def test_exclude_hides_the_infected_file(scan_tree, db_path, capsys):
    root, bad, _digest = scan_tree
    capsys.readouterr()

    assert run("scan", str(root), "-x", bad.name, "--db", db_path) == 0
    assert "INFECTED" not in capsys.readouterr().out


def test_fail_on_error_turns_a_missing_root_into_exit_two(tmp_path, db_path, capsys):
    plant_signature(BAD_PAYLOAD, tmp_path, db_path)
    missing = str(tmp_path / "does-not-exist")
    capsys.readouterr()

    assert run("scan", missing, "--db", db_path) == 0
    assert run("scan", missing, "--fail-on-error", "--db", db_path) == 2


# -- hash ------------------------------------------------------------------


def test_hash_prints_every_digest(tmp_path, capsys):
    target = tmp_path / "payload.bin"
    target.write_bytes(CLEAN_PAYLOAD)

    assert run("hash", str(target)) == 0
    out = capsys.readouterr().out

    for algorithm in ("sha256", "sha1", "md5"):
        assert algorithm in out
        assert hashlib.new(algorithm, CLEAN_PAYLOAD).hexdigest() in out


def test_hash_of_a_missing_file_exits_two(tmp_path, capsys):
    assert run("hash", str(tmp_path / "nope.bin")) == 2
    assert "nope.bin" in capsys.readouterr().err


# -- quarantine ------------------------------------------------------------


def test_quarantine_moves_lists_and_restores(scan_tree, tmp_path, db_path, capsys):
    root, bad, _digest = scan_tree
    vault = tmp_path / "vault"
    capsys.readouterr()

    assert run(
        "scan", str(root), "--quarantine", "--quarantine-dir", str(vault), "--db", db_path
    ) == 1
    assert "quarantined ->" in capsys.readouterr().out
    assert not bad.exists()

    assert run("quarantine", "list", "--dir", str(vault), "--json") == 0
    entries = json.loads(capsys.readouterr().out)
    assert len(entries) == 1
    entry = entries[0]
    assert entry["original_path"] == os.path.abspath(str(bad))
    assert os.path.exists(entry["stored_path"])

    assert run("quarantine", "list", "--dir", str(vault)) == 0
    assert entry["id"] in capsys.readouterr().out

    assert run("quarantine", "restore", entry["id"], "--dir", str(vault)) == 0
    assert "restored ->" in capsys.readouterr().out
    assert bad.exists()
    assert bad.read_bytes() == BAD_PAYLOAD
    assert not os.path.exists(entry["stored_path"])

    assert run("quarantine", "list", "--dir", str(vault), "--json") == 0
    assert json.loads(capsys.readouterr().out) == []


def test_restoring_an_unknown_id_exits_two(tmp_path, capsys):
    vault = tmp_path / "vault"
    vault.mkdir()

    assert run("quarantine", "restore", "no-such-entry", "--dir", str(vault)) == 2
    assert "no-such-entry" in capsys.readouterr().err


# -- db stats / export / clear --------------------------------------------


def test_db_stats_json(tmp_path, db_path, capsys):
    plant_signature(BAD_PAYLOAD, tmp_path, db_path)
    capsys.readouterr()

    assert run("db", "stats", "--json", "--db", db_path) == 0
    stats = json.loads(capsys.readouterr().out)

    assert stats["signatures"] > 0
    assert stats["scan_algorithms"] == ["sha256"]
    assert stats["by_source"]["t"] == 1
    assert os.path.samefile(stats["path"], db_path)


def test_db_export_writes_one_line_per_signature(tmp_path, db_path, capsys):
    plant_signature(BAD_PAYLOAD, tmp_path, db_path)
    capsys.readouterr()

    assert run("db", "stats", "--json", "--db", db_path) == 0
    total = json.loads(capsys.readouterr().out)["signatures"]

    dump = tmp_path / "export.txt"
    assert run("db", "export", "-o", str(dump), "--db", db_path) == 0
    lines = dump.read_text(encoding="utf-8").splitlines()

    assert len(lines) == total
    assert any(line.startswith(hashlib.sha256(BAD_PAYLOAD).hexdigest()) for line in lines)


def test_db_clear_empties_the_database(tmp_path, db_path, capsys):
    plant_signature(BAD_PAYLOAD, tmp_path, db_path)
    capsys.readouterr()

    assert run("db", "clear", "--yes", "--db", db_path) == 0
    assert "deleted" in capsys.readouterr().out

    assert run("db", "stats", "--json", "--db", db_path) == 0
    assert json.loads(capsys.readouterr().out)["signatures"] == 0


# -- argument plumbing -----------------------------------------------------


def test_db_flag_works_before_and_after_the_subcommand(tmp_path, db_path, capsys):
    digest = hashlib.sha256(BAD_PAYLOAD).hexdigest()
    listing = tmp_path / "sigs.txt"
    listing.write_text(f"{digest},Test-Sample\n", encoding="utf-8")

    assert run("--db", db_path, "db", "import", str(listing), "--source", "t") == 0
    capsys.readouterr()

    assert run("db", "lookup", digest, "--db", db_path) == 1
    assert "MATCH" in capsys.readouterr().out

    assert run("--db", db_path, "db", "lookup", digest) == 1
    assert "MATCH" in capsys.readouterr().out

    # Only the explicit database was ever created.
    assert os.path.exists(db_path)
    assert not os.path.exists(os.environ["FILESCANNER_DB"])


def test_no_subcommand_prints_help_and_exits_two(capsys):
    assert run() == 2
    out = capsys.readouterr().out
    assert "usage:" in out
    assert "scan" in out
