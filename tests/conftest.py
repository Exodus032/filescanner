"""Shared fixtures. Keeps every test off the user's real database."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Allow `python -m pytest` from a checkout without installing the package.
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from filescanner.database import SignatureDatabase  # noqa: E402


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    """Point the database and quarantine defaults at a throwaway directory."""
    home = tmp_path / "state"
    home.mkdir()
    monkeypatch.setenv("FILESCANNER_HOME", str(home))
    monkeypatch.setenv("FILESCANNER_DB", str(home / "signatures.db"))
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    return home


@pytest.fixture
def db(tmp_path):
    """An open, empty signature database."""
    with SignatureDatabase(tmp_path / "sigs.db") as handle:
        yield handle
