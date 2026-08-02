"""Where filescanner keeps its state on each platform."""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "filescanner"

#: Environment overrides, checked before the platform default.
DB_ENV_VAR = "FILESCANNER_DB"
DATA_DIR_ENV_VAR = "FILESCANNER_HOME"


def data_home() -> Path:
    """Per-user data directory for the signature database and quarantine."""
    override = os.environ.get(DATA_DIR_ENV_VAR)
    if override:
        return Path(override).expanduser()

    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        root = Path(base) if base else Path.home() / "AppData" / "Local"
    elif sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support"
    else:
        xdg = os.environ.get("XDG_DATA_HOME")
        root = Path(xdg) if xdg else Path.home() / ".local" / "share"

    return root / APP_NAME


def default_database_path() -> Path:
    """Signature database location, honouring ``FILESCANNER_DB``."""
    override = os.environ.get(DB_ENV_VAR)
    if override:
        return Path(override).expanduser()
    return data_home() / "signatures.db"


def default_quarantine_dir() -> Path:
    """Directory used by ``--quarantine`` when no explicit path is given."""
    return data_home() / "quarantine"
