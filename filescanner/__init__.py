"""filescanner - hash files and match them against known malware hashes."""

from __future__ import annotations

__version__ = "1.0.0"

__all__ = [
    "ALGORITHMS",
    "FileDigest",
    "ScanResult",
    "Scanner",
    "Signature",
    "SignatureDatabase",
    "Verdict",
    "__version__",
    "hash_file",
]


def __getattr__(name: str) -> object:
    # Lazy re-exports keep `import filescanner` cheap for the CLI, which only
    # needs a subset of the modules on any given run.
    if name in ("Signature", "SignatureDatabase"):
        from . import database

        return getattr(database, name)
    if name in ("ALGORITHMS", "FileDigest", "hash_file"):
        from . import hashing

        return getattr(hashing, name)
    if name in ("ScanResult", "Scanner", "Verdict"):
        from . import scanner

        return getattr(scanner, name)
    raise AttributeError(f"module 'filescanner' has no attribute '{name}'")
