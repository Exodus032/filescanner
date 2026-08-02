"""Command line interface.

Exit codes are meant to be usable from CI and cron:

* ``0`` - nothing malicious found
* ``1`` - at least one file matched a known-bad hash
* ``2`` - the command itself failed (bad arguments, unreadable database, ...)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

from . import __version__
from .database import SignatureDatabase
from .feeds import DEFAULT_FEEDS, FEEDS, get_feed, last_synced, update_feeds
from .hashing import ALGORITHMS, algorithm_for_hash, hash_file, normalize_hash
from .hashlist import ParseStats, ensure_seeded, parse_file, seed_builtin
from .paths import default_database_path, default_quarantine_dir
from .quarantine import QuarantineError, list_entries, quarantine, restore
from .report import (
    JsonLinesReporter,
    JsonReporter,
    TextReporter,
    human_bytes,
    human_count,
    human_duration,
)
from .scanner import Scanner, Verdict, default_jobs

EXIT_CLEAN = 0
EXIT_INFECTED = 1
EXIT_ERROR = 2

_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([kmgtp]?)i?b?\s*$", re.IGNORECASE)
_SIZE_FACTORS = {"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40, "p": 1 << 50}


def parse_size(text: str) -> int:
    """Turn ``100MB`` / ``2G`` / ``4096`` into a byte count."""
    match = _SIZE_RE.match(text)
    if not match:
        raise argparse.ArgumentTypeError(
            f"invalid size '{text}'; use e.g. 4096, 100MB, 2G"
        )
    value, unit = match.groups()
    return int(float(value) * _SIZE_FACTORS[unit.lower()])


# -- argument parser -------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="filescanner",
        description=(
            "Hash files and match them against a database of known "
            "malware hashes."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  filescanner update                    # pull the hash feeds\n"
            "  filescanner scan ~/Downloads          # scan a directory\n"
            "  filescanner scan . --json             # machine readable output\n"
            "  filescanner scan /tmp --quarantine    # isolate anything found\n"
            "  filescanner db lookup <sha256>        # query one hash\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"filescanner {__version__}")
    parser.add_argument(
        "--db",
        metavar="PATH",
        default=None,
        help=f"signature database path (default: {default_database_path()})",
    )

    # Repeated on every subcommand so both `filescanner --db X scan .` and
    # `filescanner scan --db X .` work. SUPPRESS keeps an absent subcommand
    # flag from clobbering the value given before the subcommand.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", metavar="PATH", default=argparse.SUPPRESS,
                        help=argparse.SUPPRESS)

    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    _add_scan(subparsers, common)
    _add_hash(subparsers, common)
    _add_update(subparsers, common)
    _add_db(subparsers, common)
    _add_quarantine(subparsers, common)
    return parser


def _add_scan(subparsers: argparse._SubParsersAction, common: argparse.ArgumentParser) -> None:
    scan = subparsers.add_parser(
        "scan", parents=[common],
        help="scan files or directories against the hash database",
    )
    scan.add_argument("paths", nargs="+", metavar="PATH", help="files or directories")
    scan.add_argument(
        "-a", "--algorithm", action="append", choices=ALGORITHMS, metavar="ALGO",
        help=f"hash algorithm to use, repeatable ({', '.join(ALGORITHMS)}); "
             "default: whatever the database contains",
    )
    scan.add_argument(
        "-j", "--jobs", type=int, default=None, metavar="N",
        help=f"parallel hashing threads (default: {default_jobs()})",
    )
    scan.add_argument("--max-size", type=parse_size, default=None, metavar="SIZE",
                      help="skip files larger than this (e.g. 500MB)")
    scan.add_argument("--min-size", type=parse_size, default=0, metavar="SIZE",
                      help="skip files smaller than this")
    scan.add_argument("-x", "--exclude", action="append", default=[], metavar="GLOB",
                      help="skip paths matching this glob, repeatable")
    scan.add_argument("--follow-symlinks", action="store_true",
                      help="descend into symlinked directories (loop-guarded)")
    scan.add_argument("--quarantine", action="store_true",
                      help="move detected files into the quarantine directory")
    scan.add_argument("--quarantine-dir", default=None, metavar="DIR",
                      help=f"where to quarantine (default: {default_quarantine_dir()})")
    output = scan.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="emit one JSON document")
    output.add_argument("--jsonl", action="store_true", help="emit JSON lines as results arrive")
    scan.add_argument("--include-clean", action="store_true",
                      help="include clean files in JSON output")
    verbosity = scan.add_mutually_exclusive_group()
    verbosity.add_argument("-v", "--verbose", action="store_true",
                           help="print a line for every file")
    verbosity.add_argument("-q", "--quiet", action="store_true",
                           help="print only detections")
    scan.add_argument("--no-progress", action="store_true", help="disable the progress line")
    scan.add_argument("--fail-on-error", action="store_true",
                      help="exit non-zero if any file could not be read")
    scan.set_defaults(func=cmd_scan)


def _add_hash(subparsers: argparse._SubParsersAction, common: argparse.ArgumentParser) -> None:
    cmd = subparsers.add_parser("hash", parents=[common],
                                help="print digests for files without scanning")
    cmd.add_argument("paths", nargs="+", metavar="PATH")
    cmd.add_argument("-a", "--algorithm", action="append", choices=ALGORITHMS, metavar="ALGO")
    cmd.add_argument("--json", action="store_true")
    cmd.set_defaults(func=cmd_hash)


def _add_update(subparsers: argparse._SubParsersAction, common: argparse.ArgumentParser) -> None:
    cmd = subparsers.add_parser("update", parents=[common],
                                help="download malware hash feeds")
    cmd.add_argument("-f", "--feed", action="append", default=[], metavar="NAME",
                     help="feed to sync, repeatable")
    cmd.add_argument("--all", action="store_true", help="sync every known feed")
    cmd.add_argument("--recent", action="store_true",
                     help="sync only the fast 48-hour feeds")
    cmd.add_argument("--force", action="store_true",
                     help="ignore cached ETag and re-download")
    cmd.add_argument("--list", action="store_true", help="list available feeds and exit")
    cmd.add_argument("--timeout", type=float, default=120.0, metavar="SECONDS")
    cmd.add_argument("--json", action="store_true")
    cmd.set_defaults(func=cmd_update)


def _add_db(subparsers: argparse._SubParsersAction, common: argparse.ArgumentParser) -> None:
    cmd = subparsers.add_parser("db", parents=[common],
                                help="inspect and edit the signature database")
    sub = cmd.add_subparsers(dest="db_command", metavar="<subcommand>")

    stats = sub.add_parser("stats", parents=[common], help="show database contents")
    stats.add_argument("--json", action="store_true")
    stats.set_defaults(func=cmd_db_stats)

    imp = sub.add_parser("import", parents=[common], help="import hashes from a text file")
    imp.add_argument("files", nargs="+", metavar="FILE")
    imp.add_argument("--source", default="import", help="source tag stored with each hash")
    imp.add_argument("--label", default=None, help="default label for rows without one")
    imp.add_argument("-a", "--algorithm", choices=ALGORITHMS, default=None,
                     help="only import digests of this type")
    imp.set_defaults(func=cmd_db_import)

    lookup = sub.add_parser("lookup", parents=[common], help="check whether hashes are known-bad")
    lookup.add_argument("hashes", nargs="+", metavar="HASH")
    lookup.add_argument("--json", action="store_true")
    lookup.set_defaults(func=cmd_db_lookup)

    export = sub.add_parser("export", parents=[common], help="write hashes to a text file or stdout")
    export.add_argument("-o", "--output", default=None, metavar="FILE")
    export.add_argument("--source", default=None, help="only export this source")
    export.set_defaults(func=cmd_db_export)

    remove = sub.add_parser("remove", parents=[common], help="delete specific hashes")
    remove.add_argument("hashes", nargs="+", metavar="HASH")
    remove.set_defaults(func=cmd_db_remove)

    clear = sub.add_parser("clear", parents=[common], help="delete all hashes, or one source")
    clear.add_argument("--source", default=None)
    clear.add_argument("-y", "--yes", action="store_true", help="skip the confirmation")
    clear.set_defaults(func=cmd_db_clear)

    seed = sub.add_parser("seed", parents=[common], help="re-import the bundled built-in signatures")
    seed.set_defaults(func=cmd_db_seed)

    cmd.set_defaults(func=cmd_db_stats, db_command="stats", json=False)


def _add_quarantine(subparsers: argparse._SubParsersAction, common: argparse.ArgumentParser) -> None:
    cmd = subparsers.add_parser("quarantine", parents=[common],
                                help="inspect or restore quarantined files")
    sub = cmd.add_subparsers(dest="quarantine_command", metavar="<subcommand>")

    listing = sub.add_parser("list", help="list quarantined files")
    listing.add_argument("--dir", default=None, metavar="DIR")
    listing.add_argument("--json", action="store_true")
    listing.set_defaults(func=cmd_quarantine_list)

    rest = sub.add_parser("restore", help="move a quarantined file back")
    rest.add_argument("entry_id", metavar="ID")
    rest.add_argument("--dir", default=None, metavar="DIR")
    rest.add_argument("--to", default=None, metavar="PATH", help="restore somewhere else")
    rest.add_argument("--overwrite", action="store_true")
    rest.set_defaults(func=cmd_quarantine_restore)

    cmd.set_defaults(func=cmd_quarantine_list, quarantine_command="list",
                     dir=None, json=False)


# -- helpers ---------------------------------------------------------------


def _open_db(args: argparse.Namespace) -> SignatureDatabase:
    db = SignatureDatabase(args.db).open()
    ensure_seeded(db)
    return db


def _quarantine_dir(args: argparse.Namespace) -> Path:
    chosen = getattr(args, "quarantine_dir", None) or getattr(args, "dir", None)
    return Path(chosen).expanduser() if chosen else default_quarantine_dir()


def _err(message: str) -> None:
    print(f"filescanner: {message}", file=sys.stderr)


# -- commands --------------------------------------------------------------


def cmd_scan(args: argparse.Namespace) -> int:
    with _open_db(args) as db:
        total = db.count()
        if total == 0:
            _err("signature database is empty; run `filescanner update` first")

        scanner = Scanner(
            db,
            algorithms=args.algorithm,
            jobs=args.jobs,
            max_size=args.max_size,
            min_size=args.min_size,
            exclude=args.exclude,
            follow_symlinks=args.follow_symlinks,
        )

        if args.json:
            reporter = JsonReporter(include_clean=args.include_clean)
        elif args.jsonl:
            reporter = JsonLinesReporter(include_clean=args.include_clean)
        else:
            reporter = TextReporter(
                verbose=args.verbose,
                quiet=args.quiet,
                show_progress=not args.no_progress,
            )

        quarantine_dir = _quarantine_dir(args)
        quarantine_failures = 0
        started = time.monotonic()
        reporter.start([str(p) for p in args.paths], scanner.algorithms, total)

        try:
            for result in scanner.scan(args.paths):
                reporter.result(result)
                if args.quarantine and result.verdict is Verdict.INFECTED:
                    try:
                        entry = quarantine(result, quarantine_dir)
                    except QuarantineError as exc:
                        quarantine_failures += 1
                        _err(str(exc))
                    else:
                        if not args.json and not args.jsonl and not args.quiet:
                            print(f"           quarantined -> {entry.stored_path}")
        except KeyboardInterrupt:
            _err("interrupted")
            return EXIT_ERROR

        reporter.finish(scanner.stats, time.monotonic() - started)

        if scanner.stats.infected:
            return EXIT_INFECTED
        if quarantine_failures:
            return EXIT_ERROR
        if args.fail_on_error and scanner.stats.errors:
            return EXIT_ERROR
        return EXIT_CLEAN


def cmd_hash(args: argparse.Namespace) -> int:
    algorithms = args.algorithm or list(ALGORITHMS)
    payload = []
    failed = False

    for path in args.paths:
        try:
            digest = hash_file(path, algorithms)
        except OSError as exc:
            _err(f"{path}: {exc}")
            failed = True
            continue
        if args.json:
            payload.append({"path": digest.path, "size": digest.size,
                            "hashes": dict(digest.digests)})
        else:
            print(digest.path)
            for algo, value in digest.digests.items():
                print(f"  {algo:<7} {value}")

    if args.json:
        json.dump(payload, sys.stdout, indent=2)
        sys.stdout.write("\n")
    return EXIT_ERROR if failed else EXIT_CLEAN


def cmd_update(args: argparse.Namespace) -> int:
    if args.list:
        with _open_db(args) as db:
            print(f"{'FEED':<32} {'ALGO':<7} {'LAST SYNC':<20} DESCRIPTION")
            for name, feed in FEEDS.items():
                stamp = last_synced(db, name)
                when = (
                    time.strftime("%Y-%m-%d %H:%M", time.localtime(stamp))
                    if stamp else "never"
                )
                print(f"{name:<32} {feed.algorithm:<7} {when:<20} {feed.description}")
            print(f"\ndefault: {', '.join(DEFAULT_FEEDS)}")
        return EXIT_CLEAN

    if args.all:
        names = tuple(FEEDS)
    elif args.recent:
        names = tuple(n for n, f in FEEDS.items() if f.incremental)
    elif args.feed:
        names = tuple(args.feed)
    else:
        names = DEFAULT_FEEDS

    try:
        for name in names:
            get_feed(name)
    except KeyError as exc:
        _err(str(exc).strip("'"))
        return EXIT_ERROR

    quiet = args.json
    show_progress = not quiet and sys.stderr.isatty()
    last_tick = [0.0]

    def on_start(feed) -> None:
        if not quiet:
            print(f"-> {feed.name} ({feed.description})")

    def on_progress(done: int, total: int) -> None:
        if not show_progress:
            return
        now = time.monotonic()
        if now - last_tick[0] < 0.2 and done != total:
            return
        last_tick[0] = now
        pct = f"{done * 100 // total}%" if total else human_bytes(done)
        sys.stderr.write(f"\r\033[K   downloading {pct} ({human_bytes(done)})")
        sys.stderr.flush()

    with _open_db(args) as db:
        results = update_feeds(
            db, names, force=args.force, timeout=args.timeout,
            on_start=on_start, progress=on_progress,
        )
        if show_progress:
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()

        if args.json:
            json.dump(
                {
                    "results": [r.__dict__ for r in results],
                    "signature_count": db.count(),
                },
                sys.stdout, indent=2,
            )
            sys.stdout.write("\n")
        else:
            for result in results:
                if result.status == "updated":
                    print(
                        f"   {result.feed}: +{human_count(result.inserted)} new "
                        f"({human_count(result.parsed)} parsed, "
                        f"{human_count(result.duplicates)} already known, "
                        f"{human_bytes(result.downloaded)} in "
                        f"{human_duration(result.elapsed)})"
                    )
                elif result.status == "unchanged":
                    print(f"   {result.feed}: already up to date")
                else:
                    print(f"   {result.feed}: FAILED - {result.error}")
            print(f"\ndatabase now holds {human_count(db.count())} signatures "
                  f"({human_bytes(db.size_on_disk())} on disk)")

        return EXIT_CLEAN if all(r.ok for r in results) else EXIT_ERROR


def cmd_db_stats(args: argparse.Namespace) -> int:
    with _open_db(args) as db:
        total = db.count()
        by_algo = db.count_by("algo")
        by_source = db.count_by("source")
        recommended = db.recommended_algorithms()
        feeds = {
            name: last_synced(db, name)
            for name in FEEDS
            if last_synced(db, name) is not None
        }

        if getattr(args, "json", False):
            json.dump(
                {
                    "path": str(db.path),
                    "size_bytes": db.size_on_disk(),
                    "signatures": total,
                    "by_algorithm": by_algo,
                    "by_source": by_source,
                    "scan_algorithms": list(recommended),
                    "feeds_synced": feeds,
                },
                sys.stdout, indent=2,
            )
            sys.stdout.write("\n")
            return EXIT_CLEAN

        print(f"database   : {db.path}")
        print(f"size       : {human_bytes(db.size_on_disk())}")
        print(f"signatures : {human_count(total)}")
        print(f"scans use  : {', '.join(recommended) or '(none - run `filescanner update`)'}")
        if by_algo:
            print("\nby algorithm:")
            for algo, count in by_algo.items():
                print(f"  {algo:<8} {human_count(count):>12}")
        if by_source:
            print("\nby source:")
            for source, count in by_source.items():
                print(f"  {source:<16} {human_count(count):>12}")
        if feeds:
            print("\nfeeds:")
            for name, stamp in feeds.items():
                print(f"  {name:<32} {time.strftime('%Y-%m-%d %H:%M', time.localtime(stamp))}")
        return EXIT_CLEAN


def cmd_db_import(args: argparse.Namespace) -> int:
    failed = False
    with _open_db(args) as db:
        for path in args.files:
            stats = ParseStats()
            try:
                result = db.add_many(
                    parse_file(path, source=args.source, label=args.label,
                               algorithm=args.algorithm, stats=stats)
                )
            except OSError as exc:
                _err(f"{path}: {exc}")
                failed = True
                continue
            print(
                f"{path}: +{human_count(result.inserted)} new, "
                f"{human_count(result.duplicates)} duplicate, "
                f"{human_count(stats.rejected + result.invalid)} rejected"
            )
        print(f"database now holds {human_count(db.count())} signatures")
    return EXIT_ERROR if failed else EXIT_CLEAN


def cmd_db_lookup(args: argparse.Namespace) -> int:
    found = False
    payload = []
    with _open_db(args) as db:
        for raw in args.hashes:
            value = normalize_hash(raw)
            algo = algorithm_for_hash(value)
            if algo is None:
                _err(f"'{raw}' is not a valid md5/sha1/sha256 hex digest")
                payload.append({"hash": raw, "valid": False})
                continue
            hit = db.lookup(value, algo)
            found = found or hit is not None
            if args.json:
                payload.append({
                    "hash": value, "algorithm": algo, "known": hit is not None,
                    "source": hit.source if hit else None,
                    "label": hit.label if hit else None,
                })
            elif hit is not None:
                label = hit.label or "known malware"
                print(f"MATCH   {value} [{algo}] {label} (source: {hit.source})")
            else:
                print(f"unknown {value} [{algo}]")

    if args.json:
        json.dump(payload, sys.stdout, indent=2)
        sys.stdout.write("\n")
    return EXIT_INFECTED if found else EXIT_CLEAN


def cmd_db_export(args: argparse.Namespace) -> int:
    with _open_db(args) as db:
        stream = open(args.output, "w", encoding="utf-8") if args.output else sys.stdout
        try:
            written = 0
            for sig in db.iter_signatures(args.source):
                stream.write(f"{sig.hash},{sig.label or ''}\n")
                written += 1
        finally:
            if args.output:
                stream.close()
        if args.output:
            print(f"wrote {human_count(written)} hashes to {args.output}")
    return EXIT_CLEAN


def cmd_db_remove(args: argparse.Namespace) -> int:
    with _open_db(args) as db:
        removed = sum(db.remove(value) for value in args.hashes)
        print(f"removed {human_count(removed)} signature(s)")
    return EXIT_CLEAN


def cmd_db_clear(args: argparse.Namespace) -> int:
    with _open_db(args) as db:
        target = f"source '{args.source}'" if args.source else "every signature"
        if not args.yes:
            answer = input(f"Delete {target} from {db.path}? [y/N] ").strip().lower()
            if answer not in ("y", "yes"):
                print("aborted")
                return EXIT_CLEAN
        removed = db.clear(args.source)
        db.vacuum()
        print(f"deleted {human_count(removed)} signature(s)")
    return EXIT_CLEAN


def cmd_db_seed(args: argparse.Namespace) -> int:
    with _open_db(args) as db:
        result = seed_builtin(db)
        print(f"seeded {human_count(result.inserted)} built-in signature(s) "
              f"({human_count(result.duplicates)} already present)")
    return EXIT_CLEAN


def cmd_quarantine_list(args: argparse.Namespace) -> int:
    directory = _quarantine_dir(args)
    entries = list_entries(directory)

    if getattr(args, "json", False):
        json.dump([e.to_dict() for e in entries], sys.stdout, indent=2, default=str)
        sys.stdout.write("\n")
        return EXIT_CLEAN

    if not entries:
        print(f"quarantine is empty ({directory})")
        return EXIT_CLEAN

    print(f"{'ID':<34} {'WHEN':<17} {'SIZE':>10}  ORIGINAL PATH")
    for entry in entries:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(entry.quarantined_at))
        print(f"{entry.entry_id:<34} {when:<17} {human_bytes(entry.size):>10}  "
              f"{entry.original_path}")
    print(f"\n{len(entries)} file(s) in {directory}")
    return EXIT_CLEAN


def cmd_quarantine_restore(args: argparse.Namespace) -> int:
    directory = _quarantine_dir(args)
    try:
        target = restore(args.entry_id, directory, destination=args.to,
                         overwrite=args.overwrite)
    except QuarantineError as exc:
        _err(str(exc))
        return EXIT_ERROR
    print(f"restored -> {target}")
    return EXIT_CLEAN


# -- entry point -----------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if getattr(args, "func", None) is None:
        parser.print_help()
        return EXIT_ERROR

    try:
        return args.func(args)
    except KeyboardInterrupt:
        _err("interrupted")
        return EXIT_ERROR
    except (OSError, RuntimeError, ValueError) as exc:
        _err(str(exc))
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
