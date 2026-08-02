# filescanner

A command-line file scanner that hashes files and checks them against a local
database of known malware hashes.

It is not a heuristic antivirus. It answers exactly one question, quickly and
without false positives: *has this exact file been seen before and flagged as
malicious?* The hash corpus comes from
[MalwareBazaar](https://bazaar.abuse.ch/), and you can import any other hash
list you have.

Pure standard library. No dependencies, no API keys, no telemetry, no network
access outside `filescanner update`.

```
$ filescanner scan ~/Downloads

filescanner scanning /home/me/Downloads
signatures: 1,115,464 | algorithms: sha256

[INFECTED] /home/me/Downloads/invoice_2026.pdf.exe
           sha256=b7d4...c19a
           AgentTesla (source: malwarebazaar)

Summary
  files scanned : 1,284
  data hashed   : 4.1 GB
  clean         : 1,283
  infected      : 1
  elapsed       : 33.1 s (127.0 MB/s)
```

## Install

Requires Python 3.10 or newer.

```bash
git clone https://github.com/Exodus032/filescanner.git
cd filescanner
pip install .
```

Or run it straight from the checkout without installing:

```bash
python -m filescanner --help
```

## Quick start

```bash
filescanner update              # download the hash corpus (~40 MB, once)
filescanner scan ~/Downloads    # scan a directory
```

`update` takes about 30 seconds on a first run and pulls roughly 1.1 million
SHA-256 hashes into a local SQLite database. After that it is incremental:
the server's ETag is cached, so a re-run that finds nothing new transfers
zero bytes.

## Commands

### `scan`

```bash
filescanner scan PATH [PATH ...] [options]
```

| Option | Effect |
| --- | --- |
| `-a, --algorithm ALGO` | Force `sha256`, `sha1` or `md5`. Repeatable. |
| `-j, --jobs N` | Hashing threads. Defaults to your core count, capped at 16. |
| `--max-size SIZE` | Skip files above a size, e.g. `500MB`. |
| `--min-size SIZE` | Skip files below a size. |
| `-x, --exclude GLOB` | Skip matching paths. Repeatable. A bare directory name excludes everything under it. |
| `--follow-symlinks` | Descend into symlinked directories. Loop-guarded by device+inode. |
| `--quarantine` | Move detections into the quarantine directory. |
| `--quarantine-dir DIR` | Override where that is. |
| `--json` / `--jsonl` | One JSON document, or one JSON object per line as results arrive. |
| `--include-clean` | Put clean files in the JSON output too. |
| `-v` / `-q` | Print every file / print only detections. |
| `--fail-on-error` | Exit non-zero if any file could not be read. |

Exit codes are built for scripting:

| Code | Meaning |
| --- | --- |
| `0` | Nothing matched |
| `1` | At least one file matched a known-bad hash |
| `2` | The command itself failed |

```bash
# nightly cron, alert on detection
filescanner scan /srv/uploads --quiet || mail -s "malware found" ops@example.com
```

### `update`

```bash
filescanner update                    # the two default feeds
filescanner update --recent           # only the 48-hour feeds, a few KB
filescanner update --all              # every feed
filescanner update --list             # what is available, and when it last synced
filescanner update -f malwarebazaar-md5
```

| Feed | Contents |
| --- | --- |
| `malwarebazaar-sha256` | Full SHA-256 corpus, ~40 MB |
| `malwarebazaar-sha1` | Full SHA-1 corpus, ~25 MB |
| `malwarebazaar-md5` | Full MD5 corpus, ~20 MB |
| `malwarebazaar-sha256-recent` | Last 48 hours, SHA-256 |
| `malwarebazaar-sha1-recent` | Last 48 hours, SHA-1 |
| `malwarebazaar-md5-recent` | Last 48 hours, MD5 |

### `db`

```bash
filescanner db stats                                  # what's in the database
filescanner db import iocs.txt --source my-ir-team    # add your own hashes
filescanner db lookup 275a021bbfb6489e...             # check one hash
filescanner db export -o all-hashes.txt
filescanner db remove <hash>
filescanner db clear --source my-ir-team
filescanner db seed                                   # re-add the bundled signatures
```

Import format is deliberately forgiving. One hash per line; `#` comments,
blank lines, quoted CSV and an optional label column all work:

```
# incident 2026-04-12
44d88612fea8a8f36de82e1278abb02f,Trojan.Generic
3395856ce81f2b7382dee72602f798b642f14140
"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","Dropper.X"
```

`db lookup` exits `1` when a hash is known, so it composes with shell tests.

### `quarantine`

Detections are moved, never deleted, and every quarantined file gets a JSON
sidecar recording where it came from and what matched.

```bash
filescanner scan /tmp --quarantine
filescanner quarantine list
filescanner quarantine restore <id>
filescanner quarantine restore <id> --to /some/other/path
```

### `hash`

Digest files without touching the database.

```bash
filescanner hash setup.exe
```

## How it decides which algorithms to hash with

MalwareBazaar publishes MD5, SHA-1 and SHA-256 lists of the *same* samples.
Hashing every file three ways would roughly quadruple scan time and find
nothing extra, so by default filescanner computes the smallest set of
algorithms that still covers every source in the database.

With only MalwareBazaar imported that is SHA-256 alone. Import an MD5-only
IOC list under a new source and MD5 is added back automatically, because now
there is something only MD5 can catch. `filescanner db stats` shows the
current choice on the `scans use` line, and `-a` overrides it.

Measured on a 6-core Ryzen against a warm 248 MB tree: 2.0 s with the default
single algorithm, 10.0 s when forced to all three, identical detections.

## Design notes

- **One read per file.** All requested digests are fed from the same buffer,
  and `readinto` writes straight into a reused `bytearray`, so a scan does no
  per-chunk allocation.
- **Threads, not processes.** `hashlib` releases the GIL, so a thread pool
  gets real parallelism and overlaps it with disk I/O. Work is submitted
  through a sliding window, so walking a million-file tree does not build a
  million futures first.
- **Lookups stay on one thread.** Workers only hash; the SQLite connection is
  never shared, which avoids both locking and the usual threading footguns.
- **`WITHOUT ROWID` storage.** `signatures` is keyed on `(hash, algo)`, so a
  lookup is one b-tree descent with no rowid indirection.
- **Conditional GET.** Feed ETags are cached in the database, so `update` on
  an unchanged feed costs one HTTP round trip and no download.

## Database location

| Platform | Path |
| --- | --- |
| Windows | `%LOCALAPPDATA%\filescanner\signatures.db` |
| macOS | `~/Library/Application Support/filescanner/signatures.db` |
| Linux | `$XDG_DATA_HOME/filescanner/signatures.db` |

Override with `--db PATH`, or set `FILESCANNER_DB` for the database and
`FILESCANNER_HOME` for the whole state directory.

## Verifying it works

A new database is seeded with the hashes of the
[EICAR test file](https://www.eicar.org/download-anti-malware-testfile/), a
harmless 68-byte string published so scanners can be tested safely. Download
it and scan the directory: filescanner reports `EICAR-Test-File`. Expect your
real antivirus to grab the file first, which is itself a reasonable sanity
check.

## Limitations

Worth being clear about, because hash matching is narrow by design:

- A single flipped byte changes the hash. Repacked or polymorphic malware
  will not match.
- Coverage is only as good as the imported feeds. Nothing here detects
  anything novel.
- Archives are hashed as opaque blobs; nothing is unpacked.
- No behavioural analysis, no heuristics, no real-time protection. Run this
  alongside a real endpoint product, not instead of one.

## Development

```bash
pip install -e ".[dev]"
python -m pytest
```

## License

MIT. See [LICENSE](LICENSE).

Hash data comes from [abuse.ch](https://abuse.ch/) under
[their terms of use](https://bazaar.abuse.ch/faq/#tos).
