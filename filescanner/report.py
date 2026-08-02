"""Human and machine readable scan output."""

from __future__ import annotations

import json
import os
import sys
import time
from typing import IO, Protocol

from .scanner import ScanResult, ScanStats, Verdict

_UNITS = ("B", "KB", "MB", "GB", "TB", "PB")


def human_bytes(count: float) -> str:
    for unit in _UNITS:
        if count < 1024 or unit == _UNITS[-1]:
            return f"{count:.0f} {unit}" if unit == "B" else f"{count:.1f} {unit}"
        count /= 1024
    return f"{count:.1f} PB"


def human_count(value: int) -> str:
    return f"{value:,}"


def human_duration(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes, secs = divmod(int(seconds), 60)
    return f"{minutes}m {secs}s"


class _Palette:
    """ANSI colours, disabled when output is not an interactive terminal."""

    __slots__ = ("red", "green", "yellow", "dim", "bold", "reset")

    def __init__(self, enabled: bool) -> None:
        self.red = "\033[31m" if enabled else ""
        self.green = "\033[32m" if enabled else ""
        self.yellow = "\033[33m" if enabled else ""
        self.dim = "\033[2m" if enabled else ""
        self.bold = "\033[1m" if enabled else ""
        self.reset = "\033[0m" if enabled else ""


def colour_enabled(stream: IO[str]) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty()


class Reporter(Protocol):
    def start(self, roots: list[str], algorithms: tuple[str, ...], signatures: int) -> None: ...
    def result(self, result: ScanResult) -> None: ...
    def finish(self, stats: ScanStats, elapsed: float) -> None: ...


class TextReporter:
    """Streams one line per interesting file, then a summary."""

    def __init__(
        self,
        stream: IO[str] | None = None,
        *,
        verbose: bool = False,
        quiet: bool = False,
        show_progress: bool = True,
    ) -> None:
        self.stream = stream or sys.stdout
        self.verbose = verbose
        self.quiet = quiet
        self.palette = _Palette(colour_enabled(self.stream))
        self._progress_stream = sys.stderr
        self._progress = (
            show_progress
            and not quiet
            and not verbose
            and colour_enabled(self._progress_stream)
        )
        self._seen = 0
        self._last_tick = 0.0

    def _write(self, text: str = "") -> None:
        self._clear_progress()
        print(text, file=self.stream)

    def _clear_progress(self) -> None:
        if self._progress and self._last_tick:
            self._progress_stream.write("\r\033[K")
            self._progress_stream.flush()

    def start(self, roots: list[str], algorithms: tuple[str, ...], signatures: int) -> None:
        if self.quiet:
            return
        c = self.palette
        self._write(f"{c.bold}filescanner{c.reset} scanning {', '.join(roots)}")
        self._write(
            f"{c.dim}signatures: {human_count(signatures)} | "
            f"algorithms: {', '.join(algorithms)}{c.reset}"
        )
        self._write()

    def result(self, result: ScanResult) -> None:
        c = self.palette
        self._seen += 1

        if result.verdict is Verdict.INFECTED:
            sig = result.signature
            label = (sig.label if sig and sig.label else "known malware") if sig else "?"
            self._write(
                f"{c.red}{c.bold}[INFECTED]{c.reset} {result.path}\n"
                f"           {c.dim}{sig.algo if sig else '?'}="
                f"{sig.hash if sig else '?'}{c.reset}\n"
                f"           {c.red}{label}{c.reset}"
                f"{c.dim} (source: {sig.source if sig else 'unknown'}){c.reset}"
            )
            return

        if result.verdict is Verdict.ERROR and not self.quiet:
            self._write(f"{c.yellow}[ERROR]{c.reset}    {result.path}: {result.detail}")
            return

        if self.verbose:
            if result.verdict is Verdict.SKIPPED:
                self._write(f"{c.dim}[SKIP]     {result.path}: {result.detail}{c.reset}")
            elif result.verdict is Verdict.CLEAN:
                primary = next(iter(result.digests.values()), "")
                self._write(f"{c.green}[OK]{c.reset}       {result.path} {c.dim}{primary}{c.reset}")
        elif self._progress:
            self._tick(result)

    def _tick(self, result: ScanResult) -> None:
        now = time.monotonic()
        if now - self._last_tick < 0.1:
            return
        self._last_tick = now
        name = os.path.basename(result.path)[:48]
        self._progress_stream.write(f"\r\033[K{self.palette.dim}scanned {self._seen}: {name}{self.palette.reset}")
        self._progress_stream.flush()

    def finish(self, stats: ScanStats, elapsed: float) -> None:
        self._clear_progress()
        if self.quiet:
            if stats.infected:
                print(f"{stats.infected} infected", file=self.stream)
            return

        c = self.palette
        rate = stats.bytes / elapsed if elapsed > 0 else 0.0
        self._write()
        self._write(f"{c.bold}Summary{c.reset}")
        self._write(f"  files scanned : {human_count(stats.files)}")
        self._write(f"  data hashed   : {human_bytes(stats.bytes)}")
        self._write(f"  clean         : {human_count(stats.clean)}")

        infected_colour = c.red + c.bold if stats.infected else c.green
        self._write(
            f"  infected      : {infected_colour}{human_count(stats.infected)}{c.reset}"
        )
        if stats.skipped:
            self._write(f"  skipped       : {human_count(stats.skipped)}")
        if stats.errors:
            self._write(f"  errors        : {c.yellow}{human_count(stats.errors)}{c.reset}")
        self._write(
            f"  elapsed       : {human_duration(elapsed)} "
            f"{c.dim}({human_bytes(rate)}/s){c.reset}"
        )


class JsonReporter:
    """Emits a single JSON document once the scan completes."""

    def __init__(self, stream: IO[str] | None = None, *, include_clean: bool = False) -> None:
        self.stream = stream or sys.stdout
        self.include_clean = include_clean
        self._results: list[ScanResult] = []
        self._meta: dict[str, object] = {}

    def start(self, roots: list[str], algorithms: tuple[str, ...], signatures: int) -> None:
        self._meta = {
            "roots": roots,
            "algorithms": list(algorithms),
            "signature_count": signatures,
            "started_at": int(time.time()),
        }

    def result(self, result: ScanResult) -> None:
        if result.verdict is Verdict.CLEAN and not self.include_clean:
            return
        if result.verdict is Verdict.SKIPPED and not self.include_clean:
            return
        self._results.append(result)

    def finish(self, stats: ScanStats, elapsed: float) -> None:
        document = {
            **self._meta,
            "elapsed_seconds": round(elapsed, 3),
            "summary": stats.to_dict(),
            "results": [r.to_dict() for r in self._results],
        }
        json.dump(document, self.stream, indent=2)
        self.stream.write("\n")


class JsonLinesReporter:
    """Emits one JSON object per result as it arrives, then a summary object."""

    def __init__(self, stream: IO[str] | None = None, *, include_clean: bool = False) -> None:
        self.stream = stream or sys.stdout
        self.include_clean = include_clean

    def _emit(self, payload: dict[str, object]) -> None:
        json.dump(payload, self.stream)
        self.stream.write("\n")
        self.stream.flush()

    def start(self, roots: list[str], algorithms: tuple[str, ...], signatures: int) -> None:
        self._emit({
            "event": "start",
            "roots": roots,
            "algorithms": list(algorithms),
            "signature_count": signatures,
        })

    def result(self, result: ScanResult) -> None:
        if not self.include_clean and result.verdict in (Verdict.CLEAN, Verdict.SKIPPED):
            return
        self._emit({"event": "result", **result.to_dict()})

    def finish(self, stats: ScanStats, elapsed: float) -> None:
        self._emit({
            "event": "summary",
            "elapsed_seconds": round(elapsed, 3),
            **stats.to_dict(),
        })
