"""QEMU process execution adapter with bounded timeout and interrupt cleanup."""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from fortigate_patcher.domain.progress import ProgressCallback, report_progress


@dataclass(frozen=True, slots=True)
class QemuRunResult:
    """Exit status and serial log from one bounded QEMU run."""

    returncode: int
    log_path: Path
    timed_out: bool


def _terminate_process(process: subprocess.Popen[bytes]) -> int:
    if process.poll() is not None:
        return process.returncode
    process.terminate()
    try:
        return process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        return process.wait(timeout=10)


def run_qemu(
    *,
    arguments: list[str | Path],
    log_path: Path,
    timeout_seconds: float,
    progress: ProgressCallback | None = None,
) -> QemuRunResult:
    """Run QEMU with a serial log and terminate it on timeout or interruption."""
    values = [str(value) for value in arguments]
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("wb") as log:
        process = subprocess.Popen(values, stdout=log, stderr=subprocess.STDOUT)
        timed_out = False
        started = time.monotonic()
        deadline = started + timeout_seconds
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    report_progress(
                        progress,
                        "qemu.smoke",
                        "QEMU reached the configured timeout; terminating it",
                    )
                    returncode = _terminate_process(process)
                    break
                try:
                    returncode = process.wait(timeout=min(5.0, remaining))
                    break
                except subprocess.TimeoutExpired:
                    elapsed = time.monotonic() - started
                    report_progress(
                        progress,
                        "qemu.smoke",
                        f"QEMU is still running ({elapsed:.0f}s elapsed)",
                    )
        except BaseException:
            _terminate_process(process)
            raise
    return QemuRunResult(returncode, log_path, timed_out)
