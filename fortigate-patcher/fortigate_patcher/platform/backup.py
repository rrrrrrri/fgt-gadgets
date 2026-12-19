"""Full-disk zstd backup and verified restoration without a command shell."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from fortigate_patcher.domain.errors import PlatformError, RestoreRefusedError
from fortigate_patcher.domain.progress import ProgressCallback, report_progress
from fortigate_patcher.firmware.hashing import PROGRESS_INTERVAL, hash_file

from .fs import atomic_write_text, fsync_directory
from .process import Runner


@dataclass(frozen=True, slots=True)
class DiskBackup:
    """Verified fingerprints for one compressed full-disk recovery image."""

    image: Path
    compressed_sha256: str
    disk_sha256: str
    disk_size: int


def create_backup_directory(directory: Path, *, exist_ok: bool = False) -> None:
    """Persist each newly created directory's entry in its parent, too."""
    if not directory.parent.exists():
        create_backup_directory(directory.parent, exist_ok=True)
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        if not exist_ok or not directory.is_dir():
            raise
    else:
        fsync_directory(directory.parent)
    fsync_directory(directory)


def create_disk_backup(
    *,
    device: Path,
    image: Path,
    expected_size: int,
    runner: Runner,
    progress: ProgressCallback | None = None,
) -> DiskBackup:
    """Hash and compress a whole disk, verify zstd, and write a sidecar manifest."""
    sidecar = image.with_suffix(image.suffix + ".json")
    for path in (image, sidecar):
        if path.exists() or path.is_symlink():
            raise PlatformError(f"refusing to overwrite existing disk backup: {path}")
    if not image.parent.is_dir():
        create_backup_directory(image.parent)
    zstd = runner.require("zstd")
    temporary: Path | None = None
    try:
        with (
            tempfile.TemporaryFile() as stderr_file,
            tempfile.NamedTemporaryFile(
                prefix=f".{image.name}.", suffix=".partial", dir=image.parent, delete=False
            ) as output,
        ):
            temporary = Path(output.name)
            report_progress(
                progress,
                "disk.backup",
                "reading and compressing the complete disk",
                completed=0,
                total=expected_size,
            )
            compressor = subprocess.Popen(
                [zstd, "-T0", "-3", "-c"],
                stdin=subprocess.PIPE,
                stdout=output,
                stderr=stderr_file,
            )
            assert compressor.stdin is not None
            disk_digest = hashlib.sha256()
            disk_size = 0
            last_reported = 0
            broken_pipe = False
            try:
                with device.open("rb", buffering=0) as source:
                    while chunk := source.read(1024 * 1024):
                        disk_digest.update(chunk)
                        disk_size += len(chunk)
                        try:
                            compressor.stdin.write(chunk)
                        except BrokenPipeError:
                            broken_pipe = True
                            break
                        if disk_size - last_reported >= PROGRESS_INTERVAL:
                            report_progress(
                                progress,
                                "disk.backup",
                                "reading and compressing the complete disk",
                                completed=disk_size,
                                total=expected_size,
                            )
                            last_reported = disk_size
                try:
                    compressor.stdin.close()
                except BrokenPipeError:
                    broken_pipe = True
                returncode = compressor.wait()
            except BaseException:
                try:
                    compressor.stdin.close()
                except OSError:
                    pass
                compressor.kill()
                compressor.wait()
                raise
            diagnostic = _read_temp_stderr(stderr_file)
            output.flush()
            os.fsync(output.fileno())
        if disk_size != last_reported:
            report_progress(
                progress,
                "disk.backup",
                "reading and compressing the complete disk",
                completed=disk_size,
                total=expected_size,
            )
        if returncode != 0 or broken_pipe:
            detail = diagnostic or f"exit status {returncode}"
            raise PlatformError(f"zstd disk backup failed: {detail}")
        disk_sha256 = disk_digest.hexdigest()
        if disk_size != expected_size:
            raise PlatformError(f"disk source size mismatch: {disk_size} != {expected_size}")
        report_progress(progress, "disk.backup", "testing the compressed zstd stream")
        runner.run([zstd, "--test", "--", temporary])
        backup_sha256, backup_size = _hash_zstd_contents(
            temporary,
            zstd,
            progress=progress,
            stage="disk.backup",
            message="verifying decompressed backup contents",
            total=expected_size,
        )
        if backup_size != expected_size:
            raise PlatformError(f"disk backup size mismatch: {backup_size} != {expected_size}")
        if backup_sha256 != disk_sha256:
            raise PlatformError("decompressed disk backup differs from the bytes read from source")
        os.replace(temporary, image)
        fsync_directory(image.parent)
    except BaseException:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
        raise
    compressed_size = image.stat().st_size
    report_progress(progress, "disk.backup", "hashing the compressed backup image")
    compressed_sha256 = hash_file(
        image,
        progress=lambda completed: report_progress(
            progress,
            "disk.backup",
            "hashing the compressed backup image",
            completed=completed,
            total=compressed_size,
        ),
    )
    backup = DiskBackup(image, compressed_sha256, disk_sha256, expected_size)
    atomic_write_text(
        sidecar,
        json.dumps(
            {
                "schema_version": 1,
                "image": image.name,
                "compressed_sha256": compressed_sha256,
                "disk_sha256": disk_sha256,
                "disk_size": expected_size,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        mode=0o600,
    )
    report_progress(progress, "disk.backup", f"verified backup: {image}")
    return backup


def _backup_file_state(image: Path) -> tuple[tuple[int, ...], ...]:
    """Detect replacement or modification, excluding atime changed by our own reads."""
    entries = []
    for path in (image, image.with_suffix(image.suffix + ".json")):
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise PlatformError("expected a regular backup image and sidecar")
        entries.append((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))
    return tuple(entries)


def _verify_restore_source(
    *,
    image: Path,
    expected_size: int,
    expected_backup: DiskBackup | None,
    runner: Runner,
    progress: ProgressCallback | None,
) -> tuple[str, str]:
    """Validate both hashes and, for automatic recovery, pin them to this operation."""
    sidecar = image.with_suffix(image.suffix + ".json")
    try:
        document = json.loads(sidecar.read_text(encoding="utf-8"))
        compressed_sha256 = document["compressed_sha256"]
        expected_disk_sha256 = document["disk_sha256"]
        recorded_size = document["disk_size"]
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise PlatformError(f"invalid backup sidecar: {sidecar}") from exc
    if type(recorded_size) is not int or recorded_size != expected_size:
        raise PlatformError("backup disk size differs from target device")
    if not isinstance(compressed_sha256, str) or not isinstance(expected_disk_sha256, str):
        raise PlatformError("backup sidecar contains invalid fingerprints")
    if expected_backup is not None and (
        document.get("schema_version") != 1
        or document.get("image") != image.name
        or DiskBackup(image, compressed_sha256, expected_disk_sha256, recorded_size)
        != expected_backup
    ):
        raise PlatformError("backup no longer matches the verified pre-write backup")
    image_size = image.stat().st_size
    if hash_file(
        image,
        progress=lambda completed: report_progress(
            progress,
            "disk.restore",
            "hashing the compressed backup image",
            completed=completed,
            total=image_size,
        ),
    ) != compressed_sha256:
        raise PlatformError("compressed backup fingerprint mismatch")
    zstd = runner.require("zstd")
    backup_sha256, backup_size = _hash_zstd_contents(
        image,
        zstd,
        progress=progress,
        stage="disk.restore",
        message="verifying decompressed backup contents",
        total=expected_size,
    )
    if backup_size != expected_size:
        raise PlatformError("decompressed backup size differs from target device")
    if backup_sha256 != expected_disk_sha256:
        raise PlatformError("decompressed backup fingerprint differs from its sidecar")
    return zstd, expected_disk_sha256


def restore_disk_backup(
    *,
    image: Path,
    device: Path,
    confirm_device: Path,
    expected_size: int,
    runner: Runner,
    progress: ProgressCallback | None = None,
    expected_backup: DiskBackup | None = None,
    recheck_target: Callable[[], None] | None = None,
) -> str:
    """Restore only after backup verification and any final target safety check."""
    report_progress(progress, "disk.restore", "validating target and backup metadata")
    try:
        original_path = device
        device = device.resolve(strict=True)
        if confirm_device.resolve(strict=True) != device:
            raise PlatformError("--confirm-device does not match the restore target")
        if (expected_backup is None) != (recheck_target is None):
            raise PlatformError("incomplete automatic recovery safeguards")
        if expected_backup is not None and original_path != device:
            raise PlatformError("automatic recovery target path changed")
        initial_files = _backup_file_state(image) if expected_backup is not None else None
        zstd, expected_disk_sha256 = _verify_restore_source(
            image=image,
            expected_size=expected_size,
            expected_backup=expected_backup,
            runner=runner,
            progress=progress,
        )
        # Reading the full backup can take a long time. Do not trust an earlier probe.
        if recheck_target is not None:
            recheck_target()
            if _backup_file_state(image) != initial_files:
                raise PlatformError("backup files changed during verification")
    except (OSError, PlatformError) as exc:
        raise RestoreRefusedError(str(exc)) from exc
    dd = runner.require("dd")
    report_progress(
        progress,
        "disk.restore",
        "writing the complete backup to the target disk",
        completed=0,
        total=expected_size,
    )
    with (
        tempfile.TemporaryFile() as decompressor_stderr_file,
        tempfile.TemporaryFile() as writer_stderr_file,
    ):
        decompressor = subprocess.Popen(
            [zstd, "-d", "-c", "--", str(image)],
            stdout=subprocess.PIPE,
            stderr=decompressor_stderr_file,
        )
        assert decompressor.stdout is not None
        writer: subprocess.Popen[bytes] | None = None
        written = 0
        last_reported = 0
        broken_pipe = False
        try:
            writer = subprocess.Popen(
                [dd, f"of={device}", "bs=4M", "conv=fsync", "status=none"],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=writer_stderr_file,
            )
            assert writer.stdin is not None
            while chunk := decompressor.stdout.read(1024 * 1024):
                try:
                    writer.stdin.write(chunk)
                except BrokenPipeError:
                    broken_pipe = True
                    break
                written += len(chunk)
                if written - last_reported >= PROGRESS_INTERVAL:
                    report_progress(
                        progress,
                        "disk.restore",
                        "writing the complete backup to the target disk",
                        completed=written,
                        total=expected_size,
                    )
                    last_reported = written
            try:
                writer.stdin.close()
            except BrokenPipeError:
                broken_pipe = True
            decompressor.stdout.close()
            writer_returncode = writer.wait()
            if broken_pipe and decompressor.poll() is None:
                decompressor.terminate()
            decompressor_returncode = decompressor.wait()
        except BaseException:
            if writer is not None:
                if writer.stdin is not None:
                    try:
                        writer.stdin.close()
                    except OSError:
                        pass
                writer.kill()
                writer.wait()
            decompressor.stdout.close()
            decompressor.kill()
            decompressor.wait()
            raise
        writer_stderr = _read_temp_stderr(writer_stderr_file)
        decompressor_stderr = _read_temp_stderr(decompressor_stderr_file)
    if writer_returncode != 0 or decompressor_returncode != 0 or broken_pipe:
        parts = [part for part in (writer_stderr, decompressor_stderr) if part]
        detail = "; ".join(parts) or (
            f"dd exit={writer_returncode}, zstd exit={decompressor_returncode}"
        )
        raise PlatformError(f"disk restore failed: {detail}")
    if written != expected_size:
        raise PlatformError(f"restored byte count differs from target size: {written}")
    report_progress(
        progress,
        "disk.restore",
        "writing the complete backup to the target disk",
        completed=expected_size,
        total=expected_size,
    )
    actual = hash_file(
        device,
        progress=lambda completed: report_progress(
            progress,
            "disk.restore",
            "verifying the restored disk SHA-256",
            completed=completed,
            total=expected_size,
        ),
    )
    if actual != expected_disk_sha256:
        raise PlatformError(
            f"restored disk fingerprint mismatch: {actual} != {expected_disk_sha256}"
        )
    report_progress(progress, "disk.restore", "completed")
    return actual


def _hash_zstd_contents(
    image: Path,
    zstd: str,
    *,
    progress: ProgressCallback | None,
    stage: str,
    message: str,
    total: int,
) -> tuple[str, int]:
    """Stream-decompress an image and return its content digest and byte count."""
    with tempfile.TemporaryFile() as stderr_file:
        process = subprocess.Popen(
            [zstd, "-d", "-c", "--", str(image)],
            stdout=subprocess.PIPE,
            stderr=stderr_file,
        )
        assert process.stdout is not None
        digest = hashlib.sha256()
        size = 0
        last_reported = 0
        report_progress(progress, stage, message, completed=0, total=total)
        try:
            while chunk := process.stdout.read(1024 * 1024):
                digest.update(chunk)
                size += len(chunk)
                if size - last_reported >= PROGRESS_INTERVAL:
                    report_progress(progress, stage, message, completed=size, total=total)
                    last_reported = size
        except BaseException:
            process.stdout.close()
            process.kill()
            process.wait()
            raise
        process.stdout.close()
        returncode = process.wait()
        diagnostic = _read_temp_stderr(stderr_file)
    if returncode != 0:
        detail = diagnostic or f"exit status {returncode}"
        raise PlatformError(f"cannot verify decompressed disk backup: {detail}")
    if size != last_reported:
        report_progress(progress, stage, message, completed=size, total=total)
    return digest.hexdigest(), size


def _read_temp_stderr(handle: IO[bytes]) -> str:
    handle.flush()
    handle.seek(0)
    return handle.read().decode("utf-8", errors="replace").strip()
