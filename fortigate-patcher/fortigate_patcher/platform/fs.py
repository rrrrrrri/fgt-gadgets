"""Atomic, mode-safe, fsync-backed file persistence helpers."""

from __future__ import annotations

import errno
import os
import shutil
import tempfile
from pathlib import Path

COPY_CHUNK_SIZE = 1024 * 1024


def fsync_directory(directory: Path) -> None:
    """Require the directory entry to be flushed; a visible rename is not proof."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(directory, flags)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        if exc.errno in {errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS}:
            detail = "directory sync unsupported; choose a different location supporting fsync"
        else:
            detail = f"directory sync failed; durability unconfirmed: {exc}"
        raise OSError(exc.errno, detail, str(directory)) from exc


def atomic_write_bytes(
    path: Path,
    data: bytes,
    *,
    mode: int = 0o644,
    sync_directory: bool = True,
) -> None:
    """Atomically write *data* with exact initial permissions and fsync durability."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_temp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary = Path(raw_temp)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        if sync_directory:
            fsync_directory(path.parent)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        temporary.unlink(missing_ok=True)
        raise


def atomic_write_text(
    path: Path,
    text: str,
    *,
    mode: int = 0o644,
    encoding: str = "utf-8",
    sync_directory: bool = True,
) -> None:
    """Atomically write UTF-8 (or specified) text with exact permissions and fsync."""
    atomic_write_bytes(
        path,
        text.encode(encoding),
        mode=mode,
        sync_directory=sync_directory,
    )


def atomic_copy_file(
    source: Path,
    target: Path,
    *,
    mode: int,
    sync_directory: bool = True,
) -> None:
    """Stream-copy *source* into *target* atomically with exact initial permissions."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_temp = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    temporary = Path(raw_temp)
    try:
        os.fchmod(fd, mode)
        with source.open("rb") as src, os.fdopen(fd, "wb") as dst:
            fd = -1
            shutil.copyfileobj(src, dst, length=COPY_CHUNK_SIZE)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(temporary, target)
        if sync_directory:
            fsync_directory(target.parent)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        temporary.unlink(missing_ok=True)
        raise
