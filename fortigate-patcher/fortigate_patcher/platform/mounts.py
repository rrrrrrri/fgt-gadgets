"""Exception-safe Linux mount lifecycle management."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from fortigate_patcher.domain.errors import MountCleanupError

from .process import Runner

JOURNALED_EXT_FILESYSTEMS = frozenset({"ext3", "ext4"})


class MountManager:
    """Mount block devices and preserve unmount failures on every exit path."""

    def __init__(self, runner: Runner) -> None:
        """Create a mount manager backed by an injectable command runner."""
        self._runner = runner

    @contextmanager
    def mounted(
        self,
        device: Path,
        mountpoint: Path,
        *,
        read_only: bool = False,
        filesystem: str | None = None,
    ) -> Iterator[Path]:
        """Mount *device* for the duration of a context manager."""
        mountpoint.mkdir(parents=True, exist_ok=False)
        arguments: list[str | Path] = [self._runner.require("mount")]
        if filesystem is not None:
            arguments.extend(("-t", filesystem))
        if read_only:
            options = ["ro"]
            if filesystem in JOURNALED_EXT_FILESYSTEMS:
                options.append("noload")
            arguments.extend(("-o", ",".join(options)))
        arguments.extend((device, mountpoint))
        mounted = False
        body_error: BaseException | None = None
        try:
            self._runner.run(arguments)
            mounted = True
            yield mountpoint
        except BaseException as exc:
            body_error = exc
            raise
        finally:
            cleanup_error: BaseException | None = None
            if mounted:
                try:
                    self._runner.run([self._runner.require("umount"), mountpoint])
                # Even an interrupted unmount must block automatic recovery.
                except BaseException as exc:  # noqa: BLE001
                    cleanup_error = exc
            if cleanup_error is None:
                try:
                    mountpoint.rmdir()
                except OSError:
                    pass
            elif body_error is not None:
                raise MountCleanupError(
                    f"failed to unmount {mountpoint} after error ({body_error}): {cleanup_error}",
                    mountpoint=mountpoint,
                    original_error=body_error,
                    cleanup_error=cleanup_error,
                ) from body_error
            else:
                raise MountCleanupError(
                    f"failed to unmount {mountpoint}: {cleanup_error}",
                    mountpoint=mountpoint,
                    cleanup_error=cleanup_error,
                ) from cleanup_error
