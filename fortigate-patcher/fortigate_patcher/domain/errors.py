"""Exceptions raised by FortiGate Patcher."""

from __future__ import annotations

from pathlib import Path


class FortiGatePatcherError(Exception):
    """Base class for expected, user-facing failures."""


class ProfileError(FortiGatePatcherError):
    """A firmware profile is invalid or cannot be selected."""


class FirmwareError(FortiGatePatcherError):
    """Firmware input is unsupported, corrupt, or fails a safety invariant."""


class VerificationError(FortiGatePatcherError):
    """A generated artifact fails structural or fingerprint verification."""


class PlatformError(FortiGatePatcherError):
    """A host platform operation fails or violates a safety precondition."""


class MountCleanupError(PlatformError):
    """Unmounting a filesystem failed; the target device may still be mounted."""

    def __init__(
        self,
        message: str,
        *,
        mountpoint: Path | None = None,
        original_error: BaseException | None = None,
        cleanup_error: BaseException | None = None,
    ) -> None:
        super().__init__(message)
        self.mountpoint = mountpoint
        self.original_error = original_error
        self.cleanup_error = cleanup_error


class PlanError(FortiGatePatcherError):
    """A deployment plan is invalid, stale, or targets the wrong device."""


class ReportPersistenceError(PlanError):
    """The disk operation succeeded; repeating it is not a safe reporting retry."""


class RestoreRefusedError(PlatformError):
    """A precondition failed before any recovery write was attempted."""


class CredentialError(FortiGatePatcherError):
    """An environment credential cannot be generated or validated safely."""
