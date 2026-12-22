"""Registered top-level firmware format adapters."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from fortigate_patcher.domain.environment import EnvironmentIdentity
from fortigate_patcher.domain.errors import FirmwareError
from fortigate_patcher.domain.policy import BuildPolicy
from fortigate_patcher.domain.profile import FirmwareProfile

from .flatkc import patch_flatkc_with_kernel, verify_flatkc
from .image import (
    RootfsBuildResult,
    build_patched_rootfs,
    verify_patched_rootfs_for_manifest,
)


class _PatchFlatkcFn(Protocol):
    def __call__(self, flatkc: bytes, profile: FirmwareProfile) -> tuple[bytes, bytes]: ...


class _VerifyFlatkcFn(Protocol):
    def __call__(
        self,
        stock_flatkc: bytes,
        patched_flatkc: bytes,
        profile: FirmwareProfile,
    ) -> bytes: ...


class _BuildRootfsFn(Protocol):
    def __call__(
        self,
        *,
        protected_rootfs: bytes,
        stock_flatkc: bytes,
        profile: FirmwareProfile,
        policy: BuildPolicy,
        environment: EnvironmentIdentity,
    ) -> RootfsBuildResult: ...


class _VerifyRootfsManifestFn(Protocol):
    def __call__(
        self,
        *,
        protected_rootfs: bytes,
        stock_flatkc: bytes,
        profile: FirmwareProfile,
        policy: BuildPolicy,
        environment_id: str,
        expected_client_fingerprint: str,
    ) -> tuple[RootfsBuildResult, str]: ...


@dataclass(frozen=True, slots=True)
class FirmwareAdapter:
    """Registered adapter binding kernel and rootfs build/verify primitives."""

    name: str
    patch_flatkc_with_kernel: _PatchFlatkcFn
    verify_flatkc: _VerifyFlatkcFn
    build_patched_rootfs: _BuildRootfsFn
    verify_patched_rootfs_for_manifest: _VerifyRootfsManifestFn


FIRMWARE_ADAPTERS: dict[str, FirmwareAdapter] = {
    "fortios-v8-vm64": FirmwareAdapter(
        name="fortios-v8-vm64",
        patch_flatkc_with_kernel=patch_flatkc_with_kernel,
        verify_flatkc=verify_flatkc,
        build_patched_rootfs=build_patched_rootfs,
        verify_patched_rootfs_for_manifest=verify_patched_rootfs_for_manifest,
    ),
}


def resolve_firmware_adapter(name: str) -> FirmwareAdapter:
    """Return a registered firmware adapter or fail closed."""
    try:
        return FIRMWARE_ADAPTERS[name]
    except KeyError as exc:
        raise FirmwareError(f"unsupported firmware adapter: {name}") from exc
