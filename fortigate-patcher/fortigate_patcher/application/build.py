"""Atomic deterministic image-build use case."""

from __future__ import annotations

import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from fortigate_patcher import __version__
from fortigate_patcher.domain.environment import EnvironmentIdentity
from fortigate_patcher.domain.errors import FirmwareError, VerificationError
from fortigate_patcher.domain.manifest import (
    BUILD_MANIFEST_NAME,
    BUILD_MANIFEST_SCHEMA_VERSION,
    ArtifactFingerprint,
    BuildManifest,
    load_build_manifest,
    serialize_build_manifest,
)
from fortigate_patcher.domain.policy import BuildPolicy
from fortigate_patcher.domain.profile import FirmwareProfile
from fortigate_patcher.domain.progress import ProgressCallback, report_progress
from fortigate_patcher.firmware.adapters import resolve_firmware_adapter
from fortigate_patcher.firmware.debug_runtime import (
    DEBUG_RUNTIME_NAME,
    verified_debug_runtime,
)
from fortigate_patcher.firmware.hashing import hash_file, sha256_bytes
from fortigate_patcher.firmware.stock import validate_stock_tree
from fortigate_patcher.firmware.vm_license import build_vm_license
from fortigate_patcher.platform.fs import atomic_write_bytes
from fortigate_patcher.platform.grub import GRUB_CONFIG_NAME, render_grub_config

from .verify import (
    artifact_names,
    manifest_outputs,
    verify_image,
)


@dataclass(frozen=True, slots=True)
class BuildResult:
    """Paths and public identity returned by a completed image build."""

    output_directory: Path
    manifest_path: Path
    environment_id: str
    client_fingerprint: str


def build_image(
    *,
    profile: FirmwareProfile,
    boot_directory: Path,
    output_directory: Path,
    policy: BuildPolicy,
    environment: EnvironmentIdentity,
    replace: bool = False,
    progress: ProgressCallback | None = None,
) -> BuildResult:
    """Build and verify a decoupled BOOT tree, then atomically publish it."""
    environment.validate()
    raw_output = output_directory.expanduser()
    if raw_output.is_symlink():
        raise FirmwareError(f"output directory must not be a symlink: {raw_output}")
    boot_directory = boot_directory.expanduser().resolve()
    output_directory = raw_output.resolve(strict=False)
    environment_directory = environment.directory.expanduser().resolve(strict=False)
    validate_build_directories(boot_directory, output_directory, environment_directory)
    report_progress(progress, "image.build", "validating stock BOOT files")
    validate_stock_tree(boot_directory, profile)
    if output_directory.exists():
        if not replace:
            raise FirmwareError(
                f"output directory already exists: {output_directory} (use --replace)"
            )
        _validate_replaceable_output_directory(output_directory)
    output_directory.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(
        tempfile.mkdtemp(prefix=f".{output_directory.name}.build-", dir=output_directory.parent)
    )
    previous: Path | None = None
    try:
        report_progress(progress, "image.build", "copying the stock file set to staging")
        for name in profile.required_inputs:
            target = staging / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(boot_directory / name, target)

        adapter = resolve_firmware_adapter(profile.firmware_adapter)
        stock_flatkc = (boot_directory / "flatkc").read_bytes()
        stock_rootfs = (boot_directory / "rootfs.gz").read_bytes()
        report_progress(progress, "image.build", "decrypting and patching rootfs")
        rootfs_result = adapter.build_patched_rootfs(
            protected_rootfs=stock_rootfs,
            stock_flatkc=stock_flatkc,
            profile=profile,
            policy=policy,
            environment=environment,
        )
        (staging / profile.patched_rootfs_name).write_bytes(rootfs_result.container)
        report_progress(progress, "image.build", "patching the kernel image")
        patched_flatkc, kernel = adapter.patch_flatkc_with_kernel(stock_flatkc, profile)
        (staging / profile.patched_flatkc_name).write_bytes(patched_flatkc)
        grub_path = staging / GRUB_CONFIG_NAME
        grub_path.parent.mkdir(parents=True, exist_ok=True)
        grub_path.write_bytes(render_grub_config(profile))
        if profile.license is not None:
            report_progress(progress, "image.build", "generating the per-environment VM license")
            atomic_write_bytes(
                staging / profile.license.output,
                build_vm_license(profile.license, environment.environment_id),
                mode=0o600,
                sync_directory=False,
            )
        if policy.debug.gdb or policy.debug.gdbserver:
            report_progress(progress, "image.build", "adding the verified debugger runtime")
            (staging / DEBUG_RUNTIME_NAME).write_bytes(verified_debug_runtime())

        report_progress(progress, "image.build", "fingerprinting generated artifacts")
        artifacts = {
            name: ArtifactFingerprint(
                size=(staging / name).stat().st_size,
                sha256=hash_file(staging / name),
            )
            for name in sorted(artifact_names(profile, policy))
        }
        core = {
            "kernel_elf": sha256_bytes(kernel),
            profile.patched_flatkc_name: sha256_bytes(patched_flatkc),
            "plaintext_rootfs_gzip": rootfs_result.plaintext_gzip_sha256,
            "rootfs_cpio": rootfs_result.cpio_sha256,
            **{
                f"patched_file:{name}": digest
                for name, digest in sorted(rootfs_result.patched_file_sha256.items())
            },
        }
        manifest = BuildManifest(
            schema_version=BUILD_MANIFEST_SCHEMA_VERSION,
            tool_version=__version__,
            profile_id=profile.profile_id,
            firmware_version=profile.version,
            firmware_build=profile.build,
            environment_id=environment.environment_id,
            client_public_key_fingerprint=environment.client_fingerprint,
            policy=MappingProxyType(policy.manifest_value()),
            outputs=MappingProxyType(manifest_outputs(profile)),
            core_fingerprints=MappingProxyType(core),
            artifacts=MappingProxyType(artifacts),
        )
        report_progress(progress, "image.build", "writing and verifying the build manifest")
        atomic_write_bytes(
            staging / BUILD_MANIFEST_NAME,
            serialize_build_manifest(manifest),
            mode=0o644,
            sync_directory=False,
        )
        verify_image(staging, profile, progress=progress)

        report_progress(progress, "image.build", f"publishing build: {output_directory}")
        if output_directory.exists():
            if not replace:
                raise FirmwareError(
                    f"output directory appeared before publish: {output_directory} (use --replace)"
                )
            _validate_replaceable_output_directory(output_directory)
            previous = Path(
                tempfile.mkdtemp(
                    prefix=f".{output_directory.name}.previous-",
                    dir=output_directory.parent,
                )
            )
            previous.rmdir()
            os.replace(output_directory, previous)
        try:
            os.replace(staging, output_directory)
        except BaseException:
            if previous is not None and previous.exists() and not output_directory.exists():
                os.replace(previous, output_directory)
            raise
        if previous is not None:
            shutil.rmtree(previous)
        result = BuildResult(
            output_directory=output_directory,
            manifest_path=output_directory / BUILD_MANIFEST_NAME,
            environment_id=environment.environment_id,
            client_fingerprint=environment.client_fingerprint,
        )
        report_progress(progress, "image.build", "completed")
        return result
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def _paths_overlap(first: Path, second: Path) -> bool:
    return first == second or first in second.parents or second in first.parents


def validate_build_directories(
    boot_directory: Path,
    output_directory: Path,
    environment_directory: Path | None = None,
) -> None:
    """Reject equal or nested BOOT, output, and environment paths."""
    raw_output = output_directory.expanduser()
    if raw_output.is_symlink():
        raise FirmwareError(f"output directory must not be a symlink: {raw_output}")
    boot = boot_directory.expanduser().resolve(strict=False)
    output = raw_output.resolve(strict=False)
    if _paths_overlap(boot, output):
        raise FirmwareError(
            "output directory must not equal or overlap the stock BOOT directory"
        )
    if environment_directory is not None:
        environment = environment_directory.expanduser().resolve(strict=False)
        if _paths_overlap(environment, output):
            raise FirmwareError(
                "output directory must not equal or overlap the environment directory"
            )
        if _paths_overlap(environment, boot):
            raise FirmwareError(
                "environment directory must not equal or overlap the stock BOOT directory"
            )


def _validate_replaceable_output_directory(output_directory: Path) -> None:
    if output_directory.is_symlink() or not output_directory.is_dir():
        raise FirmwareError(f"refusing to replace non-directory output path: {output_directory}")
    if not any(output_directory.iterdir()):
        return
    manifest_path = output_directory / BUILD_MANIFEST_NAME
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise FirmwareError(
            f"refusing to replace non-build directory without {BUILD_MANIFEST_NAME}: "
            f"{output_directory}"
        )
    try:
        manifest = load_build_manifest(manifest_path)
    except VerificationError as exc:
        raise FirmwareError(
            f"refusing to replace directory with invalid {BUILD_MANIFEST_NAME}: "
            f"{output_directory}: {exc}"
        ) from exc
    allowed_files = set(manifest.artifacts) | {BUILD_MANIFEST_NAME}
    allowed_dirs = {
        parent.as_posix()
        for name in allowed_files
        for parent in Path(name).parents
        if parent != Path(".")
    }
    for path in output_directory.rglob("*"):
        relative = path.relative_to(output_directory).as_posix()
        if path.is_symlink():
            raise FirmwareError(
                f"refusing to replace directory containing symlink: {relative}"
            )
        if path.is_dir():
            if relative not in allowed_dirs:
                raise FirmwareError(
                    f"refusing to replace directory containing unmanaged subdirectory: {relative}"
                )
        elif not path.is_file() or relative not in allowed_files:
            raise FirmwareError(
                f"refusing to replace directory containing unmanaged file: {relative}"
            )
