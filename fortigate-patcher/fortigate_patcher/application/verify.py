"""Static verification of a complete decoupled image build."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from fortigate_patcher.domain.errors import VerificationError
from fortigate_patcher.domain.manifest import (
    BUILD_MANIFEST_NAME,
    BuildManifest,
    load_build_manifest,
)
from fortigate_patcher.domain.policy import BuildPolicy, policy_from_mapping
from fortigate_patcher.domain.profile import FirmwareProfile
from fortigate_patcher.domain.progress import ProgressCallback, report_progress
from fortigate_patcher.firmware.adapters import resolve_firmware_adapter
from fortigate_patcher.firmware.debug_runtime import (
    DEBUG_RUNTIME_NAME,
    verify_debug_runtime_data,
)
from fortigate_patcher.firmware.hashing import hash_file, sha256_bytes
from fortigate_patcher.firmware.stock import validate_stock_tree
from fortigate_patcher.firmware.vm_license import verify_vm_license
from fortigate_patcher.platform.grub import GRUB_CONFIG_NAME, render_grub_config


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Verified build identity and artifact count."""

    directory: Path
    profile_id: str
    environment_id: str
    client_fingerprint: str
    artifact_count: int


def artifact_names(profile: FirmwareProfile, policy: BuildPolicy) -> set[str]:
    """Return the exact files represented in a build manifest."""
    names = {
        *profile.required_inputs,
        profile.patched_flatkc_name,
        profile.patched_rootfs_name,
        GRUB_CONFIG_NAME,
    }
    if policy.debug.gdb or policy.debug.gdbserver:
        names.add(DEBUG_RUNTIME_NAME)
    if profile.license_output_name is not None:
        names.add(profile.license_output_name)
    return names


def manifest_outputs(profile: FirmwareProfile) -> dict[str, str]:
    """Return the profile-controlled output paths recorded in the manifest."""
    outputs = {
        "flatkc": profile.patched_flatkc_name,
        "rootfs": profile.patched_rootfs_name,
        "grub": GRUB_CONFIG_NAME,
    }
    if profile.license_output_name is not None:
        outputs["license"] = profile.license_output_name
    return outputs


def verify_image(
    directory: Path,
    profile: FirmwareProfile,
    *,
    progress: ProgressCallback | None = None,
) -> VerificationResult:
    """Fail closed unless a build is complete, decoupled, and reproducible."""
    directory = directory.resolve()
    report_progress(progress, "image.verify", f"loading build: {directory}")
    if not directory.is_dir():
        raise VerificationError(f"build directory does not exist: {directory}")
    manifest = load_build_manifest(directory / BUILD_MANIFEST_NAME)
    _verify_manifest_identity(manifest, profile)
    try:
        policy = policy_from_mapping(manifest.policy)
    except Exception as exc:
        if isinstance(exc, VerificationError):
            raise
        raise VerificationError(f"invalid policy in build manifest: {exc}") from exc
    expected_artifacts = artifact_names(profile, policy)
    if set(manifest.artifacts) != expected_artifacts:
        missing = sorted(expected_artifacts - set(manifest.artifacts))
        extra = sorted(set(manifest.artifacts) - expected_artifacts)
        raise VerificationError(
            f"build artifact set mismatch: missing={missing or 'none'} extra={extra or 'none'}"
        )
    expected_files = expected_artifacts | {BUILD_MANIFEST_NAME}
    expected_dirs = {
        parent.as_posix()
        for name in expected_files
        for parent in Path(name).parents
        if parent != Path(".")
    }
    actual_files: set[str] = set()
    for path in directory.rglob("*"):
        relative = path.relative_to(directory).as_posix()
        if path.is_symlink():
            raise VerificationError(f"build directory contains a symlink: {relative}")
        if path.is_dir():
            if relative not in expected_dirs:
                raise VerificationError(
                    f"build directory contains an unexpected subdirectory: {relative}"
                )
        elif path.is_file():
            actual_files.add(relative)
        else:
            raise VerificationError(f"build directory contains a non-regular entry: {relative}")
    if actual_files != expected_files:
        missing = sorted(expected_files - actual_files)
        extra = sorted(actual_files - expected_files)
        raise VerificationError(
            f"build directory file set mismatch: missing={missing or 'none'} "
            f"extra={extra or 'none'}"
        )
    report_progress(progress, "image.verify", "checking artifact sizes and SHA-256 values")
    for index, (name, record) in enumerate(manifest.artifacts.items(), start=1):
        report_progress(
            progress,
            "image.verify",
            f"checking artifact {index}/{len(manifest.artifacts)}: {name}",
        )
        path = directory / name
        if path.stat().st_size != record.size or hash_file(path) != record.sha256:
            raise VerificationError(f"artifact fingerprint mismatch: {name}")

    report_progress(progress, "image.verify", "validating unchanged stock files")
    validate_stock_tree(directory, profile)
    adapter = resolve_firmware_adapter(profile.firmware_adapter)
    stock_flatkc = (directory / "flatkc").read_bytes()
    patched_flatkc = (directory / profile.patched_flatkc_name).read_bytes()
    protected_rootfs = (directory / profile.patched_rootfs_name).read_bytes()
    if patched_flatkc == stock_flatkc:
        raise VerificationError("patched flatkc unexpectedly equals stock flatkc")
    if protected_rootfs == (directory / "rootfs.gz").read_bytes():
        raise VerificationError("patched rootfs unexpectedly equals stock rootfs")
    report_progress(progress, "image.verify", "verifying patched kernel invariants")
    kernel = adapter.verify_flatkc(stock_flatkc, patched_flatkc, profile)
    if (directory / GRUB_CONFIG_NAME).read_bytes() != render_grub_config(profile):
        raise VerificationError("GRUB configuration does not match the selected profile")
    if policy.debug.gdb or policy.debug.gdbserver:
        report_progress(progress, "image.verify", "verifying debugger runtime")
        verify_debug_runtime_data((directory / DEBUG_RUNTIME_NAME).read_bytes())
    if profile.license is not None:
        report_progress(progress, "image.verify", "verifying VM-license identity")
        verify_vm_license(
            (directory / profile.license.output).read_bytes(),
            profile.license,
            manifest.environment_id,
        )

    report_progress(progress, "image.verify", "verifying payload and public-key identity")
    rootfs_result, fingerprint = adapter.verify_patched_rootfs_for_manifest(
        protected_rootfs=protected_rootfs,
        stock_flatkc=stock_flatkc,
        profile=profile,
        policy=policy,
        environment_id=manifest.environment_id,
        expected_client_fingerprint=manifest.client_public_key_fingerprint,
    )
    expected_core = {
        "kernel_elf": sha256_bytes(kernel),
        profile.patched_flatkc_name: sha256_bytes(patched_flatkc),
        "plaintext_rootfs_gzip": rootfs_result.plaintext_gzip_sha256,
        "rootfs_cpio": rootfs_result.cpio_sha256,
        **{
            f"patched_file:{name}": digest
            for name, digest in sorted(rootfs_result.patched_file_sha256.items())
        },
    }
    if dict(manifest.core_fingerprints) != expected_core:
        raise VerificationError("build core fingerprints differ from generated contents")
    result = VerificationResult(
        directory=directory,
        profile_id=profile.profile_id,
        environment_id=manifest.environment_id,
        client_fingerprint=fingerprint,
        artifact_count=len(manifest.artifacts),
    )
    report_progress(progress, "image.verify", "completed")
    return result


def _verify_manifest_identity(manifest: BuildManifest, profile: FirmwareProfile) -> None:
    if (
        manifest.profile_id != profile.profile_id
        or manifest.firmware_version != profile.version
        or manifest.firmware_build != profile.build
    ):
        raise VerificationError("build manifest does not match the selected profile")
    expected_outputs = manifest_outputs(profile)
    if dict(manifest.outputs) != expected_outputs:
        raise VerificationError("build manifest output names do not match the profile")
