"""Read-only disk planning, stale-plan validation, deployment, and recovery."""

from __future__ import annotations

import json
import shutil
import uuid
from collections.abc import Callable, Mapping
from contextlib import ExitStack
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import NoReturn

from fortigate_patcher.application.profiles import resolve_profile
from fortigate_patcher.domain.deployment import (
    DEPLOYMENT_PLAN_NAME,
    DEPLOYMENT_PLAN_SCHEMA_VERSION,
    DeploymentPlan,
    PlannedDevice,
    PlannedLayout,
    PlannedPartition,
    load_deployment_plan,
    serialize_deployment_plan,
)
from fortigate_patcher.domain.environment import EnvironmentIdentity
from fortigate_patcher.domain.errors import (
    MountCleanupError,
    PlanError,
    PlatformError,
    ReportPersistenceError,
    RestoreRefusedError,
)
from fortigate_patcher.domain.manifest import BUILD_MANIFEST_NAME, load_build_manifest
from fortigate_patcher.domain.policy import BuildPolicy, policy_from_mapping
from fortigate_patcher.domain.profile import FirmwareProfile
from fortigate_patcher.domain.progress import ProgressCallback, report_progress
from fortigate_patcher.firmware.hashing import hash_file
from fortigate_patcher.firmware.vm_license import derive_vm_license_identity
from fortigate_patcher.platform.backup import (
    DiskBackup,
    create_backup_directory,
    create_disk_backup,
    restore_disk_backup,
)
from fortigate_patcher.platform.block_device import (
    BlockDeviceState,
    LayoutPlan,
    LinuxBlockDeviceInspector,
    calculate_layout,
)
from fortigate_patcher.platform.credentials import (
    HostIdentity,
    create_or_load_environment,
    default_environment_root,
    generate_dropbear_host_keys,
    load_environment,
)
from fortigate_patcher.platform.deployment import (
    assert_no_disabled_feature_residue,
    deploy_build,
)
from fortigate_patcher.platform.fs import atomic_write_bytes, atomic_write_text
from fortigate_patcher.platform.mounts import MountManager
from fortigate_patcher.platform.process import Runner, SubprocessRunner, require_root

from .build import build_image
from .verify import verify_image


@dataclass(frozen=True, slots=True)
class DiskPlanResult:
    """Typed result returned after creating a verified read-only deployment plan."""

    plan_path: Path
    plan: DeploymentPlan
    ssh_port: int
    vm_license_adapter: str | None = None
    vm_license_sku: str | None = None
    vm_license_serial: str | None = None
    vm_license_uuid: str | None = None


@dataclass(frozen=True, slots=True)
class DiskApplyResult:
    """Typed result returned after a verified disk deployment."""

    report_path: Path
    plan_id: str
    profile_id: str
    device: Path
    backup_image: Path
    environment_id: str
    environment_directory: Path
    client_public_key_fingerprint: str
    ssh_port: int
    host_public_key_fingerprints: Mapping[str, str]
    vm_license_adapter: str | None = None
    vm_license_sku: str | None = None
    vm_license_serial: str | None = None
    vm_license_uuid: str | None = None


@dataclass(frozen=True, slots=True)
class _ValidatedApplyContext:
    plan: DeploymentPlan
    plan_file: Path
    plan_parent: Path
    profile: FirmwareProfile
    policy: BuildPolicy
    environment: EnvironmentIdentity
    current: BlockDeviceState
    layout: LayoutPlan
    build_directory: Path
    backup_directory: Path


def _license_summary(
    profile: FirmwareProfile, environment_id: str
) -> tuple[str | None, str | None, str | None, str | None]:
    if profile.license is None:
        return (None, None, None, None)
    identity = derive_vm_license_identity(environment_id, profile.license.sku)
    return (profile.license.adapter, profile.license.sku, identity.serial, identity.uuid_hex)


def create_disk_plan(
    *,
    profile: FirmwareProfile,
    device: Path,
    workspace: Path,
    backup_directory: Path,
    policy: BuildPolicy,
    environment_directory: Path | None = None,
    runner: Runner | None = None,
    progress: ProgressCallback | None = None,
) -> DiskPlanResult:
    """Build artifacts and write a plan while proving the target disk is unchanged."""
    report_progress(progress, "disk.plan", "checking privileges")
    require_root()
    runner = runner or SubprocessRunner(progress=progress)
    inspector = LinuxBlockDeviceInspector(runner)
    report_progress(progress, "disk.plan", "validating workspace, backup, and environment paths")
    workspace = workspace.expanduser().resolve(strict=False)
    backup_directory = backup_directory.expanduser().resolve(strict=False)
    env_probe = (
        environment_directory.expanduser().resolve(strict=False)
        if environment_directory is not None
        else default_environment_root().expanduser().resolve(strict=False)
    )
    plan_path = workspace / DEPLOYMENT_PLAN_NAME
    if plan_path.exists():
        raise PlanError(f"deployment plan already exists: {plan_path}")

    report_progress(progress, "disk.plan", f"inspecting target device: {device}")
    initial = inspector.inspect(device)
    report_progress(
        progress,
        "disk.plan",
        f"validating safety constraints and partition layout for {initial.path}",
    )
    inspector.assert_safe_target(
        initial,
        (workspace, backup_directory, env_probe),
        require_writable=True,
    )
    layout = calculate_layout(initial)
    disk_hash_before = _hash_device(
        initial.path,
        initial.size_bytes,
        progress,
        "disk.plan",
        "hashing target disk before planning",
    )
    report_progress(progress, "disk.plan", "preparing workspace and target environment")
    workspace.mkdir(parents=True, exist_ok=True)
    create_backup_directory(backup_directory, exist_ok=True)
    environment = create_or_load_environment(environment_directory, runner)
    inspector.assert_safe_target(initial, (environment.directory,), require_writable=True)
    plan_id = str(uuid.uuid4())
    build_directory = workspace / f"build-{profile.profile_id}-{environment.environment_id}"
    mountpoint = workspace / f".boot-readonly-{plan_id}"
    mounts = MountManager(runner)
    boot_partition = initial.partition(1)
    report_progress(progress, "disk.plan", "mounting target partitions read-only")
    with ExitStack() as stack:
        boot = stack.enter_context(
            mounts.mounted(
                boot_partition.path,
                mountpoint,
                read_only=True,
                filesystem=boot_partition.filesystem,
            )
        )
        patch_readonly: Path | None = None
        if layout.reuse_partition4:
            patch_partition = initial.partition(4)
            patch_readonly = stack.enter_context(
                mounts.mounted(
                    patch_partition.path,
                    workspace / f".patch-readonly-{plan_id}",
                    read_only=True,
                    filesystem=patch_partition.filesystem,
                )
            )
        assert_no_disabled_feature_residue(
            profile=profile,
            policy=policy,
            boot_mount=boot,
            patch_mount=patch_readonly,
        )
        build_result = build_image(
            profile=profile,
            boot_directory=boot,
            output_directory=build_directory,
            policy=policy,
            environment=environment,
            replace=False,
            progress=progress,
        )
    if build_result.environment_id != environment.environment_id:
        raise PlanError("built image environment differs from requested environment")

    report_progress(progress, "disk.plan", "re-inspecting the target after read-only work")
    final = inspector.inspect(initial.path)
    disk_hash_after = _hash_device(
        final.path,
        final.size_bytes,
        progress,
        "disk.plan",
        "hashing target disk after planning",
    )
    if disk_hash_after != disk_hash_before:
        raise PlanError("disk changed during read-only planning")
    _require_same_device_snapshot(initial, final)
    plan_backup_directory = backup_directory / plan_id
    backup_image = plan_backup_directory / f"{initial.path.name}.img.zst"
    plan = DeploymentPlan(
        schema_version=DEPLOYMENT_PLAN_SCHEMA_VERSION,
        plan_id=plan_id,
        created_at=datetime.now(UTC).isoformat(),
        profile_id=profile.profile_id,
        device=_planned_device(initial, disk_hash_before),
        layout=_planned_layout(layout),
        stock_fingerprints=MappingProxyType(dict(profile.scan_file_sha256)),
        artifact_manifest_sha256=hash_file(build_result.manifest_path),
        environment_id=environment.environment_id,
        client_public_key_fingerprint=environment.client_fingerprint,
        build_directory=str(build_directory),
        environment_directory=str(environment.directory),
        backup_directory=str(plan_backup_directory),
        backup_image=str(backup_image),
        operations=_planned_operations(profile, policy, layout),
    )
    report_progress(progress, "disk.plan", f"writing deployment plan: {plan_path}")
    atomic_write_bytes(plan_path, serialize_deployment_plan(plan), mode=0o600)
    report_progress(progress, "disk.plan", "completed without modifying the target disk")
    lic_adapter, lic_sku, lic_serial, lic_uuid = _license_summary(
        profile, environment.environment_id
    )
    return DiskPlanResult(
        plan_path=plan_path,
        plan=plan,
        ssh_port=policy.ssh.port,
        vm_license_adapter=lic_adapter,
        vm_license_sku=lic_sku,
        vm_license_serial=lic_serial,
        vm_license_uuid=lic_uuid,
    )


def apply_disk_plan(
    *,
    plan_file: Path,
    confirm_device: Path,
    runner: Runner | None = None,
    progress: ProgressCallback | None = None,
) -> DiskApplyResult:
    """Revalidate a plan, back up the disk, apply it, and auto-restore on failure."""
    report_progress(progress, "disk.apply", "checking privileges and loading the plan")
    require_root()
    runner = runner or SubprocessRunner(progress=progress)
    inspector = LinuxBlockDeviceInspector(runner)
    context = _revalidate_plan_context(
        plan_file=plan_file,
        confirm_device=confirm_device,
        inspector=inspector,
        progress=progress,
    )
    try:
        backup, host_identity = _prepare_backup_and_host_identity(
            context=context,
            runner=runner,
            progress=progress,
        )
    except OSError as exc:
        raise PlanError(
            f"pre-write preparation failed; target not written: {exc}. "
            f"Do not rely on incomplete files in {context.backup_directory}"
        ) from exc

    mutated = False

    def mark_mutated() -> None:
        nonlocal mutated
        mutated = True

    try:
        _execute_disk_mutation(
            context=context,
            inspector=inspector,
            runner=runner,
            host_identity=host_identity,
            mark_mutated=mark_mutated,
            progress=progress,
        )
    except BaseException as original:
        if not mutated:
            raise
        _handle_post_mutation_failure(
            original=original,
            context=context,
            backup=backup,
            inspector=inspector,
            runner=runner,
            progress=progress,
        )

    report = _write_deployment_report(
        context=context,
        backup=backup,
        host_identity=host_identity,
        progress=progress,
    )
    report_progress(progress, "disk.apply", "completed and verified")
    host_fingerprints: Mapping[str, str] = MappingProxyType(
        {
            "rsa": host_identity.rsa_fingerprint,
            "ed25519": host_identity.ed25519_fingerprint,
        }
        if host_identity is not None
        else {}
    )
    lic_adapter, lic_sku, lic_serial, lic_uuid = _license_summary(
        context.profile, context.environment.environment_id
    )
    return DiskApplyResult(
        report_path=report,
        plan_id=context.plan.plan_id,
        profile_id=context.profile.profile_id,
        device=context.current.path,
        backup_image=backup.image,
        environment_id=context.environment.environment_id,
        environment_directory=context.environment.directory,
        client_public_key_fingerprint=context.environment.client_fingerprint,
        ssh_port=context.policy.ssh.port,
        host_public_key_fingerprints=host_fingerprints,
        vm_license_adapter=lic_adapter,
        vm_license_sku=lic_sku,
        vm_license_serial=lic_serial,
        vm_license_uuid=lic_uuid,
    )


def _revalidate_plan_context(
    *,
    plan_file: Path,
    confirm_device: Path,
    inspector: LinuxBlockDeviceInspector,
    progress: ProgressCallback | None,
) -> _ValidatedApplyContext:
    plan = load_deployment_plan(plan_file)
    profile = resolve_profile(plan.profile_id)
    if dict(plan.stock_fingerprints) != dict(profile.scan_file_sha256):
        raise PlanError("deployment plan stock fingerprints do not match its profile")
    _validate_plan_paths(plan)
    report_progress(progress, "disk.apply", f"inspecting planned device: {plan.device.path}")
    current = inspector.inspect(Path(plan.device.path))
    current_hash = _hash_device(
        current.path,
        current.size_bytes,
        progress,
        "disk.apply",
        "revalidating the complete target-disk SHA-256",
    )
    report_progress(progress, "disk.apply", "checking device identity, layout, and host paths")
    plan_parent = plan_file.expanduser().resolve(strict=True).parent
    validate_plan_device(plan, current, current_hash, confirm_device)
    inspector.assert_safe_target(
        current,
        (
            Path(plan.build_directory),
            Path(plan.environment_directory),
            Path(plan.backup_directory),
            plan_parent,
        ),
        require_writable=True,
    )
    build_directory = Path(plan.build_directory)
    report_progress(progress, "disk.apply", "revalidating planned build artifacts")
    verification = verify_image(build_directory, profile, progress=progress)
    if (
        hash_file(build_directory / BUILD_MANIFEST_NAME) != plan.artifact_manifest_sha256
        or verification.environment_id != plan.environment_id
        or verification.client_fingerprint != plan.client_public_key_fingerprint
    ):
        raise PlanError("build artifacts no longer match the deployment plan")
    report_progress(progress, "disk.apply", "revalidating the target environment")
    environment = load_environment(Path(plan.environment_directory))
    if environment.environment_id != plan.environment_id:
        raise PlanError("environment no longer matches the deployment plan")
    manifest = load_build_manifest(build_directory / BUILD_MANIFEST_NAME)
    policy = policy_from_mapping(manifest.policy)
    layout = calculate_layout(current)
    if _planned_layout(layout) != plan.layout:
        raise PlanError("calculated partition layout differs from the plan")
    expected_operations = _planned_operations(profile, policy, layout)
    if plan.operations != expected_operations:
        raise PlanError(
            "deployment plan operations do not match the planned profile, policy, and layout"
        )
    return _ValidatedApplyContext(
        plan=plan,
        plan_file=plan_file,
        plan_parent=plan_parent,
        profile=profile,
        policy=policy,
        environment=environment,
        current=current,
        layout=layout,
        build_directory=build_directory,
        backup_directory=Path(plan.backup_directory),
    )


def _prepare_backup_and_host_identity(
    *,
    context: _ValidatedApplyContext,
    runner: Runner,
    progress: ProgressCallback | None,
) -> tuple[DiskBackup, HostIdentity | None]:
    backup_directory = context.backup_directory
    if backup_directory.exists():
        raise PlanError(f"backup directory already exists: {backup_directory}")
    create_backup_directory(backup_directory)
    report_progress(progress, "disk.apply", "saving pre-write recovery metadata")
    _save_prewrite_metadata(context.current, backup_directory, runner, context.plan_file)
    report_progress(progress, "disk.apply", "creating and verifying the full-disk backup")
    backup = create_disk_backup(
        device=context.current.path,
        image=Path(context.plan.backup_image),
        expected_size=context.current.size_bytes,
        runner=runner,
        progress=progress,
    )
    _check_backup_binding(context, backup)
    if context.policy.ssh.enabled:
        report_progress(progress, "disk.apply", "creating or validating Dropbear host identity")
        host_identity = generate_dropbear_host_keys(context.environment, runner)
    else:
        host_identity = None
    return backup, host_identity


def _execute_disk_mutation(
    *,
    context: _ValidatedApplyContext,
    inspector: LinuxBlockDeviceInspector,
    runner: Runner,
    host_identity: HostIdentity | None,
    mark_mutated: Callable[[], None],
    progress: ProgressCallback | None,
) -> None:
    if not context.layout.reuse_partition4:
        mark_mutated()
        report_progress(progress, "disk.apply", "applying the reviewed partition layout")
        _apply_partition_layout(context.current, context.layout, runner, progress=progress)
    else:
        report_progress(progress, "disk.apply", "reusing the existing FGT_PATCH partition")
    report_progress(progress, "disk.apply", "re-inspecting the written partition layout")
    refreshed = inspector.inspect(context.current.path)
    partition1 = refreshed.partition(1)
    partition4 = refreshed.partition(4)
    if partition4.filesystem != "ext4" or partition4.label != "FGT_PATCH":
        raise PlanError("partition 4 did not become the expected FGT_PATCH ext4 filesystem")
    mount_root = context.plan_parent / f".apply-mount-{context.plan.plan_id}"
    mount_root.mkdir(mode=0o700, exist_ok=False)
    mounts = MountManager(runner)
    try:
        report_progress(progress, "disk.apply", "mounting BOOT and FGT_PATCH")
        mark_mutated()
        with ExitStack() as stack:
            boot_mount = stack.enter_context(
                mounts.mounted(partition1.path, mount_root / "boot")
            )
            patch_mount = stack.enter_context(
                mounts.mounted(partition4.path, mount_root / "patch", filesystem="ext4")
            )
            deploy_build(
                runner=runner,
                profile=context.profile,
                policy=context.policy,
                build_directory=context.build_directory,
                boot_mount=boot_mount,
                patch_mount=patch_mount,
                device=context.current.path,
                host_identity=host_identity,
                progress=progress,
            )
    finally:
        try:
            mount_root.rmdir()
        except OSError:
            pass


def _check_backup_binding(context: _ValidatedApplyContext, backup: DiskBackup) -> None:
    if (
        backup.image != Path(context.plan.backup_image)
        or backup.disk_size != context.current.size_bytes
    ):
        raise PlanError("backup path or size differs from the validated plan")
    if backup.disk_sha256 != context.plan.device.content_sha256:
        raise PlanError("backup source hash differs from the validated plan")


def _check_recovery_target(
    inspector: LinuxBlockDeviceInspector, before: BlockDeviceState, image: Path
) -> None:
    """Require stable disk identity and geometry, not the pre-write partition table."""
    target = inspector.inspect_target(before.path)
    if not isinstance(target.active_mountpoints, tuple) or not isinstance(
        target.active_holders, tuple
    ):
        raise PlatformError("target usage is unknown")
    if target.active_mountpoints or target.active_holders:
        active = ", ".join((*target.active_mountpoints, *target.active_holders))
        raise PlatformError(f"target device still has active mounts/holders ({active})")
    if target.read_only is not False:
        raise PlatformError("target is read-only or writability is unknown")
    # A device node and major:minor can both be reused after a disconnect.
    if not (before.serial or before.wwn):
        raise PlatformError("no original disk serial or WWN for automatic identification")
    for field in ("path", "major_minor", "size_bytes", "sector_size", "model", "serial", "wwn"):
        if getattr(target, field) != getattr(before, field):
            raise PlatformError(f"target identity changed ({field})")
    inspector.assert_safe_target(target, (image,), require_writable=True)


def _handle_post_mutation_failure(
    *,
    original: BaseException,
    context: _ValidatedApplyContext,
    backup: DiskBackup,
    inspector: LinuxBlockDeviceInspector,
    runner: Runner,
    progress: ProgressCallback | None,
) -> NoReturn:
    device = context.current.path

    def withheld(reason: str) -> PlanError:
        return PlanError(
            f"deployment failed and automatic full-disk recovery was withheld: {reason}; "
            f"deployment={original}; manually review {device} and backup {backup.image} "
            "before any further writes"
        )

    def recheck_target() -> None:
        _check_recovery_target(inspector, context.current, backup.image)

    if isinstance(original, MountCleanupError):
        raise withheld("unmounting did not succeed") from original
    try:
        _check_backup_binding(context, backup)
        recheck_target()
    except BaseException as exc:
        raise withheld(str(exc)) from exc
    try:
        report_progress(
            progress,
            "disk.apply",
            "deployment failed after a write; restoring the verified backup",
        )
        restore_disk_backup(
            image=backup.image,
            device=device,
            confirm_device=device,
            expected_size=context.current.size_bytes,
            runner=runner,
            progress=progress,
            expected_backup=backup,
            recheck_target=recheck_target,
        )
        _settle_partition_table(device, runner)
        report_progress(progress, "disk.apply", "automatic recovery completed")
    except RestoreRefusedError as exc:
        raise withheld(str(exc)) from exc
    except BaseException as restore_error:
        raise PlanError(
            f"deployment failed and automatic recovery also failed: "
            f"deployment={original}; recovery={restore_error}; "
            f"check disk state manually; backup path: {backup.image}"
        ) from restore_error
    raise PlanError(f"deployment failed; original disk image was restored: {original}") from original


def _write_deployment_report(
    *,
    context: _ValidatedApplyContext,
    backup: DiskBackup,
    host_identity: HostIdentity | None,
    progress: ProgressCallback | None,
) -> Path:
    report = context.backup_directory / "deployment-report.json"
    report_progress(progress, "disk.apply", f"writing deployment report: {report}")
    payload = (
        json.dumps(
            {
                "schema_version": 1,
                "status": "success",
                "plan_id": context.plan.plan_id,
                "profile": context.profile.profile_id,
                "device": str(context.current.path),
                "backup_image": str(backup.image),
                "backup_sha256": backup.compressed_sha256,
                "original_disk_sha256": backup.disk_sha256,
                "environment_id": context.environment.environment_id,
                "client_public_key_fingerprint": context.environment.client_fingerprint,
                "host_public_key_fingerprints": (
                    {
                        "rsa": host_identity.rsa_fingerprint,
                        "ed25519": host_identity.ed25519_fingerprint,
                    }
                    if host_identity is not None
                    else {}
                ),
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    try:
        atomic_write_text(report, payload, mode=0o600)
    except OSError as exc:
        raise ReportPersistenceError(
            "disk deployment succeeded and was verified, but the report could not be "
            f"reliably saved ({report}): {exc}. Do not repeat the disk operation. "
            f"Backup: {backup.image}"
        ) from exc
    return report


def restore_disk(
    *,
    backup: Path,
    device: Path,
    confirm_device: Path,
    runner: Runner | None = None,
    progress: ProgressCallback | None = None,
) -> str:
    """Restore a recorded full-disk backup to an explicitly confirmed device."""
    report_progress(progress, "disk.restore", "checking privileges")
    require_root()
    runner = runner or SubprocessRunner(progress=progress)
    inspector = LinuxBlockDeviceInspector(runner)
    backup_resolved = backup.expanduser().resolve(strict=False)
    report_progress(progress, "disk.restore", f"inspecting restore target: {device}")
    target = inspector.inspect_target(device)
    inspector.assert_safe_target(target, (backup_resolved,), require_writable=True)
    digest = restore_disk_backup(
        image=backup,
        device=target.path,
        confirm_device=confirm_device,
        expected_size=target.size_bytes,
        runner=runner,
        progress=progress,
    )
    report_progress(progress, "disk.restore", "refreshing the kernel partition table")
    _settle_partition_table(target.path, runner)
    report_progress(progress, "disk.restore", "restore completed and verified")
    return digest


def validate_plan_device(
    plan: DeploymentPlan,
    current: BlockDeviceState,
    current_content_sha256: str,
    confirm_device: Path,
) -> None:
    """Reject a mismatched confirmation, changed identity, geometry, or disk content."""
    if confirm_device.resolve(strict=True) != current.path:
        raise PlanError("--confirm-device does not resolve to the planned device")
    expected = plan.device
    actual = _planned_device(current, current_content_sha256)
    if actual != expected:
        raise PlanError("deployment plan is stale or the target device does not match")
    layout = calculate_layout(current)
    if _planned_layout(layout) != plan.layout:
        raise PlanError("deployment plan layout is stale")


def _validate_plan_paths(plan: DeploymentPlan) -> None:
    paths = (
        Path(plan.build_directory),
        Path(plan.environment_directory),
        Path(plan.backup_directory),
        Path(plan.backup_image),
    )
    if any(not path.is_absolute() for path in paths):
        raise PlanError("deployment plan paths must be absolute")
    if Path(plan.backup_image).parent != Path(plan.backup_directory):
        raise PlanError("deployment plan backup image must be inside its backup directory")


def _planned_device(state: BlockDeviceState, content_sha256: str) -> PlannedDevice:
    return PlannedDevice(
        path=str(state.path),
        major_minor=state.major_minor,
        size_bytes=state.size_bytes,
        sector_size=state.sector_size,
        model=state.model,
        serial=state.serial,
        wwn=state.wwn,
        content_sha256=content_sha256,
        partition_table_type=state.partition_table_type,
        partitions=tuple(
            PlannedPartition(
                number=value.number,
                path=str(value.path),
                start_sector=value.start_sector,
                size_bytes=value.size_bytes,
                filesystem=value.filesystem,
                label=value.label,
            )
            for value in state.partitions
        ),
    )


def _planned_layout(layout: LayoutPlan) -> PlannedLayout:
    return PlannedLayout(
        partition2_start=layout.partition2_start,
        partition2_current_size=layout.partition2_current_size,
        partition2_new_size=layout.partition2_new_size,
        partition2_resize_mib=layout.partition2_resize_mib,
        partition4_start=layout.partition4_start,
        partition4_size=layout.partition4_size,
        reuse_partition4=layout.reuse_partition4,
    )


def _planned_operations(
    profile: FirmwareProfile,
    policy: BuildPolicy,
    layout: LayoutPlan,
) -> tuple[str, ...]:
    operations = ["create and verify full compressed disk backup"]
    if layout.partition2_resize_mib is not None:
        operations.append("check and shrink partition 2 ext3 filesystem")
        operations.append("shrink partition 2 table entry")
    if not layout.reuse_partition4:
        operations.append("create and format partition 4 as ext4 FGT_PATCH")
    else:
        operations.append("reuse existing partition 4 ext4 FGT_PATCH")
    operations.append(f"deploy {profile.patched_flatkc_name} to partition 1")
    if profile.license is not None:
        operations.append(f"deploy {profile.license.output} to partition 1")
    operations.append(f"deploy {profile.patched_rootfs_name} to partition 4")
    if policy.debug.gdb or policy.debug.gdbserver:
        operations.append("deploy debugger runtime to partition 4")
    if policy.ssh.enabled:
        operations.append("deploy Dropbear host identity to partition 4")
    operations.append("install i386-pc GRUB and verify deployed bytes")
    return tuple(operations)


def _require_same_device_snapshot(before: BlockDeviceState, after: BlockDeviceState) -> None:
    if (
        replace(before, partition_table="") != replace(after, partition_table="")
        or _planned_layout(calculate_layout(before))
        != _planned_layout(calculate_layout(after))
    ):
        raise PlanError("device identity or partition table changed during planning")


def _save_prewrite_metadata(
    state: BlockDeviceState,
    directory: Path,
    runner: Runner,
    plan_file: Path,
) -> None:
    (directory / "partition-table.sfdisk").write_text(state.partition_table, encoding="utf-8")
    partitions = [partition.path for partition in state.partitions]
    blkid = runner.run([runner.require("blkid"), *partitions], allowed_returncodes=(0, 2))
    (directory / "blkid.txt").write_text(blkid.stdout, encoding="utf-8")
    runner.run(
        [
            runner.require("dd"),
            f"if={state.path}",
            f"of={directory / 'first-4MiB.bin'}",
            "bs=1M",
            "count=4",
            "status=none",
        ]
    )
    shutil.copyfile(plan_file, directory / DEPLOYMENT_PLAN_NAME)


def _apply_partition_layout(
    state: BlockDeviceState,
    layout: LayoutPlan,
    runner: Runner,
    *,
    progress: ProgressCallback | None = None,
) -> None:
    partition2 = state.partition(2)
    report_progress(progress, "disk.partition", "checking partition 2 filesystem")
    runner.run(
        [runner.require("e2fsck"), "-f", "-y", partition2.path],
        allowed_returncodes=(0, 1),
    )
    sfdisk = runner.require("sfdisk")
    if layout.partition2_resize_mib is not None:
        report_progress(progress, "disk.partition", "shrinking partition 2 filesystem")
        runner.run(
            [
                runner.require("resize2fs"),
                partition2.path,
                f"{layout.partition2_resize_mib}M",
            ]
        )
        report_progress(progress, "disk.partition", "updating partition 2 table entry")
        runner.run(
            [sfdisk, "--force", "-N", "2", state.path],
            input_text=(f"{layout.partition2_start},{layout.partition2_new_size},83\n"),
        )
        _settle_partition_table(state.path, runner)
        report_progress(progress, "disk.partition", "expanding partition 2 to its table boundary")
        runner.run([runner.require("resize2fs"), partition2.path])
    report_progress(progress, "disk.partition", "creating partition 4 table entry")
    runner.run(
        [sfdisk, "--force", "-N", "4", state.path],
        input_text=f"{layout.partition4_start},{layout.partition4_size},83\n",
    )
    _settle_partition_table(state.path, runner)
    refreshed = LinuxBlockDeviceInspector(runner).inspect(state.path)
    partition4 = refreshed.partition(4)
    report_progress(progress, "disk.partition", "formatting partition 4 as FGT_PATCH ext4")
    runner.run(
        [
            runner.require("mkfs.ext4"),
            "-F",
            "-L",
            "FGT_PATCH",
            "-m",
            "0",
            "-T",
            "largefile4",
            "-N",
            "4096",
            "-J",
            "size=4",
            partition4.path,
        ]
    )
    _settle_partition_table(state.path, runner)


def _hash_device(
    device: Path,
    size_bytes: int,
    progress: ProgressCallback | None,
    stage: str,
    message: str,
) -> str:
    return hash_file(
        device,
        progress=lambda completed: report_progress(
            progress,
            stage,
            message,
            completed=completed,
            total=size_bytes,
        ),
    )


def _settle_partition_table(device: Path, runner: Runner) -> None:
    runner.run([runner.require("partprobe"), device])
    runner.run([runner.require("udevadm"), "settle"])
