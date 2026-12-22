"""BIOS GRUB configuration rendering and installation for decoupled FortiOS boots."""

from __future__ import annotations

import os
import shutil
import stat
from pathlib import Path

from fortigate_patcher.domain.errors import PlatformError
from fortigate_patcher.domain.profile import FirmwareProfile

from .fs import atomic_copy_file
from .host import HostOSInfo, grub_toolchain_for_family, require_supported_host_os
from .process import Runner

GRUB_CONFIG_NAME = "boot/grub/grub.cfg"
GRUB_MODULES = "part_msdos ext2 normal biosdisk ls cat echo serial terminal"


def render_grub_config(profile: FirmwareProfile) -> bytes:
    """Render the deterministic GRUB configuration for a profile."""
    document = f"""set timeout=3
set default=0
serial --unit=0 --speed=115200
terminal_input serial console
terminal_output serial console

menuentry \"{profile.grub_title}\" {{
    echo \"GRUB: loading {profile.patched_flatkc_name} from partition 1 ...\"
    linux (hd0,msdos1)/{profile.patched_flatkc_name} {profile.grub_kernel_args}
    echo \"GRUB: loading {profile.patched_rootfs_name} from partition 4 ...\"
    initrd (hd0,msdos4)/{profile.patched_rootfs_name}
    echo \"GRUB: booting kernel ...\"
    boot
}}
"""
    return document.encode("ascii")


def install_grub(
    *,
    runner: Runner,
    device: Path,
    boot_mount: Path,
    grub_config: Path,
    host_os: HostOSInfo | None = None,
    bios_modinfo_path: Path | None = None,
) -> Path:
    """Install i386-pc GRUB for the detected Linux OS family and verify grub.cfg."""
    resolved_os = host_os if host_os is not None else require_supported_host_os()
    if resolved_os.family is None:
        raise PlatformError(
            f"unsupported host OS: {resolved_os.pretty_name}; "
            "only Debian/Ubuntu-family and RHEL-family Linux hosts are supported"
        )
    toolchain = grub_toolchain_for_family(resolved_os.family)
    modinfo_path = (
        bios_modinfo_path if bios_modinfo_path is not None else toolchain.bios_modinfo_path
    )
    installer = runner.require(toolchain.installer)
    if not modinfo_path.is_file():
        raise PlatformError(
            f"missing GRUB i386-pc BIOS modules ({modinfo_path}); "
            f"install {toolchain.bios_modules_package}"
        )

    boot_mount_root = boot_mount.resolve(strict=True)
    boot_directory = boot_mount / "boot-patch"
    grub_directory = boot_directory / toolchain.boot_subdir
    config_target = grub_directory / "grub.cfg"

    _ensure_safe_directory(boot_directory, root=boot_mount_root)
    _ensure_safe_directory(grub_directory, root=boot_mount_root)
    _reject_symlinks_under(grub_directory)
    _require_safe_file_target(config_target, root=boot_mount_root)

    runner.run(
        [
            installer,
            "--target=i386-pc",
            f"--boot-directory={boot_directory}",
            f"--modules={GRUB_MODULES}",
            "--skip-fs-probe",
            "--force",
            device,
        ]
    )

    _require_existing_safe_directory(boot_directory, root=boot_mount_root)
    _require_existing_safe_directory(grub_directory, root=boot_mount_root)
    _require_safe_file_target(config_target, root=boot_mount_root)

    atomic_copy_file(grub_config, config_target, mode=0o644)
    target_stat = config_target.lstat()
    if not stat.S_ISREG(target_stat.st_mode):
        raise PlatformError(f"deployed GRUB configuration is not a regular file: {config_target}")
    if config_target.read_bytes() != grub_config.read_bytes():
        raise PlatformError("deployed GRUB configuration failed byte verification")
    _remove_stale_grub_subdir(boot_directory / toolchain.stale_subdir)
    return config_target


def _ensure_safe_directory(path: Path, *, root: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        path.mkdir(mode=0o755)
    else:
        if stat.S_ISLNK(info.st_mode):
            raise PlatformError(f"refusing symlink in GRUB boot directory path: {path}")
        if not stat.S_ISDIR(info.st_mode):
            raise PlatformError(f"expected directory in GRUB boot directory path: {path}")
    _require_within_root(path, root=root)


def _require_existing_safe_directory(path: Path, *, root: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise PlatformError(
            f"GRUB installation did not leave expected directory: {path}"
        ) from exc
    if stat.S_ISLNK(info.st_mode):
        raise PlatformError(f"refusing symlink in GRUB boot directory path: {path}")
    if not stat.S_ISDIR(info.st_mode):
        raise PlatformError(f"expected directory in GRUB boot directory path: {path}")
    _require_within_root(path, root=root)


def _reject_symlinks_under(directory: Path) -> None:
    for current, dirnames, filenames in os.walk(directory, followlinks=False):
        current_path = Path(current)
        for name in (*dirnames, *filenames):
            entry = current_path / name
            if stat.S_ISLNK(entry.lstat().st_mode):
                raise PlatformError(f"refusing symlink inside GRUB directory: {entry}")


def _require_safe_file_target(path: Path, *, root: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise PlatformError(f"refusing symlink at GRUB configuration target: {path}")
    if not stat.S_ISREG(info.st_mode):
        raise PlatformError(f"expected regular file at GRUB configuration target: {path}")
    _require_within_root(path, root=root)


def _require_within_root(path: Path, *, root: Path) -> None:
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(root):
        raise PlatformError(f"GRUB path escapes BOOT mountpoint: {path}")


def _remove_stale_grub_subdir(stale_path: Path) -> None:
    try:
        info = stale_path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        stale_path.unlink()
    elif stat.S_ISDIR(info.st_mode):
        shutil.rmtree(stale_path)
    else:
        stale_path.unlink()
