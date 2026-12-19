"""BIOS GRUB configuration rendering and installation for decoupled FortiOS boots."""

from __future__ import annotations

import shutil
from pathlib import Path

from fortigate_patcher.domain.errors import PlatformError
from fortigate_patcher.domain.profile import FirmwareProfile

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
) -> Path:
    """Install i386-pc GRUB and copy the verified configuration."""
    boot_directory = boot_mount / "boot-patch"
    config_target = boot_directory / "grub" / "grub.cfg"
    config_target.parent.mkdir(parents=True, exist_ok=True)
    runner.run(
        [
            runner.require("grub-install"),
            "--target=i386-pc",
            f"--boot-directory={boot_directory}",
            f"--modules={GRUB_MODULES}",
            "--skip-fs-probe",
            "--force",
            device,
        ]
    )
    shutil.copyfile(grub_config, config_target)
    config_target.chmod(0o644)
    if config_target.read_bytes() != grub_config.read_bytes():
        raise PlatformError("deployed GRUB configuration failed byte verification")
    return config_target
