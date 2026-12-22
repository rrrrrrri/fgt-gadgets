"""Host OS family classification, GRUB toolchain mapping, and package hints."""

from __future__ import annotations

import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from fortigate_patcher.domain.errors import PlatformError

from .process import Runner

OS_RELEASE_PATH = Path("/etc/os-release")
GRUB_BIOS_MODINFO_PATH = Path("/usr/lib/grub/i386-pc/modinfo.sh")

DEBIAN_FAMILY_IDS = frozenset({"debian", "ubuntu"})
RHEL_FAMILY_IDS = frozenset({"rhel", "ol", "centos", "rocky", "almalinux", "fedora"})


class HostOSFamily(StrEnum):
    """Linux distribution families supported for host operations."""

    DEBIAN = "debian"
    RHEL = "rhel"


@dataclass(frozen=True, slots=True)
class HostOSInfo:
    """Normalized identification of the current host operating system."""

    system: str
    family: HostOSFamily | None
    os_id: str
    id_like: tuple[str, ...]
    platform_id: str
    pretty_name: str

    @property
    def supported(self) -> bool:
        """Return whether the host belongs to a supported Linux OS family."""
        return self.family is not None


@dataclass(frozen=True, slots=True)
class GrubToolchain:
    """Distribution-specific BIOS i386-pc GRUB installer and layout contract."""

    family: HostOSFamily
    installer: str
    boot_subdir: str
    stale_subdir: str
    installer_package: str
    bios_modules_package: str
    bios_modinfo_path: Path = GRUB_BIOS_MODINFO_PATH


@dataclass(frozen=True, slots=True)
class QemuToolchain:
    """Distribution-specific x86-64 QEMU executable candidates and package hint."""

    family: HostOSFamily
    display_name: str
    executables: tuple[str, ...]
    package: str


_GRUB_TOOLCHAINS: Mapping[HostOSFamily, GrubToolchain] = {
    HostOSFamily.DEBIAN: GrubToolchain(
        family=HostOSFamily.DEBIAN,
        installer="grub-install",
        boot_subdir="grub",
        stale_subdir="grub2",
        installer_package="grub2-common",
        bios_modules_package="grub-pc-bin",
    ),
    HostOSFamily.RHEL: GrubToolchain(
        family=HostOSFamily.RHEL,
        installer="grub2-install",
        boot_subdir="grub2",
        stale_subdir="grub",
        installer_package="grub2-tools",
        bios_modules_package="grub2-pc-modules",
    ),
}

_QEMU_TOOLCHAINS: Mapping[HostOSFamily, QemuToolchain] = {
    HostOSFamily.DEBIAN: QemuToolchain(
        family=HostOSFamily.DEBIAN,
        display_name="qemu-system-x86_64",
        executables=("qemu-system-x86_64",),
        package="qemu-system-x86",
    ),
    HostOSFamily.RHEL: QemuToolchain(
        family=HostOSFamily.RHEL,
        display_name="qemu-kvm",
        executables=("/usr/libexec/qemu-kvm", "qemu-kvm", "qemu-system-x86_64"),
        package="qemu-kvm",
    ),
}

_FALLBACK_QEMU_EXECUTABLES: tuple[str, ...] = (
    "qemu-system-x86_64",
    "/usr/libexec/qemu-kvm",
    "qemu-kvm",
)

_PACKAGE_MAP: Mapping[HostOSFamily, Mapping[str, str]] = {
    HostOSFamily.DEBIAN: {
        "ssh-keygen": "openssh-client",
        "lsblk": "util-linux",
        "sfdisk": "fdisk",
        "blockdev": "util-linux",
        "findmnt": "util-linux",
        "mount": "mount",
        "umount": "mount",
        "zstd": "zstd",
        "dd": "coreutils",
        "blkid": "util-linux",
        "e2fsck": "e2fsprogs",
        "resize2fs": "e2fsprogs",
        "mkfs.ext4": "e2fsprogs",
        "mke2fs": "e2fsprogs",
        "partprobe": "parted",
        "udevadm": "udev",
        "sync": "coreutils",
        "grub-install": "grub2-common",
        "grub-i386-pc-modules": "grub-pc-bin",
        "qemu-system-x86_64": "qemu-system-x86",
        "cryptography": "python3-cryptography",
    },
    HostOSFamily.RHEL: {
        "ssh-keygen": "openssh",
        "lsblk": "util-linux",
        "sfdisk": "util-linux",
        "blockdev": "util-linux",
        "findmnt": "util-linux",
        "mount": "util-linux",
        "umount": "util-linux",
        "zstd": "zstd",
        "dd": "coreutils",
        "blkid": "util-linux",
        "e2fsck": "e2fsprogs",
        "resize2fs": "e2fsprogs",
        "mkfs.ext4": "e2fsprogs",
        "mke2fs": "e2fsprogs",
        "partprobe": "parted",
        "udevadm": "systemd-udev",
        "sync": "coreutils",
        "grub2-install": "grub2-tools",
        "grub-i386-pc-modules": "grub2-pc-modules",
        "qemu-kvm": "qemu-kvm",
        "qemu-system-x86_64": "qemu-kvm",
        "cryptography": "python3-cryptography",
    },
}


def parse_os_release(text: str) -> dict[str, str]:
    """Parse freedesktop ``/etc/os-release`` key/value assignments."""
    fields: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        value = raw_value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            quote = value[0]
            value = value[1:-1]
            if quote == '"':
                value = _unescape_double_quoted(value)
        fields[key] = value
    return fields


def _unescape_double_quoted(value: str) -> str:
    result: list[str] = []
    index = 0
    length = len(value)
    while index < length:
        char = value[index]
        if char == "\\" and index + 1 < length and value[index + 1] in {'"', "\\", "$", "`"}:
            result.append(value[index + 1])
            index += 2
            continue
        result.append(char)
        index += 1
    return "".join(result)


def classify_os_release(
    fields: Mapping[str, str],
    *,
    platform_name: str = "linux",
) -> HostOSInfo:
    """Classify a host OS into the supported Debian/Ubuntu or RHEL Linux families."""
    system = platform_name.strip().lower()
    os_id = fields.get("ID", "").strip().lower()
    id_like = tuple(token for token in fields.get("ID_LIKE", "").lower().split() if token)
    platform_id = fields.get("PLATFORM_ID", "").strip().lower()
    pretty_name = (
        fields.get("PRETTY_NAME", "").strip()
        or fields.get("NAME", "").strip()
        or os_id
        or system
        or "unknown"
    )
    if not system.startswith("linux"):
        return HostOSInfo(
            system=system,
            family=None,
            os_id=os_id,
            id_like=id_like,
            platform_id=platform_id,
            pretty_name=pretty_name,
        )

    tokens = ({os_id} if os_id else set()) | set(id_like)
    is_debian = bool(tokens & DEBIAN_FAMILY_IDS)
    is_rhel = bool(tokens & RHEL_FAMILY_IDS) or platform_id.startswith("platform:el")
    if is_debian and not is_rhel:
        family: HostOSFamily | None = HostOSFamily.DEBIAN
    elif is_rhel and not is_debian:
        family = HostOSFamily.RHEL
    else:
        family = None
    return HostOSInfo(
        system=system,
        family=family,
        os_id=os_id,
        id_like=id_like,
        platform_id=platform_id,
        pretty_name=pretty_name,
    )


def detect_host_os(
    *,
    platform_name: str | None = None,
    os_release_path: Path = OS_RELEASE_PATH,
) -> HostOSInfo:
    """Detect and classify the current host operating system."""
    resolved_platform = (sys.platform if platform_name is None else platform_name).lower()
    if not resolved_platform.startswith("linux"):
        return classify_os_release({}, platform_name=resolved_platform)
    try:
        content = os_release_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return HostOSInfo(
            system=resolved_platform,
            family=None,
            os_id="",
            id_like=(),
            platform_id="",
            pretty_name=f"Linux (missing {os_release_path})",
        )
    return classify_os_release(parse_os_release(content), platform_name=resolved_platform)


def require_supported_host_os(
    *,
    platform_name: str | None = None,
    os_release_path: Path = OS_RELEASE_PATH,
) -> HostOSInfo:
    """Return the detected host OS or raise a platform error if unsupported."""
    info = detect_host_os(platform_name=platform_name, os_release_path=os_release_path)
    if not info.supported:
        raise PlatformError(
            f"unsupported host OS: {info.pretty_name} "
            f"(system={info.system}, id={info.os_id or 'unknown'}); "
            "only Debian/Ubuntu-family and RHEL-family Linux hosts are supported"
        )
    return info


def grub_toolchain_for_family(family: HostOSFamily) -> GrubToolchain:
    """Return the BIOS GRUB toolchain contract for a supported Linux OS family."""
    return _GRUB_TOOLCHAINS[family]


def qemu_toolchain_for_family(family: HostOSFamily) -> QemuToolchain:
    """Return the x86-64 QEMU toolchain contract for a supported Linux OS family."""
    return _QEMU_TOOLCHAINS[family]


def resolve_qemu_executable(
    runner: Runner,
    *,
    host_os: HostOSInfo | None = None,
) -> str:
    """Resolve the host x86-64 QEMU binary using OS-family-aware candidates."""
    resolved_os = host_os if host_os is not None else detect_host_os()
    if resolved_os.family is not None:
        toolchain = qemu_toolchain_for_family(resolved_os.family)
        candidates = toolchain.executables
        package_hint = f"; install {toolchain.package}"
    else:
        candidates = _FALLBACK_QEMU_EXECUTABLES
        package_hint = ""
    for candidate in candidates:
        try:
            return runner.require(candidate)
        except PlatformError:
            continue
    tried = ", ".join(candidates)
    raise PlatformError(f"required QEMU command is missing (tried: {tried}){package_hint}")


def package_for_requirement(family: HostOSFamily, requirement: str) -> str | None:
    """Return the distribution package name providing *requirement*, if mapped."""
    return _PACKAGE_MAP[family].get(requirement)


def format_install_command(family: HostOSFamily, packages: Iterable[str]) -> str | None:
    """Format a deduplicated package-manager install command for *family*."""
    unique: list[str] = []
    seen: set[str] = set()
    for package in packages:
        if package and package not in seen:
            seen.add(package)
            unique.append(package)
    if not unique:
        return None
    joined = " ".join(unique)
    if family is HostOSFamily.DEBIAN:
        return f"sudo apt-get update && sudo apt-get install -y {joined}"
    return f"sudo dnf install -y {joined}"
