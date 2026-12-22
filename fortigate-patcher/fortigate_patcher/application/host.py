"""Root-only host OS and external-dependency preflight checks."""

from __future__ import annotations

import json
import platform
import shlex
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fortigate_patcher.domain.errors import FirmwareError, PlatformError
from fortigate_patcher.domain.progress import ProgressCallback, report_progress
from fortigate_patcher.firmware.vm_license_crypto import load_cryptography
from fortigate_patcher.platform.host import (
    HostOSFamily,
    HostOSInfo,
    detect_host_os,
    format_install_command,
    grub_toolchain_for_family,
    package_for_requirement,
    qemu_toolchain_for_family,
    resolve_qemu_executable,
)
from fortigate_patcher.platform.process import Runner, SubprocessRunner, require_root

SUPPORTED_ARCHITECTURES = frozenset({"x86_64", "amd64"})
MIN_PYTHON_VERSION = (3, 11)
LSBLK_PROBE_COLUMNS = (
    "NAME,PATH,TYPE,SIZE,LOG-SEC,MODEL,SERIAL,WWN,PTTYPE,FSTYPE,LABEL,MOUNTPOINTS,PARTN,START"
)

COMMON_REQUIRED_COMMANDS: tuple[str, ...] = (
    "ssh-keygen",
    "lsblk",
    "sfdisk",
    "blockdev",
    "findmnt",
    "mount",
    "umount",
    "zstd",
    "dd",
    "blkid",
    "e2fsck",
    "resize2fs",
    "mkfs.ext4",
    "partprobe",
    "udevadm",
    "sync",
)


@dataclass(frozen=True, slots=True)
class HostCheckItem:
    """Result for one host requirement check."""

    name: str
    category: str
    required: bool
    status: str
    detail: str
    package: str | None = None


@dataclass(frozen=True, slots=True)
class HostCheckResult:
    """Aggregated host preflight outcome across OS, runtime, tools, and capabilities."""

    ok: bool
    with_qemu: bool
    host_os: HostOSInfo
    architecture: str
    python_executable: str
    python_version: str
    items: tuple[HostCheckItem, ...]
    install_commands: tuple[str, ...]
    optional_install_commands: tuple[str, ...]


def check_host(
    *,
    with_qemu: bool = False,
    runner: Runner | None = None,
    progress: ProgressCallback | None = None,
    host_os: HostOSInfo | None = None,
    architecture: str | None = None,
    python_version_info: tuple[int, int, int] | None = None,
    python_executable: str | None = None,
    bios_modinfo_path: Path | None = None,
    cryptography_probe: Callable[[], tuple[bool, str]] | None = None,
) -> HostCheckResult:
    """Check whether the root execution environment meets all host requirements."""
    report_progress(progress, "host.check", "checking root privileges")
    require_root("host check")
    runner = runner or SubprocessRunner(progress=progress)

    resolved_arch = platform.machine() if architecture is None else architecture
    resolved_py_exec = sys.executable if python_executable is None else python_executable
    resolved_py_tuple = (
        (sys.version_info.major, sys.version_info.minor, sys.version_info.micro)
        if python_version_info is None
        else python_version_info
    )
    resolved_py_version = ".".join(str(part) for part in resolved_py_tuple)

    report_progress(progress, "host.check", "detecting host operating system family")
    resolved_os = host_os if host_os is not None else detect_host_os()
    if resolved_os.family is None:
        items = (
            HostCheckItem(
                name="os",
                category="os",
                required=True,
                status="fail",
                detail=(
                    f"unsupported host OS: {resolved_os.pretty_name} "
                    f"(system={resolved_os.system}, id={resolved_os.os_id or 'unknown'}); "
                    "only Debian/Ubuntu-family and RHEL-family Linux hosts are supported"
                ),
            ),
        )
        return HostCheckResult(
            ok=False,
            with_qemu=with_qemu,
            host_os=resolved_os,
            architecture=resolved_arch,
            python_executable=resolved_py_exec,
            python_version=resolved_py_version,
            items=items,
            install_commands=(),
            optional_install_commands=(),
        )

    family = resolved_os.family
    toolchain = grub_toolchain_for_family(family)
    modinfo_path = (
        bios_modinfo_path if bios_modinfo_path is not None else toolchain.bios_modinfo_path
    )
    probe_crypto = _probe_cryptography if cryptography_probe is None else cryptography_probe

    checks: list[HostCheckItem] = [
        HostCheckItem(
            name="os",
            category="os",
            required=True,
            status="ok",
            detail=(
                f"{resolved_os.pretty_name} "
                f"(family={family.value}, id={resolved_os.os_id or 'unknown'})"
            ),
        )
    ]

    report_progress(progress, "host.check", "checking architecture and Python environment")
    if resolved_arch.lower() in SUPPORTED_ARCHITECTURES:
        checks.append(
            HostCheckItem(
                name="architecture",
                category="runtime",
                required=True,
                status="ok",
                detail=resolved_arch,
            )
        )
    else:
        checks.append(
            HostCheckItem(
                name="architecture",
                category="runtime",
                required=True,
                status="fail",
                detail=(
                    f"unsupported architecture: {resolved_arch}; "
                    "x86_64 is required for bundled Dropbear host-key generation"
                ),
            )
        )

    if resolved_py_tuple[:2] >= MIN_PYTHON_VERSION:
        checks.append(
            HostCheckItem(
                name="python",
                category="runtime",
                required=True,
                status="ok",
                detail=f"{resolved_py_version} ({resolved_py_exec})",
            )
        )
    else:
        checks.append(
            HostCheckItem(
                name="python",
                category="runtime",
                required=True,
                status="fail",
                detail=f"{resolved_py_version} ({resolved_py_exec}); Python 3.11+ is required",
            )
        )

    crypto_ok, crypto_detail = probe_crypto()
    crypto_pkg = package_for_requirement(family, "cryptography")
    checks.append(
        HostCheckItem(
            name="cryptography",
            category="runtime",
            required=True,
            status="ok" if crypto_ok else "fail",
            detail=crypto_detail,
            package=None if crypto_ok else crypto_pkg,
        )
    )

    report_progress(progress, "host.check", "checking required external commands")
    lsblk_path: str | None = None
    for command in (*COMMON_REQUIRED_COMMANDS, toolchain.installer):
        item, resolved = _check_command(
            runner=runner,
            family=family,
            command=command,
            category="command",
            required=True,
        )
        checks.append(item)
        if command == "lsblk":
            lsblk_path = resolved

    report_progress(progress, "host.check", "checking GRUB i386-pc BIOS modules")
    if modinfo_path.is_file():
        checks.append(
            HostCheckItem(
                name="grub:i386-pc-modules",
                category="grub",
                required=True,
                status="ok",
                detail=str(modinfo_path),
            )
        )
    else:
        checks.append(
            HostCheckItem(
                name="grub:i386-pc-modules",
                category="grub",
                required=True,
                status="fail",
                detail=(
                    f"missing {modinfo_path} (package: {toolchain.bios_modules_package})"
                ),
                package=toolchain.bios_modules_package,
            )
        )

    report_progress(progress, "host.check", "checking lsblk JSON and column capabilities")
    checks.append(_check_lsblk_capabilities(runner=runner, family=family, lsblk_path=lsblk_path))

    report_progress(progress, "host.check", "checking optional QEMU commands")
    mke2fs_item, _ = _check_command(
        runner=runner,
        family=family,
        command="mke2fs",
        category="qemu",
        required=with_qemu,
    )
    checks.append(mke2fs_item)
    checks.append(
        _check_qemu_executable(
            runner=runner,
            host_os=resolved_os,
            required=with_qemu,
        )
    )

    install_commands = _build_install_commands(
        family=family,
        items=checks,
        target_status="fail",
        python_executable=resolved_py_exec,
    )
    optional_install_commands = _build_install_commands(
        family=family,
        items=checks,
        target_status="optional",
        python_executable=resolved_py_exec,
    )
    ok = all(item.status != "fail" for item in checks)
    report_progress(progress, "host.check", "completed" if ok else "completed with failures")
    return HostCheckResult(
        ok=ok,
        with_qemu=with_qemu,
        host_os=resolved_os,
        architecture=resolved_arch,
        python_executable=resolved_py_exec,
        python_version=resolved_py_version,
        items=tuple(checks),
        install_commands=install_commands,
        optional_install_commands=optional_install_commands,
    )


def host_check_to_dict(result: HostCheckResult) -> dict[str, Any]:
    """Convert a ``HostCheckResult`` into a stable JSON-serializable mapping."""
    return {
        "ok": result.ok,
        "with_qemu": result.with_qemu,
        "host_os": {
            "system": result.host_os.system,
            "family": result.host_os.family.value if result.host_os.family is not None else None,
            "os_id": result.host_os.os_id,
            "id_like": list(result.host_os.id_like),
            "platform_id": result.host_os.platform_id,
            "pretty_name": result.host_os.pretty_name,
            "supported": result.host_os.supported,
        },
        "architecture": result.architecture,
        "python": {
            "executable": result.python_executable,
            "version": result.python_version,
        },
        "checks": [
            {
                "name": item.name,
                "category": item.category,
                "required": item.required,
                "status": item.status,
                "detail": item.detail,
                "package": item.package,
            }
            for item in result.items
        ],
        "install_commands": list(result.install_commands),
        "optional_install_commands": list(result.optional_install_commands),
    }


def format_host_check_text(result: HostCheckResult) -> str:
    """Render a human-readable host preflight report with remediation hints."""
    family_label = result.host_os.family.value if result.host_os.family is not None else "unsupported"
    lines = [
        f"Host check: {'PASS' if result.ok else 'FAIL'}",
        (
            f"OS: {result.host_os.pretty_name} "
            f"(family={family_label}, id={result.host_os.os_id or 'unknown'})"
        ),
        f"Architecture: {result.architecture}",
        f"Python: {result.python_version} ({result.python_executable})",
        f"QEMU checks: {'required (--with-qemu)' if result.with_qemu else 'optional'}",
        "",
        "Checks:",
    ]
    labels = {"ok": "[OK]", "fail": "[FAIL]", "optional": "[OPTIONAL]"}
    name_width = max((len(item.name) for item in result.items), default=12)
    for item in result.items:
        tag = labels.get(item.status, f"[{item.status.upper()}]")
        lines.append(f"  {tag:<10} {item.name:<{name_width}}  {item.detail}")
    if result.install_commands:
        lines.append("")
        lines.append("Suggested remediation:")
        for command in result.install_commands:
            lines.append(f"  {command}")
    if result.optional_install_commands:
        lines.append("")
        lines.append("Optional QEMU packages:")
        for command in result.optional_install_commands:
            lines.append(f"  {command}")
    return "\n".join(lines)


def _probe_cryptography() -> tuple[bool, str]:
    try:
        load_cryptography()
        import cryptography
    except (FirmwareError, ImportError) as exc:
        return False, str(exc)
    version = getattr(cryptography, "__version__", "unknown")
    return True, f"cryptography {version}"


def _check_command(
    *,
    runner: Runner,
    family: HostOSFamily,
    command: str,
    category: str,
    required: bool,
) -> tuple[HostCheckItem, str | None]:
    package = package_for_requirement(family, command)
    try:
        resolved = runner.require(command)
    except PlatformError:
        pkg_suffix = f" (package: {package})" if package else ""
        if required:
            return (
                HostCheckItem(
                    name=f"command:{command}",
                    category=category,
                    required=True,
                    status="fail",
                    detail=f"missing from PATH{pkg_suffix}",
                    package=package,
                ),
                None,
            )
        return (
            HostCheckItem(
                name=f"command:{command}",
                category=category,
                required=False,
                status="optional",
                detail=f"not installed; optional unless using 'qemu smoke'{pkg_suffix}",
                package=package,
            ),
            None,
        )
    return (
        HostCheckItem(
            name=f"command:{command}",
            category=category,
            required=required,
            status="ok",
            detail=resolved,
        ),
        resolved,
    )


def _check_qemu_executable(
    *,
    runner: Runner,
    host_os: HostOSInfo,
    required: bool,
) -> HostCheckItem:
    assert host_os.family is not None
    toolchain = qemu_toolchain_for_family(host_os.family)
    try:
        resolved = resolve_qemu_executable(runner, host_os=host_os)
    except PlatformError:
        tried = ", ".join(toolchain.executables)
        if required:
            return HostCheckItem(
                name=f"command:{toolchain.display_name}",
                category="qemu",
                required=True,
                status="fail",
                detail=f"missing (tried: {tried}; package: {toolchain.package})",
                package=toolchain.package,
            )
        return HostCheckItem(
            name=f"command:{toolchain.display_name}",
            category="qemu",
            required=False,
            status="optional",
            detail=(
                f"not installed (tried: {tried}); optional unless using 'qemu smoke' "
                f"(package: {toolchain.package})"
            ),
            package=toolchain.package,
        )
    return HostCheckItem(
        name=f"command:{toolchain.display_name}",
        category="qemu",
        required=required,
        status="ok",
        detail=resolved,
    )


def _check_lsblk_capabilities(
    *,
    runner: Runner,
    family: HostOSFamily,
    lsblk_path: str | None,
) -> HostCheckItem:
    if lsblk_path is None:
        return HostCheckItem(
            name="capability:lsblk",
            category="capability",
            required=True,
            status="fail",
            detail="skipped because lsblk is missing",
        )
    try:
        result = runner.run(
            [
                lsblk_path,
                "--json",
                "--tree",
                "--bytes",
                "--output",
                LSBLK_PROBE_COLUMNS,
            ]
        )
        payload = json.loads(result.stdout)
    except (PlatformError, json.JSONDecodeError) as exc:
        return HostCheckItem(
            name="capability:lsblk",
            category="capability",
            required=True,
            status="fail",
            detail=f"lsblk does not support required JSON/PTTYPE/MOUNTPOINTS query: {exc}",
            package=package_for_requirement(family, "lsblk"),
        )
    if not isinstance(payload, dict) or not isinstance(payload.get("blockdevices"), list):
        return HostCheckItem(
            name="capability:lsblk",
            category="capability",
            required=True,
            status="fail",
            detail="lsblk returned an unexpected JSON structure",
            package=package_for_requirement(family, "lsblk"),
        )
    return HostCheckItem(
        name="capability:lsblk",
        category="capability",
        required=True,
        status="ok",
        detail="supports --json, --tree, PTTYPE, and MOUNTPOINTS",
    )


def _build_install_commands(
    *,
    family: HostOSFamily,
    items: list[HostCheckItem],
    target_status: str,
    python_executable: str,
) -> tuple[str, ...]:
    packages = [
        item.package
        for item in items
        if item.status == target_status and item.package is not None
    ]
    commands: list[str] = []
    pkg_command = format_install_command(family, packages)
    if pkg_command is not None:
        commands.append(pkg_command)
    if any(item.name == "cryptography" and item.status == target_status for item in items):
        commands.append(f"{shlex.quote(python_executable)} -m pip install -r requirements.txt")
    return tuple(commands)
