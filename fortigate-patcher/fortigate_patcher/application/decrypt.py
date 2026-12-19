"""Protected-rootfs decryption use case."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from fortigate_patcher.domain.errors import FirmwareError
from fortigate_patcher.domain.profile import FirmwareProfile
from fortigate_patcher.domain.progress import ProgressCallback, report_progress
from fortigate_patcher.firmware.hashing import hash_file, sha256_bytes
from fortigate_patcher.firmware.rootfs import decrypt_rootfs_archive
from fortigate_patcher.platform.fs import atomic_write_bytes


@dataclass(frozen=True, slots=True)
class DecryptResult:
    """Metadata returned after an atomic rootfs decryption."""

    output: Path
    sha256: str
    gzip_size: int
    cpio_size: int


def decrypt_rootfs_file(
    *,
    profile: FirmwareProfile,
    flatkc_path: Path,
    rootfs_path: Path,
    output_path: Path,
    replace: bool = False,
    progress: ProgressCallback | None = None,
) -> DecryptResult:
    """Validate a stock pair, decrypt rootfs, and atomically write its gzip stream."""
    flatkc_path = flatkc_path.resolve()
    rootfs_path = rootfs_path.resolve()
    output_path = output_path.resolve()
    if output_path in {flatkc_path, rootfs_path}:
        raise FirmwareError("output must not replace either input file")
    if output_path.exists():
        if output_path.is_dir():
            raise FirmwareError(f"output path is a directory: {output_path}")
        if not replace:
            raise FirmwareError(f"output already exists: {output_path} (use --replace)")
    report_progress(progress, "rootfs.decrypt", "validating input fingerprints")
    flatkc_size = flatkc_path.stat().st_size
    actual_flatkc = hash_file(
        flatkc_path,
        progress=lambda completed: report_progress(
            progress,
            "rootfs.decrypt",
            "hashing flatkc",
            completed=completed,
            total=flatkc_size,
        ),
    )
    rootfs_size = rootfs_path.stat().st_size
    actual_rootfs = hash_file(
        rootfs_path,
        progress=lambda completed: report_progress(
            progress,
            "rootfs.decrypt",
            "hashing protected rootfs",
            completed=completed,
            total=rootfs_size,
        ),
    )
    if actual_flatkc != profile.flatkc_sha256 or actual_rootfs != profile.rootfs_sha256:
        raise FirmwareError(
            f"input fingerprints do not match profile {profile.profile_id}:\n"
            f"  flatkc    {actual_flatkc} (expected {profile.flatkc_sha256})\n"
            f"  rootfs.gz {actual_rootfs} (expected {profile.rootfs_sha256})"
        )
    report_progress(progress, "rootfs.decrypt", "decrypting and authenticating rootfs")
    decrypted = decrypt_rootfs_archive(
        rootfs_path.read_bytes(), flatkc_path.read_bytes(), profile, verify_digest=True
    )

    report_progress(progress, "rootfs.decrypt", f"writing output atomically: {output_path}")
    atomic_write_bytes(output_path, decrypted.gzip_stream, mode=0o600)
    result = DecryptResult(
        output=output_path,
        sha256=sha256_bytes(decrypted.gzip_stream),
        gzip_size=len(decrypted.gzip_stream),
        cpio_size=len(decrypted.cpio),
    )
    report_progress(progress, "rootfs.decrypt", "completed")
    return result
