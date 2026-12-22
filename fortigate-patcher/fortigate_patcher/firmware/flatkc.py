"""Locate, verify, patch, and replace the compressed kernel inside flatkc."""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

from fortigate_patcher.domain.errors import FirmwareError
from fortigate_patcher.domain.profile import FirmwareProfile

from .compression import GZIP_MAGIC, gzip_compress_with_normalized_header
from .elf import ELF_MAGIC, Elf64Image
from .hashing import sha256_bytes
from .patching import apply_offset_patch, verify_offset_patch
from .pe import file_offset_to_rva, parse_pe_sections, rva_to_file_offset


@dataclass(frozen=True, slots=True)
class DecompressorStub:
    """Immediate fields in flatkc that describe the compressed kernel."""

    input_length_offset: int
    input_length: int
    output_length_offset: int | None
    output_length: int | None


@dataclass(frozen=True, slots=True)
class KernelPiggy:
    """A validated gzip-compressed ELF embedded in flatkc."""

    start: int
    size: int
    decompressed: bytes
    stub: DecompressorStub


def _u32(data: bytes, offset: int) -> int:
    return int(struct.unpack_from("<I", data, offset)[0])


def _s32(data: bytes, offset: int) -> int:
    return int(struct.unpack_from("<i", data, offset)[0])


def _find_decompressor_stub(data: bytes, piggy_offset: int) -> DecompressorStub | None:
    sections = parse_pe_sections(data)
    target_rva = file_offset_to_rva(sections, piggy_offset)
    position = 0
    while True:
        offset = data.find(b"\x48\x8d\x15", position)
        if offset < 0:
            return None
        position = offset + 1
        if offset + 7 > len(data):
            continue
        reference_rva = (
            file_offset_to_rva(sections, offset) + 7 + _s32(data, offset + 3)
        ) & 0xFFFFFFFFFFFFFFFF
        if (
            rva_to_file_offset(sections, reference_rva) != piggy_offset
            and reference_rva != target_rva
        ):
            continue
        window = data[offset + 7 : min(len(data), offset + 103)]
        length_candidates: list[tuple[int, int]] = []
        index = window.find(b"\xb9")
        if index >= 0 and offset + 7 + index + 5 <= len(data):
            immediate = offset + 7 + index + 1
            length_candidates.append((immediate, _u32(data, immediate)))
        index = window.find(b"\x48\xc7\xc1")
        if index >= 0 and offset + 7 + index + 7 <= len(data):
            immediate = offset + 7 + index + 3
            length_candidates.append((immediate, _u32(data, immediate)))
        if not length_candidates:
            continue
        length_offset, length = min(length_candidates)
        output_offset: int | None = None
        output_length: int | None = None
        index = window.find(b"\x49\xc7\xc1")
        if index >= 0 and offset + 7 + index + 7 <= len(data):
            output_offset = offset + 7 + index + 3
            output_length = _u32(data, output_offset)
        return DecompressorStub(length_offset, length, output_offset, output_length)


def _gzip_offsets(data: bytes) -> tuple[int, ...]:
    offsets: list[int] = []
    offset = 0
    while True:
        offset = data.find(GZIP_MAGIC, offset)
        if offset < 0:
            return tuple(offsets)
        offsets.append(offset)
        offset += 1


def locate_kernel_piggy(flatkc: bytes) -> KernelPiggy:
    """Find the single referenced gzip-compressed ELF kernel in flatkc."""
    candidates: list[tuple[int, int, bytes, DecompressorStub | None]] = []
    for offset in _gzip_offsets(flatkc):
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            decompressed = inflater.decompress(flatkc[offset:]) + inflater.flush()
        except zlib.error:
            continue
        if not inflater.eof or not decompressed.startswith(ELF_MAGIC):
            continue
        Elf64Image(decompressed)
        consumed = len(flatkc) - offset - len(inflater.unused_data)
        candidates.append((offset, consumed, decompressed, _find_decompressor_stub(flatkc, offset)))
    if len(candidates) != 1:
        raise FirmwareError(f"expected one gzip-compressed ELF in flatkc, found {len(candidates)}")
    offset, size, kernel, stub = candidates[0]
    if stub is None or stub.input_length != size:
        raise FirmwareError("could not validate flatkc decompressor reference")
    return KernelPiggy(offset, size, kernel, stub)


def _validate_normalized_gzip_header(stream: bytes) -> None:
    if (
        len(stream) < 10
        or stream[:3] != GZIP_MAGIC
        or stream[3] != 0
        or stream[4:8] != b"\0" * 4
        or stream[9] != 0xFF
    ):
        raise FirmwareError("patched flatkc gzip header is not normalized")


def _replace_kernel_piggy_with_verified(
    flatkc: bytes, piggy: KernelPiggy, kernel: bytes
) -> tuple[bytes, KernelPiggy]:
    """Replace a validated compressed kernel slot and return (patched_flatkc, verified_piggy)."""
    if len(kernel) != len(piggy.decompressed):
        raise FirmwareError("patched kernel size differs from stock kernel")
    replacement = gzip_compress_with_normalized_header(kernel)
    if len(replacement) > piggy.size:
        overflow = len(replacement) - piggy.size
        raise FirmwareError(
            f"patched kernel gzip exceeds flatkc slot by {overflow} bytes "
            f"({len(replacement)} > {piggy.size}, zlib runtime {zlib.ZLIB_RUNTIME_VERSION})"
        )
    output = bytearray(flatkc)
    output[piggy.start : piggy.start + piggy.size] = b"\0" * piggy.size
    output[piggy.start : piggy.start + len(replacement)] = replacement
    struct.pack_into("<I", output, piggy.stub.input_length_offset, len(replacement))
    result = bytes(output)
    verified = locate_kernel_piggy(result)
    if verified.start != piggy.start or verified.size != len(replacement):
        raise FirmwareError("patched flatkc failed compressed-kernel verification")
    return result, verified


def replace_kernel_piggy(flatkc: bytes, piggy: KernelPiggy, kernel: bytes) -> bytes:
    """Replace a validated compressed kernel slot and update its input-length immediate."""
    result, _ = _replace_kernel_piggy_with_verified(flatkc, piggy, kernel)
    return result


def patch_flatkc_with_kernel(flatkc: bytes, profile: FirmwareProfile) -> tuple[bytes, bytes]:
    """Apply a profile's guarded kernel patches and return (patched_flatkc, patched_kernel)."""
    if sha256_bytes(flatkc) != profile.flatkc_sha256:
        raise FirmwareError("stock flatkc fingerprint mismatch")
    piggy = locate_kernel_piggy(flatkc)
    kernel = piggy.decompressed
    for patch in profile.kernel_patches:
        kernel = apply_offset_patch(kernel, patch)
    if sha256_bytes(kernel) != profile.expected_patched_kernel_sha256:
        raise FirmwareError("patched kernel fingerprint mismatch")
    output, verified_piggy = _replace_kernel_piggy_with_verified(flatkc, piggy, kernel)
    verified_kernel = _verify_flatkc_semantics(
        stock_flatkc=flatkc,
        stock_piggy=piggy,
        expected_kernel=kernel,
        patched_flatkc=output,
        patched_piggy=verified_piggy,
        profile=profile,
    )
    return output, verified_kernel


def patch_flatkc(flatkc: bytes, profile: FirmwareProfile) -> bytes:
    """Apply a profile's guarded kernel patches and enforce golden hashes."""
    output, _ = patch_flatkc_with_kernel(flatkc, profile)
    return output


def _verify_flatkc_semantics(
    *,
    stock_flatkc: bytes,
    stock_piggy: KernelPiggy,
    expected_kernel: bytes,
    patched_flatkc: bytes,
    patched_piggy: KernelPiggy,
    profile: FirmwareProfile,
) -> bytes:
    if len(patched_flatkc) != len(stock_flatkc):
        raise FirmwareError("patched flatkc size differs from stock")
    if patched_piggy.decompressed != expected_kernel:
        raise FirmwareError("patched kernel differs from the profile patch result")
    for patch in profile.kernel_patches:
        verify_offset_patch(patched_piggy.decompressed, patch)

    if patched_piggy.start != stock_piggy.start:
        raise FirmwareError("patched flatkc gzip offset differs from stock")
    if patched_piggy.size > stock_piggy.size:
        raise FirmwareError(
            f"patched kernel gzip exceeds flatkc slot: "
            f"{patched_piggy.size} > {stock_piggy.size}"
        )
    if (
        patched_piggy.stub.input_length_offset
        != stock_piggy.stub.input_length_offset
        or patched_piggy.stub.output_length_offset
        != stock_piggy.stub.output_length_offset
    ):
        raise FirmwareError("patched flatkc decompressor stub layout differs from stock")
    if patched_piggy.stub.output_length != stock_piggy.stub.output_length:
        raise FirmwareError("patched flatkc output-length immediate changed")

    slot_start = stock_piggy.start
    slot_end = slot_start + stock_piggy.size
    padding_start = slot_start + patched_piggy.size
    _validate_normalized_gzip_header(patched_flatkc[slot_start:padding_start])
    if any(patched_flatkc[padding_start:slot_end]):
        raise FirmwareError("patched flatkc kernel-slot padding is not zero-filled")

    input_start = stock_piggy.stub.input_length_offset
    input_end = input_start + 4
    if input_start < 0 or input_end > len(stock_flatkc):
        raise FirmwareError("flatkc input-length immediate is out of bounds")
    if input_start < slot_end and slot_start < input_end:
        raise FirmwareError("flatkc input-length immediate overlaps the kernel slot")
    expected_container = bytearray(stock_flatkc)
    expected_container[slot_start:slot_end] = patched_flatkc[slot_start:slot_end]
    expected_container[input_start:input_end] = patched_flatkc[input_start:input_end]
    if bytes(expected_container) != patched_flatkc:
        raise FirmwareError("patched flatkc changed bytes outside the kernel slot")
    return patched_piggy.decompressed


def verify_flatkc(
    stock_flatkc: bytes,
    patched_flatkc: bytes,
    profile: FirmwareProfile,
) -> bytes:
    """Verify patched flatkc semantics and return its decompressed kernel.

    Complete-container hashes are intentionally not used for the generated
    flatkc: compatible zlib implementations can encode the same kernel with
    different DEFLATE bytes.  The stock container, exact patched kernel,
    normalized gzip header, slot boundaries, padding, decompressor immediates,
    and every byte outside the compressed-kernel slot remain fail-closed.
    """
    if sha256_bytes(stock_flatkc) != profile.flatkc_sha256:
        raise FirmwareError("stock flatkc fingerprint mismatch")
    if len(patched_flatkc) != len(stock_flatkc):
        raise FirmwareError("patched flatkc size differs from stock")

    stock_piggy = locate_kernel_piggy(stock_flatkc)
    expected_kernel = stock_piggy.decompressed
    for patch in profile.kernel_patches:
        expected_kernel = apply_offset_patch(expected_kernel, patch)
    if sha256_bytes(expected_kernel) != profile.expected_patched_kernel_sha256:
        raise FirmwareError("patched kernel fingerprint mismatch")

    patched_piggy = locate_kernel_piggy(patched_flatkc)
    return _verify_flatkc_semantics(
        stock_flatkc=stock_flatkc,
        stock_piggy=stock_piggy,
        expected_kernel=expected_kernel,
        patched_flatkc=patched_flatkc,
        patched_piggy=patched_piggy,
        profile=profile,
    )
