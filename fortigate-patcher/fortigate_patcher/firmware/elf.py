"""Minimal, bounds-checked little-endian ELF64 parsing."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from fortigate_patcher.domain.errors import FirmwareError

ELF_MAGIC = b"\x7fELF"


@dataclass(frozen=True, slots=True)
class LoadSegment:
    """A file-backed ELF program load segment."""

    file_offset: int
    virtual_address: int
    file_size: int


class Elf64Image:
    """Map file offsets and virtual addresses in a little-endian ELF64 image."""

    def __init__(self, data: bytes | bytearray) -> None:
        """Parse and validate file-backed load segments from *data*."""
        if len(data) < 0x40 or data[:4] != ELF_MAGIC:
            raise FirmwareError("kernel payload is not ELF")
        if data[4] != 2 or data[5] != 1:
            raise FirmwareError("kernel payload is not little-endian ELF64")
        program_offset = struct.unpack_from("<Q", data, 0x20)[0]
        program_entry_size = struct.unpack_from("<H", data, 0x36)[0]
        program_count = struct.unpack_from("<H", data, 0x38)[0]
        if program_entry_size < 56:
            raise FirmwareError("ELF program-header entry is too small")
        if program_offset + program_entry_size * program_count > len(data):
            raise FirmwareError("ELF program headers extend past the kernel payload")
        segments: list[LoadSegment] = []
        for index in range(program_count):
            offset = program_offset + index * program_entry_size
            program_type, _, file_offset, virtual_address, _, file_size, _, _ = struct.unpack_from(
                "<IIQQQQQQ", data, offset
            )
            if program_type != 1 or not file_size:
                continue
            if file_offset + file_size > len(data):
                raise FirmwareError("ELF load segment extends past the kernel payload")
            segments.append(LoadSegment(file_offset, virtual_address, file_size))
        if not segments:
            raise FirmwareError("ELF contains no file-backed load segments")
        self.segments = tuple(segments)

    def offset_for_va(self, virtual_address: int, size: int = 1) -> int:
        """Translate a file-backed virtual-address range to its file offset."""
        if size < 0:
            raise FirmwareError("ELF mapping size must not be negative")
        for segment in self.segments:
            start = segment.virtual_address
            end = start + segment.file_size
            if start <= virtual_address and virtual_address + size <= end:
                return segment.file_offset + virtual_address - start
        raise FirmwareError(
            f"virtual address 0x{virtual_address:x} is not file-backed in the kernel ELF"
        )
