"""Read-only block-device inspection and partition-layout planning."""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fortigate_patcher.domain.errors import PlatformError

from .process import Runner

MIB = 1024 * 1024
PATCH_PARTITION_BYTES = 256 * MIB
MIN_DATA_PARTITION_BYTES = 512 * MIB


@dataclass(frozen=True, slots=True)
class PartitionState:
    """Stable geometry and filesystem identity for one partition."""

    number: int
    path: Path
    start_sector: int
    size_bytes: int
    filesystem: str | None
    label: str | None
    mountpoints: tuple[str, ...]

    def size_sectors(self, sector_size: int) -> int:
        """Return partition size in the parent device's logical sectors."""
        if self.size_bytes % sector_size:
            raise PlatformError(f"partition size is not sector aligned: {self.path}")
        return self.size_bytes // sector_size


@dataclass(frozen=True, slots=True)
class BlockDeviceTarget:
    """Whole-disk identity and mount/holder state independent of partition-table validity."""

    path: Path
    major_minor: str
    size_bytes: int
    sector_size: int
    read_only: bool
    active_mountpoints: tuple[str, ...]
    active_holders: tuple[str, ...]
    model: str = ""
    serial: str = ""
    wwn: str = ""


@dataclass(frozen=True, slots=True)
class BlockDeviceState:
    """Identity, normalized geometry, and recovery metadata for a disk."""

    path: Path
    major_minor: str
    size_bytes: int
    sector_size: int
    model: str
    serial: str
    wwn: str
    read_only: bool
    partition_table_type: str
    partition_table: str
    partitions: tuple[PartitionState, ...]
    active_mountpoints: tuple[str, ...] = ()
    active_holders: tuple[str, ...] = ()

    def partition(self, number: int) -> PartitionState:
        """Return a numbered partition or raise a platform error."""
        matches = [partition for partition in self.partitions if partition.number == number]
        if len(matches) != 1:
            raise PlatformError(f"expected exactly one partition {number} on {self.path}")
        return matches[0]


@dataclass(frozen=True, slots=True)
class LayoutPlan:
    """Calculated partition-2 and partition-4 geometry."""

    partition2_start: int
    partition2_current_size: int
    partition2_new_size: int
    partition2_resize_mib: int | None
    partition4_start: int
    partition4_size: int
    reuse_partition4: bool


def _extract_node_mountpoints(node: Mapping[str, Any]) -> tuple[str, ...]:
    if "mountpoints" not in node and "mountpoint" not in node:
        raise PlatformError("lsblk did not report mount state")
    values = node.get("mountpoints", node.get("mountpoint"))
    if "mountpoints" in node and values is None:
        raise PlatformError("lsblk did not report mount state")
    if not isinstance(values, list):
        values = [values]
    if any(item is not None and not isinstance(item, str) for item in values):
        raise PlatformError("lsblk returned invalid mount state")
    return tuple(item for item in values if item)


def _collect_subtree_usage(
    node: Mapping[str, Any], *, include_self_as_holder: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    mountpoints: list[str] = list(_extract_node_mountpoints(node))
    holders: list[str] = []
    node_type = node.get("type")
    if include_self_as_holder and node_type not in {"disk", "part"}:
        holder_label = _optional_string(node.get("path")) or _optional_string(node.get("name"))
        holders.append(holder_label or str(node_type or "unknown"))
    children = node.get("children")
    if children is not None:
        if not isinstance(children, list):
            raise PlatformError("lsblk children field is invalid")
        for child in children:
            if not isinstance(child, dict):
                raise PlatformError("lsblk child entry is invalid")
            child_mounts, child_holders = _collect_subtree_usage(
                child, include_self_as_holder=True
            )
            mountpoints.extend(child_mounts)
            holders.extend(child_holders)
    return tuple(dict.fromkeys(mountpoints)), tuple(dict.fromkeys(holders))


def _lsblk_root_disk(document: Mapping[str, Any], device: Path) -> Mapping[str, Any]:
    devices = document.get("blockdevices")
    if not isinstance(devices, list) or len(devices) != 1 or not isinstance(devices[0], dict):
        raise PlatformError("lsblk did not return exactly one block device")
    root = devices[0]
    if root.get("type") != "disk":
        raise PlatformError(f"target is not a whole disk: {device}")
    return root


def parse_lsblk_target(
    document: Mapping[str, Any],
    *,
    device: Path,
    major_minor: str,
    read_only: bool,
) -> BlockDeviceTarget:
    """Parse lsblk JSON into a partition-table-independent whole-disk snapshot."""
    root = _lsblk_root_disk(document, device)
    size = _required_int(root, "size")
    sector_size = _required_int(root, "log-sec")
    active_mountpoints, active_holders = _collect_subtree_usage(
        root, include_self_as_holder=False
    )
    return BlockDeviceTarget(
        path=device,
        major_minor=major_minor,
        size_bytes=size,
        sector_size=sector_size,
        read_only=read_only,
        active_mountpoints=active_mountpoints,
        active_holders=active_holders,
        model=_optional_string(root.get("model")) or "",
        serial=_optional_string(root.get("serial")) or "",
        wwn=_optional_string(root.get("wwn")) or "",
    )


def parse_lsblk_document(
    document: Mapping[str, Any],
    *,
    device: Path,
    partition_table: str,
    major_minor: str,
    read_only: bool,
) -> BlockDeviceState:
    """Parse lsblk JSON into an immutable device snapshot."""
    root = _lsblk_root_disk(document, device)
    size = _required_int(root, "size")
    sector_size = _required_int(root, "log-sec")
    active_mountpoints, active_holders = _collect_subtree_usage(
        root, include_self_as_holder=False
    )
    partition_table_type = _optional_string(root.get("pttype"))
    if partition_table_type is None:
        raise PlatformError("lsblk did not report a partition table type")
    children = root.get("children", [])
    if not isinstance(children, list):
        raise PlatformError("lsblk children field is invalid")
    partitions: list[PartitionState] = []
    for child in children:
        if not isinstance(child, dict) or child.get("type") != "part":
            continue
        part_number = _required_int(child, "partn")
        path_value = child.get("path")
        if not isinstance(path_value, str) or not path_value.startswith("/"):
            raise PlatformError("lsblk partition path is invalid")
        mountpoints, _ = _collect_subtree_usage(child, include_self_as_holder=False)
        partitions.append(
            PartitionState(
                number=part_number,
                path=Path(path_value),
                start_sector=_required_int(child, "start"),
                size_bytes=_required_int(child, "size"),
                filesystem=_optional_string(child.get("fstype")),
                label=_optional_string(child.get("label")),
                mountpoints=mountpoints,
            )
        )
    return BlockDeviceState(
        path=device,
        major_minor=major_minor,
        size_bytes=size,
        sector_size=sector_size,
        model=_optional_string(root.get("model")) or "",
        serial=_optional_string(root.get("serial")) or "",
        wwn=_optional_string(root.get("wwn")) or "",
        read_only=read_only,
        partition_table_type=partition_table_type,
        partition_table=partition_table,
        partitions=tuple(sorted(partitions, key=lambda value: value.number)),
        active_mountpoints=active_mountpoints,
        active_holders=active_holders,
    )


class LinuxBlockDeviceInspector:
    """Inspect Linux disks using lsblk, blockdev, and sfdisk argument arrays."""

    def __init__(self, runner: Runner) -> None:
        """Create an inspector backed by an injectable command runner."""
        self._runner = runner

    def _inspect_raw_block_device(
        self, requested_device: Path, columns: str
    ) -> tuple[Path, Mapping[str, Any], str, bool]:
        device = requested_device.resolve(strict=True)
        device_stat = device.stat()
        if not stat.S_ISBLK(device_stat.st_mode):
            raise PlatformError(f"not a block device: {device}")
        lsblk = self._runner.require("lsblk")
        result = self._runner.run(
            [
                lsblk,
                "--json",
                "--tree",
                "--bytes",
                "--output",
                columns,
                device,
            ]
        )
        try:
            document = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise PlatformError("lsblk returned invalid JSON") from exc
        if not isinstance(document, dict):
            raise PlatformError("lsblk returned a non-object JSON payload")
        read_only_text = self._runner.run(
            [self._runner.require("blockdev"), "--getro", device]
        ).stdout.strip()
        if read_only_text not in {"0", "1"}:
            raise PlatformError("blockdev returned an invalid read-only flag")
        major_minor = f"{os.major(device_stat.st_rdev)}:{os.minor(device_stat.st_rdev)}"
        return device, document, major_minor, read_only_text == "1"

    def inspect_target(self, requested_device: Path) -> BlockDeviceTarget:
        """Inspect a whole block device without requiring a valid partition table."""
        device, document, major_minor, read_only = self._inspect_raw_block_device(
            requested_device,
            "NAME,PATH,TYPE,SIZE,LOG-SEC,MODEL,SERIAL,WWN,MOUNTPOINTS",
        )
        return parse_lsblk_target(
            document,
            device=device,
            major_minor=major_minor,
            read_only=read_only,
        )

    def inspect(self, requested_device: Path) -> BlockDeviceState:
        """Return a fresh immutable snapshot of a whole block device."""
        device, document, major_minor, read_only = self._inspect_raw_block_device(
            requested_device,
            "NAME,PATH,TYPE,SIZE,LOG-SEC,MODEL,SERIAL,WWN,PTTYPE,FSTYPE,LABEL,MOUNTPOINTS,PARTN,START",
        )
        table = self._runner.run([self._runner.require("sfdisk"), "--dump", device]).stdout
        return parse_lsblk_document(
            document,
            device=device,
            partition_table=table,
            major_minor=major_minor,
            read_only=read_only,
        )

    def assert_safe_target(
        self,
        state: BlockDeviceState | BlockDeviceTarget,
        paths: tuple[Path, ...] = (),
        *,
        require_writable: bool = True,
    ) -> None:
        """Reject read-only disks, root disks, active mounts/holders, and paths on target."""
        if require_writable and state.read_only:
            raise PlatformError(f"target disk is read-only: {state.path}")
        self.assert_safe_host_paths(state, paths)
        active_mounts = list(state.active_mountpoints)
        if isinstance(state, BlockDeviceState):
            for partition in state.partitions:
                active_mounts.extend(partition.mountpoints)
        unique_mounts = tuple(dict.fromkeys(active_mounts))
        if unique_mounts:
            raise PlatformError(
                f"target disk has active mounts ({', '.join(unique_mounts)}): {state.path}"
            )
        if state.active_holders:
            raise PlatformError(
                "target disk has active mapped/holder devices "
                f"({', '.join(state.active_holders)}): {state.path}"
            )

    def assert_safe_host_paths(
        self,
        state: BlockDeviceState | BlockDeviceTarget,
        paths: tuple[Path, ...],
    ) -> None:
        """Reject the running root disk or work/backup paths hosted on the target."""
        findmnt = self._runner.require("findmnt")
        root_source = self._runner.run([findmnt, "-nro", "SOURCE", "-T", "/"]).stdout.strip()
        if not root_source:
            raise PlatformError("cannot determine running root filesystem source")
        if self._source_belongs_to_device(root_source, state.path):
            raise PlatformError(f"refusing to operate on the running root disk: {state.path}")
        for path in paths:
            probe = path.expanduser().resolve(strict=False)
            while not probe.exists() and probe != probe.parent:
                probe = probe.parent
            source = self._runner.run(
                [findmnt, "-nro", "SOURCE", "-T", probe], allowed_returncodes=(0, 1)
            ).stdout.strip()
            if not source:
                raise PlatformError(f"cannot determine host filesystem source for path: {path}")
            if self._source_belongs_to_device(source, state.path):
                raise PlatformError(f"path must not reside on target disk {state.path}: {path}")

    def _source_belongs_to_device(self, source_text: str, device: Path) -> bool:
        clean = _normalize_mount_source(source_text)
        if not clean.startswith("/"):
            return False
        try:
            source = Path(clean).resolve(strict=True)
        except OSError:
            source = Path(clean)
        if source == device:
            return True
        result = self._runner.run(
            [self._runner.require("lsblk"), "-srnpo", "PATH", source],
            allowed_returncodes=(0, 1),
        )
        if result.returncode != 0:
            if clean.startswith("/dev/") and clean != "/dev/root":
                raise PlatformError(
                    f"cannot verify backing block device for mount source: {source_text}"
                )
            return False
        return str(device) in result.stdout.splitlines()


def calculate_layout(state: BlockDeviceState) -> LayoutPlan:
    """Calculate a 256 MiB partition 4 before partition 3 without writing."""
    if state.read_only:
        raise PlatformError(f"target disk is read-only: {state.path}")
    if state.sector_size != 512:
        raise PlatformError(f"unsupported logical sector size {state.sector_size}; expected 512")
    if state.partition_table_type != "dos":
        raise PlatformError("target disk must use an MBR/DOS partition table")
    partition1 = state.partition(1)
    partition2 = state.partition(2)
    partition3 = state.partition(3)
    if partition1.filesystem != "ext3" or partition1.label != "FORTIOS":
        raise PlatformError("partition 1 must be the ext3 FORTIOS BOOT filesystem")
    if partition2.filesystem != "ext3":
        raise PlatformError("partition 2 must be the FortiOS ext3 data filesystem")

    existing4 = [partition for partition in state.partitions if partition.number == 4]
    if existing4:
        partition4 = existing4[0]
        if (
            partition4.filesystem != "ext4"
            or partition4.label != "FGT_PATCH"
            or partition4.size_bytes < 240 * MIB
        ):
            raise PlatformError("existing partition 4 is not a usable FGT_PATCH ext4 filesystem")
        return LayoutPlan(
            partition2_start=partition2.start_sector,
            partition2_current_size=partition2.size_sectors(state.sector_size),
            partition2_new_size=partition2.size_sectors(state.sector_size),
            partition2_resize_mib=None,
            partition4_start=partition4.start_sector,
            partition4_size=partition4.size_sectors(state.sector_size),
            reuse_partition4=True,
        )

    partition4_size = PATCH_PARTITION_BYTES // state.sector_size
    partition4_start = partition3.start_sector - partition4_size
    partition2_start = partition2.start_sector
    current_size = partition2.size_sectors(state.sector_size)
    if partition4_start <= partition2_start:
        raise PlatformError("not enough address space before partition 3 for FGT_PATCH")
    new_size = min(current_size, partition4_start - partition2_start)
    new_bytes = new_size * state.sector_size
    if new_bytes < MIN_DATA_PARTITION_BYTES:
        raise PlatformError("refusing to shrink partition 2 below 512 MiB")
    resize_mib = None
    if new_size < current_size:
        resize_mib = new_bytes // MIB - 16
        if resize_mib <= 0:
            raise PlatformError("could not calculate a safe ext3 resize target")
    return LayoutPlan(
        partition2_start=partition2_start,
        partition2_current_size=current_size,
        partition2_new_size=new_size,
        partition2_resize_mib=resize_mib,
        partition4_start=partition4_start,
        partition4_size=partition4_size,
        reuse_partition4=False,
    )


def _required_int(document: Mapping[str, Any], key: str) -> int:
    value = document.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise PlatformError(f"lsblk field {key!r} is not an integer")
    return value


def _optional_string(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise PlatformError("lsblk returned a non-string identity field")
    return value.strip() or None


def _normalize_mount_source(source: str) -> str:
    """Strip optional Btrfs/bind mount bracket notation such as '/dev/sda2[/@]'."""
    return source.split("[", 1)[0].strip()
