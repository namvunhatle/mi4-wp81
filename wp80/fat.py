"""Read-only FAT12/FAT16 partition extractor for EFIESP handling.

Based on the read-only walk in scripts/fatx.py, with bounds checks, loop
detection and safe output paths. FAT32 is not expected for the small EFIESP
partition and is rejected explicitly.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import List, Optional


class FATError(Exception):
    """The FAT partition is malformed or cannot be extracted."""


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def extract_fat(filesystem: bytes, output_dir: Path) -> List[str]:
    data_bytes = filesystem
    if len(data_bytes) < 512:
        raise FATError("partition is shorter than a FAT boot sector")
    bps, spc, reserved, fat_count, root_entries, total16, _media, fat_sectors = (
        struct.unpack_from("<HBHBHHBH", data_bytes, 11)
    )
    if bps not in (512, 1024, 2048, 4096):
        raise FATError(f"unsupported FAT bytes per sector {bps}")
    if spc == 0 or fat_count == 0:
        raise FATError("invalid FAT geometry")
    total_sectors = total16 or _u32(data_bytes, 32)
    if total_sectors == 0:
        raise FATError("FAT total sector count is zero")
    fat_offset = reserved * bps
    root_offset = (reserved + fat_count * fat_sectors) * bps
    root_size = root_entries * 32
    data_offset = root_offset + root_size
    cluster_size = spc * bps
    if fat_offset + fat_sectors * bps > len(data_bytes):
        raise FATError("FAT table extends past the partition")
    if data_offset > len(data_bytes):
        raise FATError("FAT root directory extends past the partition")
    cluster_count = (total_sectors * bps - data_offset) // cluster_size
    if cluster_count <= 0:
        raise FATError("FAT volume has no data clusters")
    # FAT32 uses a zero 16-bit FAT size and a cluster-count root; it is not
    # expected for EFIESP and is rejected explicitly.
    if fat_sectors == 0:
        raise FATError("FAT32 volumes are not supported by this extractor")
    fat12 = cluster_count < 4085
    if not fat12 and cluster_count > 65525:
        raise FATError(f"unexpected FAT cluster count {cluster_count}")

    def next_cluster(cluster: int) -> int:
        if fat12:
            offset = fat_offset + cluster * 3 // 2
            if offset + 2 > len(data_bytes):
                raise FATError("FAT12 entry is out of bounds")
            value = _u16(data_bytes, offset)
            value = value >> 4 if cluster & 1 else value & 0x0FFF
            return value if value < 0xFF0 else 0xFFFF
        offset = fat_offset + cluster * 2
        if offset + 2 > len(data_bytes):
            raise FATError("FAT16 entry is out of bounds")
        value = _u16(data_bytes, offset)
        return value if value < 0xFFF0 else 0xFFFF

    def chain(cluster: int, relative: str) -> bytes:
        chunks = []
        seen = set()
        while 2 <= cluster < 0xFFF0:
            if cluster in seen:
                raise FATError(f"cluster cycle in FAT chain for {relative!r}")
            seen.add(cluster)
            if cluster - 2 >= cluster_count:
                raise FATError(f"cluster {cluster} is outside the FAT volume")
            start = data_offset + (cluster - 2) * cluster_size
            chunks.append(data_bytes[start : start + cluster_size])
            cluster = next_cluster(cluster)
        return b"".join(chunks)

    output_dir.mkdir(parents=True, exist_ok=True)
    extracted: List[str] = []

    def walk(directory_bytes: bytes, relative_dir: str) -> None:
        long_name = ""
        for index in range(0, len(directory_bytes), 32):
            entry = directory_bytes[index : index + 32]
            if len(entry) < 32 or entry[0] == 0:
                break
            if entry[0] == 0xE5:
                long_name = ""
                continue
            if entry[11] == 0x0F:
                part = (entry[1:11] + entry[14:26] + entry[28:32]).decode(
                    "utf-16le", errors="replace"
                )
                long_name = part.split("\0", 1)[0].rstrip("\uffff") + long_name
                continue
            short_name = entry[:8].decode("latin-1").strip()
            extension = entry[8:11].decode("latin-1").strip()
            name = long_name or (
                short_name + ("." + extension if extension else "")
            )
            long_name = ""
            if entry[11] & 0x08 or name in (".", ".."):
                continue
            if "/" in name or "\\" in name or "\0" in name or name in (".", ".."):
                raise FATError(f"unsafe FAT file name {name!r}")
            cluster = _u16(entry, 26)
            size = _u32(entry, 28)
            relative = f"{relative_dir}/{name}" if relative_dir else name
            if entry[11] & 0x10:
                walk(chain(cluster, relative), relative)
            else:
                target = output_dir / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                payload = chain(cluster, relative)[:size]
                target.write_bytes(payload)
                extracted.append(relative)

    root_directory = data_bytes[root_offset : root_offset + root_size]
    if len(root_directory) < root_size:
        raise FATError("FAT root directory is truncated")
    walk(root_directory, "")
    return sorted(extracted)
