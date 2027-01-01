"""Synthetic disk image, GPT and FFU fixture builders for tests."""

from __future__ import annotations

import struct
import uuid
import zlib
from typing import Any, Dict, List, Optional, Sequence, Tuple

SECTOR = 512
GPT_ENTRY_COUNT = 128
GPT_ENTRY_SIZE = 128


def _guid(value: str) -> bytes:
    return uuid.UUID(value).bytes_le


def build_gpt_disk(
    partitions: Sequence[Tuple[str, bytes]],
    *,
    type_guid: str = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
    disk_guid: str = "11111111-2222-3333-4444-555555555555",
    first_lba: int = 2048,
    alignment: int = 2048,
) -> bytes:
    """Build a disk with a protective MBR, primary and backup GPTs.

    partitions is a sequence of (name, data). Partition type GUIDs use the
    Microsoft basic data GUID unless a single partition is named EFIESP and
    callers do not care; tests that need exact GUIDs can patch the bytes or
    use build_partitioned_disk below.
    """
    entries = bytearray(GPT_ENTRY_COUNT * GPT_ENTRY_SIZE)
    placements: List[Tuple[int, int, bytes]] = []
    cursor = first_lba
    for index, (name, data) in enumerate(partitions):
        sectors = max(1, (len(data) + SECTOR - 1) // SECTOR)
        last_lba = cursor + sectors - 1
        type_bytes = _guid(type_guid)
        unique = _guid(f"00000000-0000-4000-8000-{index + 1:012d}")
        raw_name = name.encode("utf-16le")[:72]
        raw_name += b"\0" * (72 - len(raw_name))
        entry = (
            type_bytes
            + unique
            + struct.pack("<QQQ", cursor, last_lba, 0)
            + raw_name
        )
        entries[index * GPT_ENTRY_SIZE : (index + 1) * GPT_ENTRY_SIZE] = entry
        placements.append((cursor, sectors, data))
        cursor = last_lba + 1
        if alignment > 1:
            cursor = ((cursor + alignment - 1) // alignment) * alignment
    last_used = max(last_lba for _start, _sectors, _data in placements) if placements else 63
    total_sectors = ((last_used + 34 + alignment - 1) // alignment) * alignment
    if total_sectors < 64:
        total_sectors = 64
    disk = bytearray(total_sectors * SECTOR)

    # Protective MBR.
    disk[0:2] = b"\x00\x00"
    disk[446 + 4] = 0xEE
    struct.pack_into("<II", disk, 446 + 8, 1, min(total_sectors - 1, 0xFFFFFFFF))
    disk[510:512] = b"\x55\xAA"

    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

    def header(current: int, backup: int, entry_lba: int) -> bytes:
        raw = bytearray(92)
        struct.pack_into("<8sIIII", raw, 0, b"EFI PART", 0x00010000, 92, 0, 0)
        struct.pack_into(
            "<QQQQ16sQIII",
            raw,
            24,
            current,
            backup,
            34,
            total_sectors - 34,
            _guid(disk_guid),
            entry_lba,
            GPT_ENTRY_COUNT,
            GPT_ENTRY_SIZE,
            entries_crc,
        )
        struct.pack_into("<I", raw, 16, zlib.crc32(raw) & 0xFFFFFFFF)
        result = bytes(raw) + b"\0" * (SECTOR - len(raw))
        return result

    primary_header_lba = 1
    backup_entries_lba = total_sectors - 33
    backup_header_lba = total_sectors - 1
    disk[primary_header_lba * SECTOR : (primary_header_lba + 1) * SECTOR] = header(
        primary_header_lba, backup_header_lba, 2
    )
    disk[2 * SECTOR : 2 * SECTOR + len(entries)] = entries
    disk[
        backup_entries_lba * SECTOR : backup_entries_lba * SECTOR + len(entries)
    ] = entries
    disk[
        backup_header_lba * SECTOR : (backup_header_lba + 1) * SECTOR
    ] = header(backup_header_lba, primary_header_lba, backup_entries_lba)

    for start, _sectors, data in placements:
        disk[start * SECTOR : start * SECTOR + len(data)] = data
    return bytes(disk)


def build_gpt_disk_with_guids(
    partitions: Sequence[Tuple[str, str, str, bytes]],
    *,
    disk_guid: str = "11111111-2222-3333-4444-555555555555",
    first_lba: int = 2048,
    alignment: int = 2048,
) -> bytes:
    """Like build_gpt_disk, but each item is (name, type_guid, unique_guid, data)."""
    entries = bytearray(GPT_ENTRY_COUNT * GPT_ENTRY_SIZE)
    placements: List[Tuple[int, int, bytes]] = []
    cursor = first_lba
    for index, (name, type_text, unique_text, data) in enumerate(partitions):
        sectors = max(1, (len(data) + SECTOR - 1) // SECTOR)
        last_lba = cursor + sectors - 1
        raw_name = name.encode("utf-16le")[:72]
        raw_name += b"\0" * (72 - len(raw_name))
        entry = (
            _guid(type_text)
            + _guid(unique_text)
            + struct.pack("<QQQ", cursor, last_lba, 0)
            + raw_name
        )
        entries[index * GPT_ENTRY_SIZE : (index + 1) * GPT_ENTRY_SIZE] = entry
        placements.append((cursor, sectors, data))
        cursor = last_lba + 1
        if alignment > 1:
            cursor = ((cursor + alignment - 1) // alignment) * alignment
    last_used = max(last_lba for _start, _sectors, _data in placements) if placements else 63
    total_sectors = ((last_used + 34 + alignment - 1) // alignment) * alignment
    disk = bytearray(total_sectors * SECTOR)
    disk[446 + 4] = 0xEE
    struct.pack_into("<II", disk, 446 + 8, 1, min(total_sectors - 1, 0xFFFFFFFF))
    disk[510:512] = b"\x55\xAA"
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

    def header(current: int, backup: int, entry_lba: int) -> bytes:
        raw = bytearray(92)
        struct.pack_into("<8sIIII", raw, 0, b"EFI PART", 0x00010000, 92, 0, 0)
        struct.pack_into(
            "<QQQQ16sQIII",
            raw,
            24,
            current,
            backup,
            34,
            total_sectors - 34,
            _guid(disk_guid),
            entry_lba,
            GPT_ENTRY_COUNT,
            GPT_ENTRY_SIZE,
            entries_crc,
        )
        struct.pack_into("<I", raw, 16, zlib.crc32(raw) & 0xFFFFFFFF)
        return bytes(raw) + b"\0" * (SECTOR - len(raw))

    backup_entries_lba = total_sectors - 33
    backup_header_lba = total_sectors - 1
    disk[SECTOR : 2 * SECTOR] = header(1, backup_header_lba, 2)
    disk[2 * SECTOR : 2 * SECTOR + len(entries)] = entries
    disk[
        backup_entries_lba * SECTOR : backup_entries_lba * SECTOR + len(entries)
    ] = entries
    disk[
        backup_header_lba * SECTOR : (backup_header_lba + 1) * SECTOR
    ] = header(backup_header_lba, 1, backup_entries_lba)
    for start, _sectors, data in placements:
        disk[start * SECTOR : start * SECTOR + len(data)] = data
    return bytes(disk)


def build_ffu(
    disk: bytes = b"",
    *,
    block_size_kb: int = 4,
    manifest: str = "OSVersion=8.0.10521.155\nPlatformId=Qualcomm MSM8974\n",
    version: Tuple[int, int, int, int] = (1, 0, 0, 0),
    platform: str = "Qualcomm MSM8974",
    truncate_to: Optional[int] = None,
    payload: Optional[bytes] = None,
    descriptor_groups: Optional[
        Sequence[Tuple[int, Sequence[Tuple[int, int]]]]
    ] = None,
) -> bytes:
    block_size = block_size_kb * 1024
    if block_size <= 0:
        raise ValueError("block_size_kb must be positive")
    if payload is None:
        payload = disk + b"\0" * ((block_size - len(disk) % block_size) % block_size)
    if len(payload) % block_size:
        raise ValueError("payload must be a whole number of FFU blocks")
    block_count = len(payload) // block_size
    if descriptor_groups is None:
        descriptor_groups = [(block_count, [(0, 0)])]
    if sum(group_blocks for group_blocks, _locations in descriptor_groups) != block_count:
        raise ValueError("descriptor group block counts must equal payload blocks")
    manifest_bytes = manifest.encode("utf-8")
    if len(version) == 4:
        update_type = 1
        major, minor, firmware_major, firmware_minor = version
    else:
        update_type, major, minor, firmware_major, firmware_minor = version

    header = bytearray(32)
    struct.pack_into(
        "<I12sIIII",
        header,
        0,
        0,
        b"ImageFlash  ",
        block_size_kb,
        block_count,
        0,
        32,
    )
    # Header occupies the first block; image header begins at the next block.
    image_offset = block_size
    image_header = struct.pack("<I12sII", 24, b"ImageHeader ", len(manifest_bytes), 0)
    security_offset = (
        (image_offset + len(image_header) + len(manifest_bytes) + block_size - 1)
        // block_size
        * block_size
    )
    security = bytearray(248)
    struct.pack_into(
        "<IHHHH",
        security,
        0,
        update_type,
        major,
        minor,
        firmware_major,
        firmware_minor,
    )
    platform_bytes = platform.encode("latin-1")[:191]
    security[12 : 12 + len(platform_bytes)] = platform_bytes
    descriptor_parts = []
    for group_blocks, locations in descriptor_groups:
        descriptor_parts.append(struct.pack("<II", len(locations), group_blocks))
        for method, index in locations:
            descriptor_parts.append(struct.pack("<II", method, index))
    descriptors = b"".join(descriptor_parts)
    struct.pack_into(
        "<5I",
        security,
        204,
        block_size,
        len(descriptor_groups),
        len(descriptors),
        0,
        0,
    )
    data_offset = (
        (security_offset + 248 + len(descriptors) + block_size - 1)
        // block_size
        * block_size
    )
    output = bytearray(data_offset)
    output[0:32] = header
    output[image_offset : image_offset + 24] = image_header
    output[
        image_offset + 24 : image_offset + 24 + len(manifest_bytes)
    ] = manifest_bytes
    output[security_offset : security_offset + 248] = security
    output[
        security_offset + 248 : security_offset + 248 + len(descriptors)
    ] = descriptors
    output.extend(payload)
    result = bytes(output)
    if truncate_to is not None:
        result = result[:truncate_to]
    return result
