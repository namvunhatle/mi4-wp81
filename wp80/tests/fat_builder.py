"""Minimal FAT12 image builder for synthetic EFIESP extraction tests."""

from __future__ import annotations

import struct
from typing import Dict, List, Tuple

SECTOR = 512
BYTES_PER_SECTOR = 512
SECTORS_PER_CLUSTER = 1
RESERVED_SECTORS = 1
FAT_COUNT = 2
FAT_SECTORS = 1
ROOT_ENTRIES = 512
ROOT_SECTORS = (ROOT_ENTRIES * 32 + SECTOR - 1) // SECTOR
TOTAL_SECTORS = 128
ROOT_START = (RESERVED_SECTORS + FAT_COUNT * FAT_SECTORS) * SECTOR
DATA_START_SECTOR = RESERVED_SECTORS + FAT_COUNT * FAT_SECTORS + ROOT_SECTORS
DATA_START = DATA_START_SECTOR * SECTOR


def _encode_83(name: str) -> bytes:
    if "." in name:
        base, extension = name.rsplit(".", 1)
    else:
        base, extension = name, ""
    if not (1 <= len(base) <= 8 and len(extension) <= 3):
        raise ValueError(f"name does not fit 8.3: {name!r}")
    if not base.isascii() or not extension.isascii():
        raise ValueError(f"name must be ASCII 8.3: {name!r}")
    return (base.upper().ljust(8) + extension.upper().ljust(3)).encode("ascii")


def _set_fat12(fat: bytearray, cluster: int, value: int) -> None:
    if value > 0xFFF:
        raise ValueError("FAT12 value is too large")
    offset = cluster + cluster // 2
    if cluster % 2 == 0:
        fat[offset] = value & 0xFF
        fat[offset + 1] = (fat[offset + 1] & 0xF0) | ((value >> 8) & 0x0F)
    else:
        fat[offset] = (fat[offset] & 0x0F) | ((value & 0x0F) << 4)
        fat[offset + 1] = (value >> 4) & 0xFF


class _Dir:
    def __init__(self, name: str) -> None:
        self.name = name
        self.dirs: Dict[str, "_Dir"] = {}
        self.files: Dict[str, bytes] = {}


def build_fat12(files: Dict[str, bytes]) -> bytes:
    root = _Dir("ROOT")
    for path, data in files.items():
        parts = [part for part in path.replace("\\", "/").split("/") if part]
        if not parts:
            raise ValueError("empty path")
        node = root
        for part in parts[:-1]:
            node = node.dirs.setdefault(part, _Dir(part))
        node.files[parts[-1]] = data

    disk = bytearray(TOTAL_SECTORS * SECTOR)
    fat = bytearray(FAT_SECTORS * SECTOR)
    _set_fat12(fat, 0, 0xFF8)
    _set_fat12(fat, 1, 0xFFF)
    next_cluster = 2
    max_cluster = (TOTAL_SECTORS - DATA_START_SECTOR) // SECTORS_PER_CLUSTER

    def allocate(data: bytes) -> int:
        nonlocal next_cluster
        if not data:
            return 0
        count = (len(data) + BYTES_PER_SECTOR - 1) // BYTES_PER_SECTOR
        first = next_cluster
        if first + count - 1 > max_cluster:
            raise ValueError("synthetic FAT image is full")
        for index in range(count):
            cluster = first + index
            _set_fat12(fat, cluster, cluster + 1 if index + 1 < count else 0xFFF)
            chunk = data[index * BYTES_PER_SECTOR : (index + 1) * BYTES_PER_SECTOR]
            offset = DATA_START + (cluster - 2) * BYTES_PER_SECTOR
            disk[offset : offset + len(chunk)] = chunk
        next_cluster += count
        return first

    def entries_for(node: _Dir) -> bytes:
        entries = bytearray()
        for name in sorted(node.files, key=str.casefold):
            data = node.files[name]
            encoded = _encode_83(name)
            first = allocate(data)
            entry = bytearray(32)
            entry[0:11] = encoded
            entry[11] = 0x20
            struct.pack_into("<H", entry, 26, first)
            struct.pack_into("<I", entry, 28, len(data))
            entries.extend(entry)
        for name in sorted(node.dirs, key=str.casefold):
            child = node.dirs[name]
            child_bytes = entries_for(child)
            first = allocate(child_bytes)
            encoded = _encode_83(name)
            entry = bytearray(32)
            entry[0:11] = encoded
            entry[11] = 0x10
            struct.pack_into("<H", entry, 26, first)
            entries.extend(entry)
        return bytes(entries)

    root_entries = entries_for(root)
    if len(root_entries) > ROOT_ENTRIES * 32:
        raise ValueError("too many root entries")
    disk[ROOT_START : ROOT_START + len(root_entries)] = root_entries

    boot = bytearray(SECTOR)
    boot[0:3] = b"\xEB\x3C\x90"
    boot[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", boot, 11, BYTES_PER_SECTOR)
    boot[13] = SECTORS_PER_CLUSTER
    struct.pack_into("<H", boot, 14, RESERVED_SECTORS)
    boot[16] = FAT_COUNT
    struct.pack_into("<H", boot, 17, ROOT_ENTRIES)
    struct.pack_into("<H", boot, 19, TOTAL_SECTORS)
    boot[21] = 0xF8
    struct.pack_into("<H", boot, 22, FAT_SECTORS)
    struct.pack_into("<H", boot, 24, 18)
    struct.pack_into("<H", boot, 26, 2)
    struct.pack_into("<I", boot, 32, TOTAL_SECTORS)
    boot[38] = 0x29
    struct.pack_into("<I", boot, 39, 0x12345678)
    boot[43:54] = b"WP80TEST   "
    boot[54:62] = b"FAT12   "
    boot[510:512] = b"\x55\xAA"
    disk[0:SECTOR] = boot

    fat_offset = RESERVED_SECTORS * SECTOR
    for index in range(FAT_COUNT):
        start = fat_offset + index * FAT_SECTORS * SECTOR
        disk[start : start + len(fat)] = fat
    return bytes(disk)
