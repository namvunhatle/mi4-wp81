"""Minimal read-only NTFS image builder for synthetic extraction tests.

Produces a valid-enough NTFS volume for scripts/rntfs.py and scripts/tree.py:
boot sector, one $MFT extent, record 0 ($MFT), record 5 (root directory),
resident directory index roots and resident/non-resident $DATA attributes.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Tuple

CLUSTER = 512
RECORD_SIZE = 1024
MFT_LCN = 4


def _align8(value: int) -> int:
    return (value + 7) & ~7


def _unsigned(value: int) -> bytes:
    for width in range(1, 9):
        if value < (1 << (8 * width)):
            return value.to_bytes(width, "little")
    raise ValueError("run length is too large")


def _signed(value: int) -> bytes:
    for width in range(1, 9):
        low = -(1 << (8 * width - 1))
        high = (1 << (8 * width - 1)) - 1
        if low <= value <= high:
            return value.to_bytes(width, "little", signed=True)
    raise ValueError("run offset is too large")


def encode_runlist(runs: List[Tuple[int, int]]) -> bytes:
    output = bytearray()
    previous = 0
    for lcn, length in runs:
        length_bytes = _unsigned(length)
        delta = lcn - previous
        offset_bytes = _signed(delta)
        previous = lcn
        output.append((len(offset_bytes) << 4) | len(length_bytes))
        output.extend(length_bytes)
        output.extend(offset_bytes)
    output.append(0)
    return bytes(output)


def _resident_attr(attr_type: int, value: bytes, name: str = "") -> bytes:
    name_bytes = name.encode("utf-16le") if name else b""
    name_offset = 24 if name else 0
    value_offset = _align8(24 + len(name_bytes)) if name else 24
    length = _align8(value_offset + len(value))
    attr = bytearray(length)
    struct.pack_into("<II", attr, 0, attr_type, length)
    attr[8] = 0  # resident
    attr[9] = len(name)
    struct.pack_into("<H", attr, 10, name_offset)
    struct.pack_into("<H", attr, 12, 0)
    struct.pack_into("<I", attr, 16, len(value))
    struct.pack_into("<H", attr, 20, value_offset)
    if name:
        attr[name_offset : name_offset + len(name_bytes)] = name_bytes
    attr[value_offset : value_offset + len(value)] = value
    return bytes(attr)


def _nonresident_attr(
    attr_type: int,
    runs: List[Tuple[int, int]],
    data_size: int,
    allocated_size: int,
) -> bytes:
    runlist = encode_runlist(runs)
    length = _align8(64 + len(runlist))
    attr = bytearray(length)
    struct.pack_into("<II", attr, 0, attr_type, length)
    attr[8] = 1  # non-resident
    attr[9] = 0
    struct.pack_into("<H", attr, 10, 0)
    struct.pack_into("<Q", attr, 16, 0)
    last_vcn = max(0, sum(count for _lcn, count in runs) - 1)
    struct.pack_into("<Q", attr, 24, last_vcn)
    struct.pack_into("<H", attr, 32, 64)
    struct.pack_into("<H", attr, 34, 0)
    struct.pack_into("<I", attr, 36, 0)
    struct.pack_into("<Q", attr, 40, allocated_size)
    struct.pack_into("<Q", attr, 48, data_size)
    struct.pack_into("<Q", attr, 56, data_size)
    attr[64 : 64 + len(runlist)] = runlist
    return bytes(attr)


def _record(record_id: int, attrs: List[bytes], flags: int) -> bytes:
    record = bytearray(RECORD_SIZE)
    record[0:4] = b"FILE"
    struct.pack_into("<H", record, 4, 48)  # update sequence offset
    struct.pack_into("<H", record, 6, 3)  # two sectors + sequence word
    struct.pack_into("<H", record, 20, 56)  # first attribute offset
    struct.pack_into("<H", record, 22, flags)
    struct.pack_into("<I", record, 24, RECORD_SIZE)
    struct.pack_into("<I", record, 28, RECORD_SIZE)
    position = 56
    for attr in attrs:
        if position + len(attr) + 4 > RECORD_SIZE:
            raise ValueError(f"record {record_id} attributes do not fit")
        record[position : position + len(attr)] = attr
        position += len(attr)
    struct.pack_into("<I", record, position, 0xFFFFFFFF)
    sequence = b"\x01\x02"
    original_first = bytes(record[510:512])
    original_second = bytes(record[1022:1024])
    record[48:50] = sequence
    record[50:52] = original_first
    record[52:54] = original_second
    record[510:512] = sequence
    record[1022:1024] = sequence
    return bytes(record)


def _index_root(entries: List[Tuple[str, int]]) -> bytes:
    entries_bytes = bytearray()
    for name, record_id in sorted(entries, key=lambda item: item[0].casefold()):
        encoded = name.encode("utf-16le")
        key = b"\0" * 64 + struct.pack("<H", len(name)) + encoded
        entry_length = _align8(16 + len(key))
        entry = bytearray(entry_length)
        entry[0:6] = int(record_id).to_bytes(6, "little")
        struct.pack_into("<H", entry, 8, entry_length)
        struct.pack_into("<H", entry, 10, len(key))
        struct.pack_into("<H", entry, 12, 0)
        struct.pack_into("<H", entry, 14, 0)
        entry[16 : 16 + len(key)] = key
        entries_bytes.extend(entry)
    terminator = bytearray(16)
    struct.pack_into("<H", terminator, 8, 16)
    struct.pack_into("<H", terminator, 10, 0)
    struct.pack_into("<H", terminator, 12, 2)
    entries_bytes.extend(terminator)
    value = bytearray(32)
    struct.pack_into("<III", value, 0, 0x30, 1, 4096)
    value[12] = 1
    struct.pack_into("<I", value, 16, 16)
    total = 16 + len(entries_bytes)
    struct.pack_into("<I", value, 20, total)
    struct.pack_into("<I", value, 24, total)
    struct.pack_into("<I", value, 28, 0)
    value.extend(entries_bytes)
    return bytes(value)


class _Node:
    def __init__(self, name: str) -> None:
        self.name = name
        self.dirs: Dict[str, "_Node"] = {}
        self.files: Dict[str, Tuple[bytes, int]] = {}
        self.record_id = 0


def build_ntfs(files: Dict[str, bytes]) -> bytes:
    root = _Node("ROOT")
    root.record_id = 5
    for path, data in files.items():
        parts = [part for part in path.replace("\\", "/").split("/") if part]
        if not parts:
            raise ValueError("file path must not be empty")
        node = root
        for part in parts[:-1]:
            node = node.dirs.setdefault(part, _Node(part))
        if parts[-1] in node.files:
            raise ValueError(f"duplicate path {path}")
        node.files[parts[-1]] = (data, 0)

    next_record = 16

    def assign(node: _Node) -> None:
        nonlocal next_record
        for name in sorted(node.dirs, key=str.casefold):
            child = node.dirs[name]
            child.record_id = next_record
            next_record += 1
            assign(child)
        for name in sorted(node.files, key=str.casefold):
            data, _old_id = node.files[name]
            node.files[name] = (data, next_record)
            next_record += 1

    assign(root)
    max_record = next_record - 1
    mft_bytes_size = (max_record + 1) * RECORD_SIZE
    mft_clusters = (mft_bytes_size + CLUSTER - 1) // CLUSTER
    next_cluster = MFT_LCN + mft_clusters + 8
    records: Dict[int, bytes] = {}
    data_writes: List[Tuple[int, bytes]] = []

    def build_node(node: _Node, is_root: bool = False) -> None:
        nonlocal next_cluster
        entries: List[Tuple[str, int]] = []
        for name in sorted(node.dirs, key=str.casefold):
            child = node.dirs[name]
            build_node(child)
            entries.append((name, child.record_id))
        for name in sorted(node.files, key=str.casefold):
            data, record_id = node.files[name]
            if len(data) <= 200:
                attr = _resident_attr(0x80, data)
            else:
                clusters = (len(data) + CLUSTER - 1) // CLUSTER
                lcn = next_cluster
                next_cluster += clusters
                data_writes.append((lcn, data))
                attr = _nonresident_attr(
                    0x80, [(lcn, clusters)], len(data), clusters * CLUSTER
                )
            records[record_id] = _record(record_id, [attr], 0x1)
            entries.append((name, record_id))
        if not is_root:
            index = _index_root(entries)
            attr = _resident_attr(0x90, index, "$I30")
            records[node.record_id] = _record(node.record_id, [attr], 0x3)
        else:
            index = _index_root(entries)
            attr = _resident_attr(0x90, index, "$I30")
            records[node.record_id] = _record(node.record_id, [attr], 0x3)

    build_node(root, is_root=True)
    mft_attr = _nonresident_attr(
        0x80,
        [(MFT_LCN, mft_clusters)],
        mft_bytes_size,
        mft_clusters * CLUSTER,
    )
    records[0] = _record(0, [mft_attr], 0x1)

    total_clusters = max(next_cluster, MFT_LCN + mft_clusters) + 2
    disk = bytearray(total_clusters * CLUSTER)
    boot = bytearray(CLUSTER)
    boot[3:7] = b"NTFS"
    struct.pack_into("<H", boot, 11, CLUSTER)
    boot[13] = 1
    struct.pack_into("<Q", boot, 40, total_clusters)
    struct.pack_into("<Q", boot, 48, MFT_LCN)
    struct.pack_into("<Q", boot, 56, MFT_LCN + 1)
    boot[64] = (-10) & 0xFF  # 1024-byte MFT records
    boot[68] = (-9) & 0xFF
    boot[510:512] = b"\x55\xAA"
    disk[0:CLUSTER] = boot

    mft_blob = bytearray(mft_clusters * CLUSTER)
    for record_id in range(max_record + 1):
        record = records.get(record_id)
        if record is not None:
            start = record_id * RECORD_SIZE
            mft_blob[start : start + RECORD_SIZE] = record
    mft_offset = MFT_LCN * CLUSTER
    disk[mft_offset : mft_offset + len(mft_blob)] = mft_blob
    for lcn, data in data_writes:
        offset = lcn * CLUSTER
        disk[offset : offset + len(data)] = data
    return bytes(disk)
