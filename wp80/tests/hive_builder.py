"""Minimal registry hive writer for synthetic tests.

Builds a single-bin regf hive from a nested tree:
    {"name": "ROOT", "values": {"Name": value}, "subkeys": {"Child": {...}}}
Value specs may be a string (REG_SZ), int (REG_DWORD), bytes (REG_BINARY),
list of strings (REG_MULTI_SZ), or an explicit (reg_type, value) tuple.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Tuple

REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_MULTI_SZ = 7
REG_QWORD = 11


def _align8(value: int) -> int:
    return (value + 7) & ~7


def _normalize_value(spec: Any) -> Tuple[int, bytes]:
    if isinstance(spec, tuple) and len(spec) == 2 and isinstance(spec[0], int):
        value_type, payload = spec
        if isinstance(payload, str):
            payload = payload.encode("utf-16le") + b"\0\0"
        elif isinstance(payload, int):
            if value_type == 4:
                payload = struct.pack("<I", payload)
            elif value_type == 11:
                payload = struct.pack("<Q", payload)
            else:
                raise ValueError("integer payload needs DWORD or QWORD type")
        elif isinstance(payload, list):
            payload = (
                "\0".join(payload).encode("utf-16le") + b"\0\0\0\0"
            )
        return value_type, bytes(payload)
    if isinstance(spec, str):
        return REG_SZ, spec.encode("utf-16le") + b"\0\0"
    if isinstance(spec, bool):
        raise TypeError("bool is not an explicit registry value")
    if isinstance(spec, int):
        return REG_DWORD, struct.pack("<I", spec)
    if isinstance(spec, bytes):
        return REG_BINARY, spec
    if isinstance(spec, list):
        return REG_MULTI_SZ, "\0".join(spec).encode("utf-16le") + b"\0\0\0\0"
    raise TypeError(f"unsupported registry value spec: {spec!r}")


class _Builder:
    def __init__(self) -> None:
        # 32-byte hbin header; cell offsets are relative to the hbin start.
        self.bin = bytearray(32)

    def put_cell(self, data: bytes) -> int:
        length = _align8(4 + len(data))
        offset = len(self.bin)
        self.bin.extend(struct.pack("<i", -length))
        self.bin.extend(data)
        self.bin.extend(b"\0" * (length - 4 - len(data)))
        return offset

    def key(self, name: str, node: Dict[str, Any]) -> int:
        subkeys = node.get("subkeys", {}) or {}
        child_offsets: List[int] = []
        child_names: List[str] = []
        for child_name in sorted(subkeys, key=lambda item: item.casefold()):
            child_offsets.append(self.key(child_name, subkeys[child_name]))
            child_names.append(child_name)

        if child_offsets:
            payload = bytearray(b"li" + struct.pack("<H", len(child_offsets)))
            for offset in child_offsets:
                payload.extend(struct.pack("<I", offset))
            subkey_list_offset = self.put_cell(bytes(payload))
        else:
            subkey_list_offset = 0

        values = node.get("values", {}) or {}
        value_offsets: List[int] = []
        for value_name, spec in sorted(values.items(), key=lambda item: item[0].casefold()):
            value_type, data = _normalize_value(spec)
            if data:
                data_offset = self.put_cell(data)
            else:
                data_offset = 0
            if value_name.isascii():
                encoded_name = value_name.encode("latin-1")
                value_flags = 1
            else:
                encoded_name = value_name.encode("utf-16le")
                value_flags = 0
            vk = bytearray(
                b"vk"
                + struct.pack(
                    "<HIIIH",
                    len(encoded_name),
                    len(data),
                    data_offset,
                    value_type,
                    value_flags,
                )
                + b"\0\0"
            )
            vk.extend(encoded_name)
            value_offsets.append(self.put_cell(bytes(vk)))
        if value_offsets:
            value_list = b"".join(struct.pack("<I", offset) for offset in value_offsets)
            value_list_offset = self.put_cell(value_list)
        else:
            value_list_offset = 0

        if name.isascii():
            encoded_key = name.encode("latin-1")
            key_flags = 0x20
        else:
            encoded_key = name.encode("utf-16le")
            key_flags = 0
        nk = bytearray(76)
        nk[0:2] = b"nk"
        struct.pack_into("<H", nk, 2, key_flags)
        struct.pack_into("<I", nk, 20, len(child_offsets))
        struct.pack_into("<I", nk, 24, 0)
        struct.pack_into("<I", nk, 28, subkey_list_offset)
        struct.pack_into("<I", nk, 32, 0)
        struct.pack_into("<I", nk, 36, len(value_offsets))
        struct.pack_into("<I", nk, 40, value_list_offset)
        struct.pack_into("<I", nk, 44, 0xFFFFFFFF)
        struct.pack_into("<I", nk, 48, 0xFFFFFFFF)
        struct.pack_into("<H", nk, 72, len(encoded_key))
        struct.pack_into("<H", nk, 74, 0)
        nk.extend(encoded_key)
        return self.put_cell(bytes(nk))


def hive_bytes(root: Dict[str, Any]) -> bytes:
    builder = _Builder()
    root_offset = builder.key(root.get("name", "ROOT"), root)
    bin_size = _align8(max(4096, len(builder.bin)))
    builder.bin.extend(b"\0" * (bin_size - len(builder.bin)))
    struct.pack_into("<4s", builder.bin, 0, b"hbin")
    struct.pack_into("<I", builder.bin, 4, 0)
    struct.pack_into("<I", builder.bin, 8, bin_size)

    header = bytearray(4096)
    header[0:4] = b"regf"
    struct.pack_into("<Q", header, 12, 0)  # timestamp
    struct.pack_into("<I", header, 20, 1)  # major version
    struct.pack_into("<I", header, 24, 5)  # minor version
    struct.pack_into("<I", header, 28, 0)  # file type
    struct.pack_into("<I", header, 32, 1)  # file format
    struct.pack_into("<I", header, 36, root_offset)
    struct.pack_into("<I", header, 40, bin_size)
    struct.pack_into("<I", header, 44, 1)  # clustering factor
    checksum = 0
    for offset in range(0, 508, 4):
        checksum ^= struct.unpack_from("<I", header, offset)[0]
    struct.pack_into("<I", header, 508, checksum)
    return bytes(header) + bytes(builder.bin)


def versions_values(build: str = "8.0.10521.155") -> Dict[str, Any]:
    parts = [int(part) for part in build.split(".")]
    while len(parts) < 4:
        parts.append(0)
    major, minor, parent_build, revision = parts[:4]
    minor_text = f"{minor:02d}" if major == 8 else str(minor)
    return {
        "Builder": "wpbldlab",
        "BuildNumber": str(revision),
        "Label": "TEST_LABEL",
        "MajorVersion": str(major),
        "MinorVersion": minor_text,
        "ParentBranchBuild": str(parent_build),
        "QFELevel": str(parent_build),
        "TimeStamp": "20131007-1506",
    }


def system_versions_hive(
    build: str = "8.0.10521.155", extra: Dict[str, Any] = None
) -> bytes:
    values = versions_values(build)
    if extra:
        values.update(extra)
    return hive_bytes(
        {
            "name": "ROOT",
            "subkeys": {"Versions": {"values": values}},
        }
    )


def software_hive(build: str = "6.0.6001.16437", extra: Dict[str, Any] = None) -> bytes:
    values = {"CurrentVersion": build}
    if extra:
        values.update(extra)
    return hive_bytes(
        {
            "name": "ROOT",
            "subkeys": {
                "Microsoft": {
                    "subkeys": {
                        "Windows NT": {
                            "subkeys": {
                                "CurrentVersion": {"values": values}
                            }
                        }
                    }
                }
            },
        }
    )
