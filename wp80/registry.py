"""Read-only Windows registry hive (regf) reader for offline analysis.

Standard library only. Supports nk/vk cells, ASCII-compressed and UTF-16 key
names, lf/lh/li/ri subkey lists, resident and non-resident values, and db
big-data values. Malformed hives raise RegistryError rather than returning
partial results.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple, Union

REG_NONE = 0
REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_DWORD_BIG_ENDIAN = 5
REG_LINK = 6
REG_MULTI_SZ = 7
REG_QWORD = 11

BIG_DATA_CHUNK = 16344


class RegistryError(Exception):
    """The registry hive is malformed or cannot be read."""


@dataclass(frozen=True)
class RegistryValue:
    name: str
    value_type: int
    data: bytes

    def text(self) -> str:
        raw = self.data
        if len(raw) % 2:
            raw = raw[:-1]
        return raw.decode("utf-16le", errors="strict").rstrip("\0")

    def text_or_none(self) -> Optional[str]:
        if self.value_type in (REG_SZ, REG_EXPAND_SZ):
            try:
                return self.text()
            except UnicodeDecodeError:
                return None
        return None

    def multi_sz(self) -> List[str]:
        text = self.text()
        return [part for part in text.split("\0") if part]

    def dword(self) -> Optional[int]:
        if self.value_type == REG_DWORD and len(self.data) == 4:
            return struct.unpack("<I", self.data)[0]
        if self.value_type == REG_DWORD_BIG_ENDIAN and len(self.data) == 4:
            return struct.unpack(">I", self.data)[0]
        return None

    def qword(self) -> Optional[int]:
        if self.value_type == REG_QWORD and len(self.data) == 8:
            return struct.unpack("<Q", self.data)[0]
        return None

    def integer(self) -> Optional[int]:
        value = self.dword()
        if value is not None:
            return value
        return self.qword()

    def as_text_or_int(self) -> Optional[str]:
        text = self.text_or_none()
        if text is not None:
            return text
        number = self.integer()
        if number is not None:
            return str(number)
        return None


class RegistryKey:
    def __init__(
        self,
        hive: "RegistryHive",
        offset: int,
        name: str,
        path: str,
        flags: int,
        values: Dict[str, RegistryValue],
        subkey_offsets: List[Tuple[str, int]],
    ) -> None:
        self.hive = hive
        self.offset = offset
        self.name = name
        self.path = path
        self.flags = flags
        self.values = values
        self._subkey_offsets = subkey_offsets
        self._subkeys: Optional[Dict[str, RegistryKey]] = None

    def subkeys(self) -> Dict[str, RegistryKey]:
        if self._subkeys is None:
            result: Dict[str, RegistryKey] = {}
            for name, offset in self._subkey_offsets:
                child_path = (
                    f"{self.path}\\{name}" if self.path else name
                )
                result[name] = self.hive._parse_key(offset, child_path)
            self._subkeys = result
        return self._subkeys

    def subkey(self, name: str) -> Optional["RegistryKey"]:
        for child_name, child in self.subkeys().items():
            if child_name.casefold() == name.casefold():
                return child
        return None

    def value(self, name: str) -> Optional[RegistryValue]:
        for value_name, value in self.values.items():
            if value_name.casefold() == name.casefold():
                return value
        return None


class RegistryHive:
    """Load a hive into memory and expose case-insensitive key lookup."""

    def __init__(self, source: Union[str, Path, bytes, bytearray]) -> None:
        if isinstance(source, (str, Path)):
            self.path = str(source)
            try:
                data = Path(source).read_bytes()
            except OSError as exc:
                raise RegistryError(f"cannot read hive {source}: {exc}") from exc
        else:
            self.path = "<memory>"
            data = bytes(source)
        self.data = data
        self._key_cache: Dict[int, RegistryKey] = {}
        self._validate_header()
        self.root = self._parse_key(self.root_offset, "")

    def _fail(self, message: str) -> None:
        raise RegistryError(f"{self.path}: {message}")

    def _validate_header(self) -> None:
        if len(self.data) < 4096 + 32:
            self._fail("file is shorter than a registry base block and first bin")
        if self.data[:4] != b"regf":
            self._fail("missing regf signature")
        self.root_offset = struct.unpack_from("<I", self.data, 36)[0]
        if self.root_offset < 0x20:
            self._fail(f"invalid root cell offset 0x{self.root_offset:x}")
        if self.data[4096:4100] != b"hbin":
            self._fail("missing hbin signature at offset 4096")

    def _cell(self, offset: int, what: str) -> bytes:
        if offset is None or offset < 0:
            self._fail(f"{what} has an invalid cell offset")
        start = 4096 + offset
        if start + 4 > len(self.data):
            self._fail(f"{what} cell offset 0x{offset:x} is outside the file")
        size = struct.unpack_from("<i", self.data, start)[0]
        if size >= 0:
            self._fail(
                f"{what} cell at 0x{offset:x} is not an allocated cell (size {size})"
            )
        length = -size
        if length < 4 or start + length > len(self.data):
            self._fail(f"{what} cell at 0x{offset:x} is truncated")
        return self.data[start + 4 : start + length]

    def _decode_name(self, raw: bytes, compressed: bool, what: str) -> str:
        try:
            if compressed:
                return raw.decode("latin-1")
            if len(raw) % 2:
                self._fail(f"{what} has an odd UTF-16 name length")
            return raw.decode("utf-16le")
        except UnicodeDecodeError as exc:
            self._fail(f"{what} name is not valid text: {exc}")
            raise AssertionError("unreachable")

    def _subkey_offsets(self, key_cell: bytes, key: RegistryKey) -> List[Tuple[str, int]]:
        if key.offset is None:
            return []
        try:
            subkey_count = struct.unpack_from("<I", key_cell, 20)[0]
            list_offset = struct.unpack_from("<I", key_cell, 28)[0]
        except struct.error:
            self._fail(f"key {key.path!r} is truncated")
        if subkey_count == 0:
            return []
        if list_offset == 0 or list_offset == 0xFFFFFFFF:
            self._fail(f"key {key.path!r} has subkeys but no subkey list")
        offsets: List[int] = []
        seen_lists = set()

        def collect(list_cell_offset: int, depth: int = 0) -> None:
            if depth > 64:
                self._fail(f"key {key.path!r} has an excessively deep subkey list")
            if list_cell_offset in seen_lists:
                # A list reference cycle is malformed. Keys may legally be
                # repeated by different lists, so guard only recursion depth.
                if depth:
                    self._fail(f"key {key.path!r} has a cyclic subkey list")
            cell = self._cell(list_cell_offset, f"subkey list for {key.path!r}")
            if len(cell) < 4:
                self._fail(f"key {key.path!r} has a truncated subkey list")
            signature = cell[:2]
            count = struct.unpack_from("<H", cell, 2)[0]
            if signature == b"ri":
                if 4 + count * 4 > len(cell):
                    self._fail(f"key {key.path!r} has a truncated ri list")
                seen_lists.add(list_cell_offset)
                for index in range(count):
                    child = struct.unpack_from("<I", cell, 4 + index * 4)[0]
                    collect(child, depth + 1)
                return
            if signature == b"li":
                entry_size = 4
            elif signature in (b"lf", b"lh"):
                entry_size = 8
            else:
                self._fail(
                    f"key {key.path!r} has unknown subkey list signature {signature!r}"
                )
                return
            if 4 + count * entry_size > len(cell):
                self._fail(f"key {key.path!r} has a truncated {signature!r} list")
            for index in range(count):
                offsets.append(struct.unpack_from("<I", cell, 4 + index * entry_size)[0])

        collect(list_offset)
        if len(offsets) != subkey_count:
            self._fail(
                f"key {key.path!r} declares {subkey_count} subkeys but lists "
                f"{len(offsets)}"
            )
        result: List[Tuple[str, int]] = []
        for offset in offsets:
            child_cell = self._cell(offset, f"subkey of {key.path!r}")
            if child_cell[:2] != b"nk":
                self._fail(f"subkey of {key.path!r} is not an nk cell")
            result.append(("", offset))
        return result

    def _parse_key_values(self, key_cell: bytes, key: RegistryKey) -> None:
        try:
            value_count, list_offset = struct.unpack_from("<II", key_cell, 36)
        except struct.error:
            self._fail(f"key {key.path!r} is truncated")
        if value_count == 0:
            return
        if list_offset == 0 or list_offset == 0xFFFFFFFF:
            self._fail(f"key {key.path!r} has values but no value list")
        value_list = self._cell(list_offset, f"value list for {key.path!r}")
        if value_count * 4 > len(value_list):
            self._fail(f"key {key.path!r} has a truncated value list")
        values: Dict[str, RegistryValue] = {}
        for index in range(value_count):
            vk_offset = struct.unpack_from("<I", value_list, index * 4)[0]
            vk_cell = self._cell(vk_offset, f"value {index} of {key.path!r}")
            if vk_cell[:2] != b"vk":
                self._fail(f"value {index} of {key.path!r} is not a vk cell")
            if len(vk_cell) < 20:
                self._fail(f"value {index} of {key.path!r} is truncated")
            name_length, data_length_raw, data_offset, value_type, flags = (
                struct.unpack_from("<HIIIH", vk_cell, 2)
            )
            name_end = 20 + name_length
            if name_end > len(vk_cell):
                self._fail(f"value name of {key.path!r} is truncated")
            name = self._decode_name(
                vk_cell[20:name_end],
                bool(flags & 1),
                f"value name in {key.path!r}",
            )
            inline = bool(data_length_raw & 0x80000000)
            data_length = data_length_raw & 0x7FFFFFFF
            if inline:
                if data_length > len(vk_cell) - 8:
                    self._fail(f"inline value {name!r} in {key.path!r} is truncated")
                data = vk_cell[8 : 8 + data_length]
            elif data_length == 0:
                data = b""
            else:
                data_cell = self._cell(data_offset, f"data of value {name!r}")
                if data_cell[:2] == b"db" and data_length > BIG_DATA_CHUNK:
                    if len(data_cell) < 8:
                        self._fail(f"big-data header for {name!r} is truncated")
                    segment_count, segment_list = struct.unpack_from("<HI", data_cell, 2)
                    list_cell = self._cell(
                        segment_list, f"big-data list for {name!r}"
                    )
                    if segment_count * 4 > len(list_cell):
                        self._fail(f"big-data list for {name!r} is truncated")
                    chunks = []
                    for segment in range(segment_count):
                        chunk_offset = struct.unpack_from(
                            "<I", list_cell, segment * 4
                        )[0]
                        chunk = self._cell(
                            chunk_offset, f"big-data chunk of {name!r}"
                        )
                        chunks.append(chunk[:BIG_DATA_CHUNK])
                    data = b"".join(chunks)[:data_length]
                else:
                    if len(data_cell) < data_length:
                        self._fail(f"data of value {name!r} is truncated")
                    data = data_cell[:data_length]
            values[name] = RegistryValue(name, value_type, data)
        key.values = values

    def _parse_key(self, offset: int, path: str) -> RegistryKey:
        cached = self._key_cache_get(offset)
        if cached is not None and cached.path == path:
            return cached
        cell = self._cell(offset, f"key {path!r}")
        if cell[:2] != b"nk":
            self._fail(f"key at 0x{offset:x} is not an nk cell")
        if len(cell) < 76:
            self._fail(f"key at 0x{offset:x} is truncated")
        flags = struct.unpack_from("<H", cell, 2)[0]
        name_length = struct.unpack_from("<H", cell, 72)[0]
        if 76 + name_length > len(cell):
            self._fail(f"key name at 0x{offset:x} is truncated")
        name = self._decode_name(
            cell[76 : 76 + name_length], bool(flags & 0x20), f"key {path!r}"
        )
        key = RegistryKey(self, offset, name, path, flags, {}, [])
        offsets = self._subkey_offsets(cell, key)
        # Resolve each child name now so lookups are cheap; child values are
        # parsed lazily when the child key is requested.
        resolved: List[Tuple[str, int]] = []
        for _empty_name, child_offset in offsets:
            child_cell = self._cell(child_offset, f"subkey of {path!r}")
            child_flags = struct.unpack_from("<H", child_cell, 2)[0]
            child_name_length = struct.unpack_from("<H", child_cell, 72)[0]
            if len(child_cell) < 76 + child_name_length:
                self._fail(f"subkey name of {path!r} is truncated")
            child_name = self._decode_name(
                child_cell[76 : 76 + child_name_length],
                bool(child_flags & 0x20),
                f"subkey of {path!r}",
            )
            resolved.append((child_name, child_offset))
        key._subkey_offsets = resolved
        self._parse_key_values(cell, key)
        self._key_cache[offset] = key
        return key

    def _key_cache_get(self, offset: int) -> Optional[RegistryKey]:
        cache = getattr(self, "_key_cache", None)
        if cache is None:
            return None
        return cache.get(offset)

    def get_key(self, path: str) -> Optional[RegistryKey]:
        normalized = path.strip("\\")
        if not normalized:
            return self.root
        key = self.root
        for part in normalized.split("\\"):
            if not part:
                continue
            key = key.subkey(part)
            if key is None:
                return None
        return key

    def get_value(self, path: str, name: str) -> Optional[RegistryValue]:
        key = self.get_key(path)
        if key is None:
            return None
        return key.value(name)

    def get_build_value(self, key_path: str, name: str) -> Optional[str]:
        value = self.get_value(key_path, name)
        return value.as_text_or_int() if value else None

    def iter_keys(self, prefix: str = "") -> Iterator[Tuple[str, RegistryKey]]:
        start = self.get_key(prefix)
        if start is None:
            return
        stack = [start]
        seen_offsets = set()
        while stack:
            key = stack.pop()
            if key.offset in seen_offsets:
                self._fail(f"cyclic key reference at {key.path!r}")
            seen_offsets.add(key.offset)
            yield key.path, key
            children = sorted(
                key.subkeys().values(), key=lambda item: item.name.casefold()
            )
            stack.extend(reversed(children))
